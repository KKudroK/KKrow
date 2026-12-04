//! Rank and filter attributed evidence before pagination. Missing pod metadata ranks with host evidence.

use super::QueryFilter;
use rusqlite::types::Value as SqlVal;

pub(super) fn priority(pod: &str) -> String {
    format!("CASE WHEN {pod}.target_count > 0 THEN 0
        WHEN {pod}.pod_uid IS NOT NULL AND COALESCE({pod}.pod_namespace, '') NOT IN ('kube-system','kube-flannel') THEN 1
        ELSE 2 END")
}

fn excluded(filter: &QueryFilter, namespaces: &str, params: &mut Vec<SqlVal>) -> String {
    if filter.exclude_namespace.is_empty() {
        return "0".into();
    }
    params.push(
        serde_json::json!(filter.exclude_namespace)
            .to_string()
            .into(),
    );
    format!("EXISTS (SELECT 1 FROM json_each(?) WHERE value COLLATE NOCASE IN ({namespaces}))")
}

pub(super) fn apply(
    filter: &QueryFilter,
    sql: &mut String,
    params: &mut Vec<SqlVal>,
    rank: &str,
    namespaces: &str,
) {
    if filter.target_only {
        sql.push_str(&format!(" AND ({rank}) = 0"));
    }
    if !filter.exclude_namespace.is_empty() {
        sql.push_str(" AND NOT ");
        sql.push_str(&excluded(filter, namespaces, params));
    }
}

// A file can have several holders. Group the evidence before joining back to
// files so each file counts once and excluding any of its namespaces vetoes it.
pub(crate) fn file_scope(filter: &QueryFilter, params: &mut Vec<SqlVal>) -> String {
    let excluded = excluded(filter, "p.pod_namespace", params);
    let rank = priority("p");
    format!("LEFT JOIN (
        WITH inode_pods AS (
            SELECT node_id, exe_inode_addr_be AS inode_addr_be, pod_uid FROM processes
            WHERE exe_inode_addr_be IS NOT NULL AND pod_uid IS NOT NULL
            UNION SELECT o.node_id, o.inode_addr_be, p.pod_uid FROM open_files o
            JOIN processes p USING (node_id, process_key) WHERE o.inode_addr_be IS NOT NULL AND p.pod_uid IS NOT NULL
            UNION SELECT v.node_id, v.inode_addr_be, p.pod_uid FROM vmas v
            JOIN processes p USING (node_id, process_key) WHERE v.inode_addr_be IS NOT NULL AND p.pod_uid IS NOT NULL
        ), file_pods AS (
            SELECT f.node_id, f.file_id, i.pod_uid FROM files f JOIN inode_pods i USING (node_id, inode_addr_be)
            UNION ALL SELECT node_id, file_id, pod_uid FROM drift_files WHERE file_id IS NOT NULL AND pod_uid IS NOT NULL
            UNION ALL SELECT node_id, file_id, kkrow_path_pod(path) FROM files
        )
        SELECT l.node_id, l.file_id, MIN({rank}) AS priority, MAX({excluded}) AS excluded
        FROM file_pods l JOIN pods p USING (node_id, pod_uid)
        GROUP BY l.node_id,l.file_id
    ) scope USING (node_id, file_id)")
}

pub(crate) fn file_conditions(filter: &QueryFilter, sql: &mut String) {
    if filter.target_only {
        sql.push_str(" AND scope.priority = 0");
    }
    if !filter.exclude_namespace.is_empty() {
        sql.push_str(" AND COALESCE(scope.excluded, 0) = 0");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_store::SCHEMA_V13;
    use rusqlite::{params_from_iter, Connection};

    #[test]
    fn same_file_id_on_another_node_does_not_inherit_shared_file_owners() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA_V13).unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys=OFF;
            INSERT INTO pods(node_id,pod_uid,pod_namespace,state,confidence,target_count) VALUES
              ('a','t','prod','running','high',1),('a','s','kube-system','running','high',0);
            INSERT INTO files(node_id,file_id,path,fs_type,status) VALUES
              ('a','id','/x','tmpfs','complete'),('b','id','/x','tmpfs','complete');
            INSERT INTO drift_files(drift_id,node_id,pod_uid,drift_kind,backing_source,file_id,path)
              VALUES ('t','a','t','test','test','id','/x'),('s','a','s','test','test','id','/x');",
        )
        .unwrap();
        db.create_scalar_function(
            "kkrow_path_pod",
            1,
            rusqlite::functions::FunctionFlags::SQLITE_UTF8,
            |_| Ok(None::<String>),
        )
        .unwrap();
        let count = |exclude_namespace| {
            let filter = QueryFilter {
                target_only: true,
                exclude_namespace,
                ..Default::default()
            };
            let mut params = Vec::new();
            let mut sql = format!(
                "SELECT COUNT(*) FROM files {} WHERE 1=1",
                file_scope(&filter, &mut params)
            );
            file_conditions(&filter, &mut sql);
            db.query_row(&sql, params_from_iter(params), |r| r.get::<_, i64>(0))
                .unwrap()
        };
        assert_eq!(count(vec![]), 1);
        assert_eq!(count(vec!["KUBE-SYSTEM".into()]), 0);
    }
}

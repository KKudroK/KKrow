//! Strictly read-only Schema v13 query engine (`AnalysisReader`).
//!
//! Guarantees:
//! - Rejects any catalog with `PRAGMA user_version != 13` or `analysis_runs.view_state != 'complete'`.
//! - Opens SQLite with `SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`.
//! - Reads pre-populated Schema v13 rows and content-addressed `content_blobs` (transparent
//!   LZ4 unpack). An optional local IoC lookup joins stored reputation by normalized target.
//! - Covers 100% of all 51 physical tables in `schema_v13.sql` with zero blind spots.

pub mod capabilities;
pub mod entities;
pub mod models;
pub(crate) mod pod_scope;
pub mod queries_core;
pub mod queries_io;
pub mod queries_k8s;
pub mod queries_runtime;

use crate::blob_store::{blob_to_hex, parse_hex_addr, SCHEMA_VERSION};
use anyhow::{bail, Context, Result};
use rusqlite::{
    params_from_iter, types::Value as SqlVal, Connection, OpenFlags, OptionalExtension,
};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub use capabilities::{build_capabilities_catalog, CapabilitiesCatalog, ShowCommandCapability};
pub use models::*;

fn append_value_match(sql: &mut String, column: &'static str, mode: ValueMatch) {
    // Only catalog column names supplied by the reader are interpolated.
    // The comparison value is a bound SQL parameter in every case.
    sql.push_str(&match mode {
        ValueMatch::Prefix => format!(" AND instr(lower({column}), lower(?)) = 1"),
        ValueMatch::Contains => format!(" AND instr(lower({column}), lower(?)) > 0"),
        ValueMatch::Eq => format!(" AND {column} = ? COLLATE NOCASE"),
    });
}

/// Default page limit when caller leaves `QueryFilter.limit` unset.
pub const DEFAULT_READER_LIMIT: usize = 50;

/// Strictly read-only Schema v13 catalog reader.
pub struct AnalysisReader {
    pub(crate) conn: Connection,
    pub(crate) db_path: PathBuf,
    pub(crate) root_dir: PathBuf,
    has_process_exec_layer: bool,
}

pub(crate) fn catalog_paths(dir_or_db: &Path) -> Result<(PathBuf, PathBuf)> {
    let (db_path, root_dir) = if dir_or_db.is_file() {
        let root = dir_or_db
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        (dir_or_db.to_path_buf(), root)
    } else {
        (dir_or_db.join("analysis.db"), dir_or_db.to_path_buf())
    };
    if !db_path.exists() {
        bail!(
            "Catalog database not found at {} (expected a Schema v13 analysis.db)",
            db_path.display()
        );
    }
    Ok((db_path, root_dir))
}

pub(crate) fn validate_completed_catalog(conn: &Connection, db_path: &Path) -> Result<()> {
    let user_version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .context("Failed to read PRAGMA user_version")?;
    if user_version != SCHEMA_VERSION {
        bail!(
            "Catalog schema v{user_version} is not supported; re-run `kkrow analyze` to produce a v{SCHEMA_VERSION} catalog"
        );
    }

    let run_state: Option<(String, String)> = conn
        .query_row(
            "SELECT run_id, view_state FROM analysis_runs ORDER BY started_at DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .context("Failed to verify analysis_runs.view_state")?;
    let Some((run_id, view_state)) = run_state else {
        bail!(
            "Catalog at {} has no analysis_runs metadata row; re-run `kkrow analyze`",
            db_path.display()
        );
    };
    if view_state != "complete" {
        bail!(
            "Catalog run '{run_id}' has view_state='{view_state}' (expected 'complete'); re-run `kkrow analyze`"
        );
    }
    Ok(())
}

pub(crate) fn has_process_exec_layer(conn: &Connection, schema: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT count(*) = 2 FROM pragma_table_info('processes', ?1)
         WHERE name IN ('exec_layer', 'exec_backing_path')",
        [schema],
        |r| r.get(0),
    )
}

impl AnalysisReader {
    /// Open a Schema v13 analysis directory (containing `analysis.db`) or a direct `.db` file path.
    pub fn open(dir_or_db: &Path) -> Result<Self> {
        let (db_path, root_dir) = catalog_paths(dir_or_db)?;
        let conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("Failed to open {} read-only", db_path.display()))?;
        conn.execute_batch("PRAGMA query_only = ON;")?;
        validate_completed_catalog(&conn, &db_path)?;
        crate::ioc::register_lookup_function(&conn)?;
        crate::timewait::register_pod_ip(&conn)?;
        use rusqlite::functions::FunctionFlags;
        let function_flags = FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_DIRECTONLY;
        conn.create_scalar_function("kkrow_basename", 1, function_flags, |ctx| {
            Ok(ctx
                .get_raw(0)
                .as_str()
                .ok()
                .map(crate::drift::path_basename))
        })?;

        conn.create_scalar_function("kkrow_path_pod", 1, function_flags, |ctx| {
            Ok(ctx
                .get_raw(0)
                .as_str()
                .ok()
                .and_then(crate::net::parse_pod_path)
                .and_then(|p| p.pod_uid))
        })?;
        Ok(Self {
            has_process_exec_layer: has_process_exec_layer(&conn, "main")?,
            conn,
            db_path,
            root_dir,
        })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    /// Static self-describing catalog of all `show` commands and 51/51 table coverage.
    pub fn capabilities(&self) -> CapabilitiesCatalog {
        build_capabilities_catalog()
    }

    /// Resolve `--node` selector (either exact `node_id` or `node_name`, case-insensitive).
    pub(crate) fn resolve_node_ids(&self, selector: &str) -> Result<Vec<String>> {
        let clean = selector.trim();
        let mut stmt = self.conn.prepare(
            "SELECT node_id FROM capture_nodes
             WHERE node_id = ?1 OR lower(node_id) = lower(?1) OR lower(node_name) = lower(?1)
             ORDER BY node_id",
        )?;
        let rows = stmt
            .query_map([clean], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Resolve `--pod` selector against `pods` (`pod_uid`, `pod_name`, `pod_namespace`, `ns/name`,
    /// or normalized UID without hyphens). Returns `(node_id, pod_uid)` pairs.
    pub(crate) fn resolve_pod_uids(
        &self,
        selector: &str,
        node_ids: Option<&[String]>,
    ) -> Result<Vec<String>> {
        let clean = selector.trim();
        let norm_uid =
            crate::net::normalize_pod_uid(Some(clean)).unwrap_or_else(|| clean.to_string());
        let mut sql = String::from(
            "SELECT DISTINCT pod_uid FROM pods
             WHERE (
                lower(pod_uid) = lower(?1)
                OR lower(pod_uid) = lower(?2)
                OR lower(COALESCE(pod_name, '')) = lower(?1)
                OR lower(COALESCE(pod_namespace, '')) = lower(?1)
                OR lower(COALESCE(pod_namespace, '') || '/' || COALESCE(pod_name, '')) = lower(?1)
                OR lower(COALESCE(pod_name, '')) LIKE '%' || lower(?1) || '%'
             )",
        );
        let mut params: Vec<SqlVal> = vec![SqlVal::from(clean.to_string()), SqlVal::from(norm_uid)];
        if let Some(nodes) = node_ids {
            if nodes.is_empty() {
                return Ok(Vec::new());
            }
            push_in_clause(&mut sql, &mut params, " AND node_id", nodes);
        }
        sql.push_str(" ORDER BY pod_uid");
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_from_iter(params), |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Resolve optional `--node` filter into `Option<Vec<String>>`.
    /// `None` means unfiltered; `Some(empty)` means no matching node (query returns 0 rows).
    pub(crate) fn scope_nodes(&self, filter: &QueryFilter) -> Result<Option<Vec<String>>> {
        match filter
            .node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sel) => Ok(Some(self.resolve_node_ids(sel)?)),
            None => Ok(None),
        }
    }

    /// Resolve optional `--pod` filter into `Option<Vec<String>>` of matching `pod_uid`s.
    pub(crate) fn scope_pods(
        &self,
        filter: &QueryFilter,
        node_ids: Option<&[String]>,
    ) -> Result<Option<Vec<String>>> {
        match filter
            .pod
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(sel) => Ok(Some(self.resolve_pod_uids(sel, node_ids)?)),
            None => Ok(None),
        }
    }

    /// Helper: count rows matching a dynamically constructed `FROM ... WHERE ...` tail.
    pub(crate) fn count_rows(&self, from_where: &str, params: &[SqlVal]) -> Result<i64> {
        let sql = format!("SELECT count(*) {from_where}");
        let n: i64 = self
            .conn
            .query_row(&sql, params_from_iter(params.iter().cloned()), |r| r.get(0))?;
        Ok(n)
    }

    /// Return raw `content_blobs` row metadata if present.
    pub(crate) fn blob_meta_by_hex(&self, sha_hex: &str) -> Result<Option<(String, i64, String)>> {
        let Ok(digest) = hex::decode(sha_hex) else {
            return Ok(None);
        };
        let mut stmt = self
            .conn
            .prepare_cached("SELECT encoding, raw_length FROM content_blobs WHERE sha256 = ?1")?;
        let row: Option<(String, i64)> = stmt
            .query_row([&digest[..]], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?;
        Ok(row.map(|(enc, raw_len)| (sha_hex.to_string(), raw_len, enc)))
    }
}

/// Append `prefix IN (?, ?, ...)` safely using bound SQL parameters.
pub(crate) fn push_in_clause(
    sql: &mut String,
    params: &mut Vec<SqlVal>,
    prefix: &str,
    values: &[String],
) {
    if values.is_empty() {
        sql.push_str(" AND 1 = 0");
        return;
    }
    sql.push_str(prefix);
    sql.push_str(" IN (");
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            sql.push_str(", ");
        }
        sql.push('?');
        params.push(SqlVal::from(v.clone()));
    }
    sql.push(')');
}

/// Append pagination `LIMIT ? OFFSET ?` for a `QueryFilter`.
pub(crate) fn append_limit_offset(
    sql: &mut String,
    params: &mut Vec<SqlVal>,
    filter: &QueryFilter,
    default_limit: usize,
) -> (usize, usize) {
    let eff_limit = filter.effective_limit(default_limit);
    let sql_limit = filter.sql_limit(default_limit);
    sql.push_str(" LIMIT ? OFFSET ?");
    params.push(SqlVal::from(sql_limit));
    params.push(SqlVal::from(
        i64::try_from(filter.offset).unwrap_or(i64::MAX),
    ));
    (filter.offset, eff_limit)
}

#[inline]
pub(crate) fn opt_addr_hex(blob: Option<Vec<u8>>) -> Option<String> {
    blob.as_deref().and_then(blob_to_hex)
}

#[inline]
pub(crate) fn req_addr_hex(blob: Vec<u8>) -> String {
    blob_to_hex(&blob).unwrap_or_else(|| format!("0x{}", hex::encode(blob)))
}

#[inline]
pub(crate) fn opt_sha_hex(blob: Option<Vec<u8>>) -> Option<String> {
    blob.map(hex::encode)
}

#[inline]
pub(crate) fn parse_json_or_empty_obj(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::Object(Default::default()))
}

#[inline]
pub(crate) fn parse_json_or_empty_arr(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::Array(Vec::new()))
}

#[inline]
pub(crate) fn parse_opt_json(raw: Option<String>) -> Option<Value> {
    raw.and_then(|s| {
        if s.trim().is_empty() {
            None
        } else {
            Some(serde_json::from_str(&s).unwrap_or(Value::String(s)))
        }
    })
}

#[inline]
pub(crate) fn parse_string_vec(raw: &str) -> Vec<String> {
    serde_json::from_str::<Vec<String>>(raw).unwrap_or_default()
}

pub(crate) fn parse_addr_filter(raw: &str) -> Result<[u8; 8]> {
    let addr = parse_hex_addr(raw)
        .with_context(|| format!("Invalid hexadecimal address '{raw}' (expected e.g. 0x401000)"))?;
    Ok(addr.to_be_bytes())
}

/// Zero-dependency RFC 4648 base64 encoder (keeps `--offline --locked` intact).
pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Format bytes according to `hex | utf8 | base64 | raw` for `show bytes`.
pub(crate) fn format_bytes_payload(bytes: &[u8], format: &str) -> Result<String> {
    match format {
        "hex" => Ok(hex::encode(bytes)),
        "utf8" => Ok(String::from_utf8_lossy(bytes).into_owned()),
        "base64" => Ok(encode_base64(bytes)),
        "raw" => Ok(String::from_utf8_lossy(bytes).into_owned()),
        other => {
            bail!("Unsupported byte output format '{other}' (expected hex, utf8, base64, raw)")
        }
    }
}

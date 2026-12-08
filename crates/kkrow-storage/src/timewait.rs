//! Pod attribution for ownerless TIME_WAIT observations, shared by the reader and materializer.

use rusqlite::{functions::FunctionFlags, Connection};
use std::net::IpAddr;

pub(crate) fn register_pod_ip(conn: &Connection) -> rusqlite::Result<()> {
    conn.create_scalar_function(
        "kkrow_pod_ip",
        1,
        FunctionFlags::SQLITE_UTF8
            | FunctionFlags::SQLITE_DETERMINISTIC
            | FunctionFlags::SQLITE_DIRECTONLY,
        |ctx| {
            Ok(ctx
                .get_raw(0)
                .as_str()
                .ok()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
                .map(|ip| ip.to_canonical())
                .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
                .map(|ip| ip.to_string()))
        },
    )
}

// Each join has at most one row per node and key. A host namespace, duplicate
// candidate or disagreement vetoes attribution even if the other key is unique.
pub(crate) const ATTRIBUTED_SOCKETS: &str = "
    WITH netns_candidates AS (
        SELECT node_id, netns_inum, MIN(pod_uid) AS uid,
               COUNT(DISTINCT pod_uid) = 1 AND COUNT(*) = COUNT(pod_uid) AS usable
        FROM (SELECT node_id, netns_inum, CASE
                  WHEN pod_uid GLOB 'orphan-netns-*' OR pod_uid GLOB 'orphan-uts-*' THEN NULL
                  ELSE pod_uid END AS pod_uid FROM pods
              UNION ALL SELECT pr.node_id, pr.netns_inum, pr.pod_uid FROM processes pr
                JOIN pods p USING (node_id, pod_uid) WHERE pr.lifecycle='live'
              UNION ALL SELECT node_id, netns_inum, NULL FROM processes WHERE host_pid = 1 AND lifecycle = 'live'
              UNION ALL SELECT node_id, ns_inum, NULL FROM namespaces WHERE ns_kind = 'net' AND is_host_init = 1)
        WHERE netns_inum > 0 GROUP BY node_id, netns_inum
    ), ips AS (
        SELECT p.node_id, kkrow_pod_ip(p.pod_ip) AS ip, MIN(p.pod_uid) AS uid,
               MIN(p.netns_inum) AS netns_inum,
               COUNT(*) = 1 AND MIN(COALESCE(n.usable, 1))
                 AND MIN(p.pod_uid NOT GLOB 'orphan-netns-*' AND p.pod_uid NOT GLOB 'orphan-uts-*') AS usable
        FROM pods p LEFT JOIN netns_candidates n USING (node_id, netns_inum)
        WHERE p.pod_ip IS NOT NULL GROUP BY p.node_id, ip
    )
    SELECT s.node_id, s.sock_addr_be, COALESCE(n.uid, i.uid) AS pod_uid,
           CASE WHEN n.uid IS NOT NULL THEN 'timewait_netns' ELSE 'timewait_local_ip' END AS basis
    FROM sockets s
    LEFT JOIN netns_candidates n USING (node_id, netns_inum)
    LEFT JOIN ips i ON i.node_id = s.node_id AND i.ip = kkrow_pod_ip(s.src_ip)
    WHERE s.is_timewait = 1 AND NOT EXISTS (
        SELECT 1 FROM socket_owners o WHERE o.node_id=s.node_id AND o.sock_addr_be=s.sock_addr_be
    ) AND COALESCE(n.usable, 1) AND COALESCE(i.usable, 1)
      AND (n.uid IS NULL OR i.uid IS NULL OR n.uid=i.uid)
      AND (n.uid IS NOT NULL OR s.netns_inum IS NULL OR i.netns_inum IS NULL OR s.netns_inum=i.netns_inum)
      AND COALESCE(n.uid, i.uid) IS NOT NULL";

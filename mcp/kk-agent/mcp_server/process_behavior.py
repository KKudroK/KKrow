"""Bounded Schema v13 observations scoped to verified process owners."""
from __future__ import annotations

from contextlib import closing
import json
import sqlite3
import time

from .session_fragments import MAX_OWNERS


_ACTIVITY_LIMIT = 12
_SOCKET_LIMIT = 8
_CODE_LIMIT = 22
_CODE_ROOTS = 2
_CODE_DEPTH = 2
_CODE_REACH_LIMIT = 384

_VERIFIED = """
    SELECT r.owner_number, p.node_id, p.process_key, p.host_pid, p.target_id
    FROM requested r CROSS JOIN processes p
    ON p.node_id = r.node_id AND p.process_key = r.process_key
    ORDER BY r.owner_number
"""

_ACTIVITIES = """
    SELECT a.verb, a.certainty, a.basis, a.temporal_state,
           COUNT(*) AS count, COUNT(DISTINCT r.owner_number) AS owners,
           json_group_array(DISTINCT r.owner_number) AS owner_indices
    FROM requested r CROSS JOIN activities a
    ON a.node_id = r.node_id AND a.subject_id = r.process_key AND a.subject_kind = 'process'
    GROUP BY a.verb, a.certainty, a.basis, a.temporal_state
    ORDER BY a.certainty = 'observed' DESC, owners DESC, count DESC,
             a.verb, a.basis, a.temporal_state
    LIMIT ?
"""

_SOCKETS = """
    SELECT s.protocol, s.state,
           COUNT(DISTINCT json_array(s.node_id, hex(s.sock_addr_be))) AS count,
           COUNT(DISTINCT r.owner_number) AS owners,
           COUNT(DISTINCT CASE WHEN s.bytes_sent > 0 THEN r.owner_number END) AS sent_owners,
           COUNT(DISTINCT CASE WHEN s.bytes_received > 0 THEN r.owner_number END) AS received_owners,
           json_group_array(DISTINCT r.owner_number) AS owner_indices
    FROM requested r CROSS JOIN socket_owners o
    ON o.node_id = r.node_id AND o.process_key = r.process_key
    JOIN sockets s ON s.node_id = o.node_id AND s.sock_addr_be = o.sock_addr_be
    GROUP BY s.protocol, s.state
    ORDER BY owners DESC, count DESC, s.protocol, s.state
    LIMIT ?
"""

_CODE = """
    , candidates AS (
        SELECT r.owner_number, p.node_id, p.target_id, u.unit_id, u.name,
               CASE WHEN u.name IN ('main', 'main.main', 'WinMain', 'wWinMain') THEN 0
                    WHEN u.name = '_start' THEN 1 ELSE 2 END AS root_priority
        FROM requested r CROSS JOIN processes p
        ON p.node_id = r.node_id AND p.process_key = r.process_key
        JOIN code_units u ON u.node_id = p.node_id AND u.target_id = p.target_id
        WHERE u.kind = 'function' AND u.status = 'complete'
    ), roots AS (
        SELECT *, MIN(root_priority) OVER (PARTITION BY owner_number) AS best_priority,
               ROW_NUMBER() OVER (PARTITION BY owner_number ORDER BY root_priority, name, unit_id) AS root_rank
        FROM candidates
    ), reached(owner_number, node_id, target_id, unit_id, depth) AS (
        SELECT owner_number, node_id, target_id, unit_id, 0
        FROM roots WHERE root_priority = best_priority AND root_rank <= ?
        UNION
        SELECT r.owner_number, r.node_id, r.target_id, u.unit_id, r.depth + 1
        FROM reached r JOIN code_edges e
        ON e.node_id = r.node_id AND e.target_id = r.target_id AND e.caller_unit_id = r.unit_id
        JOIN code_units u ON u.node_id = e.node_id AND u.target_id = e.target_id AND u.unit_id = e.callee_unit_id
        WHERE r.depth < ? AND u.status = 'complete' AND u.kind = 'function'
          AND e.edge_kind IN ('direct', 'tail_direct')
          AND e.target_status IN ('resolved_address', 'resolved_name')
        LIMIT ?
    ), visited AS (
        SELECT owner_number, node_id, target_id, unit_id, MIN(depth) AS depth
        FROM reached GROUP BY owner_number, node_id, target_id, unit_id
    )
    SELECT u.name AS caller, e.callee_name AS callee,
           COUNT(DISTINCT json_array(r.node_id, r.target_id, r.unit_id, e.call_index)) AS count,
           COUNT(DISTINCT r.owner_number) AS owners,
           json_group_array(DISTINCT r.owner_number) AS owner_indices,
           (SELECT COUNT(*) FROM reached) AS reached_count
    FROM visited r JOIN code_units u
    ON u.node_id = r.node_id AND u.target_id = r.target_id AND u.unit_id = r.unit_id
    JOIN code_edges e ON e.node_id = r.node_id AND e.target_id = r.target_id AND e.caller_unit_id = r.unit_id
    WHERE e.edge_kind IN ('direct', 'tail_direct') AND e.target_status IN ('resolved_address', 'resolved_name')
      AND length(u.name) BETWEEN 1 AND 160 AND length(e.callee_name) BETWEEN 1 AND 160
    GROUP BY u.name, e.callee_name
    ORDER BY e.callee_name LIKE 'runtime.%', MIN(r.depth), owners DESC, count DESC, u.name, e.callee_name
    LIMIT ?
"""


def _owner_rows(owners):
    if not isinstance(owners, list) or not 1 <= len(owners) <= MAX_OWNERS:
        raise ValueError("Invalid process owner count")
    rows = []
    for owner in owners:
        if not isinstance(owner, dict) or set(owner) != {"node_id", "process_key"}:
            raise ValueError("Invalid process owner")
        node_id, process_key = owner["node_id"], owner["process_key"]
        if not all(isinstance(value, str) and 1 <= len(value) <= 160 and value.isprintable()
                   for value in (node_id, process_key)):
            raise ValueError("Invalid process owner identifier")
        rows.append((node_id, process_key))
    if len(set(rows)) != len(rows):
        raise ValueError("Duplicate process owner")
    return rows


def _groups(db, sql, params, limit):
    result = [dict(row) for row in db.execute(sql, (*params, limit + 1))]
    for row in result:
        row["owner_indices"] = sorted(json.loads(row["owner_indices"]))
        for key, value in row.items():
            if isinstance(value, str):
                row[key] = "".join(char for char in value[:160] if char.isprintable())
    return result[:limit], len(result) > limit


def read_process_behavior(path, *, owners, timeout_s=4):
    """Return only typed aggregates from one read-only, time-bounded snapshot."""
    owner_rows = _owner_rows(owners)
    values = ", ".join("(?, ?, ?)" for _ in owner_rows)
    cte = f"WITH RECURSIVE requested(owner_number, node_id, process_key) AS (VALUES {values}) "
    args = [value for index, owner in enumerate(owner_rows, 1) for value in (index, *owner)]
    deadline = time.monotonic() + timeout_s

    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=timeout_s)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.set_progress_handler(lambda: int(time.monotonic() >= deadline), 1000)
        try:
            db.execute("BEGIN")
            if db.execute("PRAGMA user_version").fetchone()[0] != 13:
                return {"status": "unsupported_schema"}
            run = db.execute("SELECT view_state FROM analysis_runs ORDER BY started_at DESC LIMIT 1").fetchone()
            if run is None or run["view_state"] != "complete":
                return {"status": "not_ready"}
            verified = [dict(row) for row in db.execute(cte + _VERIFIED, args)]
            if len(verified) != len(owner_rows):
                return {"status": "owner_not_found"}

            activities, activities_omitted = _groups(db, cte + _ACTIVITIES, args, _ACTIVITY_LIMIT)
            sockets, sockets_omitted = _groups(db, cte + _SOCKETS, args, _SOCKET_LIMIT)
            code_args = [*args, _CODE_ROOTS, _CODE_DEPTH, _CODE_REACH_LIMIT]
            code_calls, code_calls_omitted = _groups(db, cte + _CODE, code_args, _CODE_LIMIT)
            reached_count = code_calls[0]["reached_count"] if code_calls else 0
            for row in code_calls:
                del row["reached_count"]
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
                return {"status": "limited"}
            raise

    owner_scope = [{"owner_index": row["owner_number"], "node_id": row["node_id"],
                    "process_key": row["process_key"], "host_pid": row["host_pid"]}
                   for row in verified]
    return {"status": "ok", "data": {
        "owners": len(verified), "owner_scope": owner_scope,
        "activities": activities, "sockets": sockets, "code_calls": code_calls,
        "limits": {"activities_omitted": activities_omitted, "sockets_omitted": sockets_omitted,
                   "code_calls_omitted": code_calls_omitted, "code_reach_limited": reached_count >= _CODE_REACH_LIMIT,
                   "code_scope": "bounded_static_call_sample", "code_call_depth": _CODE_DEPTH + 1},
    }}

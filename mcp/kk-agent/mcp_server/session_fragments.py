"""Bounded read-only aggregates for process-owned Schema v13 session fragments."""
from __future__ import annotations

from contextlib import closing
import json
import re
import sqlite3
import time


MAX_OWNERS = 12
MAX_PREVIEWS = 3
_PREVIEW_CANDIDATES = 24
_PREVIEW_CHARS = 800
_HTTP_LINE = re.compile(r"^(?:(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE) [^\s]+ (HTTP/1\.[01])|(HTTP/1\.[01]) ([1-5][0-9]{2})(?: .*)?)$")
_RPC_FIELDS = ("method", "params", "id", "result", "error")
_JSON_TYPES = {str: "문자열", int: "숫자", float: "숫자", bool: "불리언", type(None): "null"}


def _safe_excerpt(value: str) -> str | None:
    """Project observed textual structure without displaying arbitrary keys or values."""
    if not value:
        return None
    first = value.split("\n", 1)[0].rstrip("\r")
    if match := _HTTP_LINE.fullmatch(first):
        method, request_version, response_version, status = match.groups()
        return f"{method} [경로 가림] {request_version}" if method else f"{response_version} {status}"
    try:
        parsed = json.loads(value)
    except (ValueError, RecursionError):
        return None
    if isinstance(parsed, dict):
        fields = []
        version = parsed.get("jsonrpc")
        if isinstance(version, str) and version in {"1.0", "2.0"}:
            fields.append(f'\"jsonrpc\": \"{version}\"')
            for field in _RPC_FIELDS:
                if field in parsed:
                    item = parsed[field]
                    shape = (f"배열 항목 {len(item)}개" if isinstance(item, list) else
                             f"객체 필드 {len(item)}개" if isinstance(item, dict) else _JSON_TYPES.get(type(item), "값"))
                    fields.append(f'\"{field}\": [{shape} 가림]')
        hidden = len(parsed) - len(fields)
        if hidden:
            fields.append(f"[나머지 필드 {hidden}개 가림]")
        return "{ " + ", ".join(fields) + " }" if fields else "{}"
    if isinstance(parsed, list):
        return f"[JSON 배열 항목 {len(parsed)}개 가림]"
    return None


def _text(value, label):
    if value is None:
        return None
    if not isinstance(value, str) or not 1 <= len(value) <= 160 or any(ord(ch) < 32 for ch in value):
        raise ValueError(f"Invalid {label}")
    return value


def read_fragments(path, *, pid=None, process_name=None, node=None, process_key=None, pod=None,
                   preview=False, timeout_s=4):
    """One stable SQLite snapshot. Payload blobs never enter the result."""
    process_name, node, process_key, pod = (_text(value, label) for value, label in
                                            ((process_name, "process name"), (node, "node"),
                                             (process_key, "process key"), (pod, "pod")))
    if pid is not None and (type(pid) is not int or not 1 <= pid <= 2147483647):
        raise ValueError("Invalid PID")
    if type(preview) is not bool or (process_key and not node) or not (pid or process_name or process_key):
        raise ValueError("A process identity, PID, or process name is required")

    end = time.monotonic() + timeout_s
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=timeout_s)) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.set_progress_handler(lambda: int(time.monotonic() >= end), 1000)
        db.execute("BEGIN")
        if db.execute("PRAGMA user_version").fetchone()[0] != 13:
            return {"status": "unsupported_schema"}
        run = db.execute("SELECT view_state FROM analysis_runs ORDER BY started_at DESC LIMIT 1").fetchone()
        if run is None or run["view_state"] != "complete":
            return {"status": "not_ready"}
        try:
            owners = _owners(db, pid, process_name, node, process_key, pod)
            if not owners:
                return {"status": "process_not_found"}
            if len(owners) > MAX_OWNERS or (pid is not None and len(owners) != 1):
                return {"status": "ambiguous_process"}
            return _fragments(db, owners, preview)
        except sqlite3.OperationalError as error:
            if getattr(error, "sqlite_errorcode", None) == sqlite3.SQLITE_INTERRUPT:
                return {"status": "limited"}
            raise


def _owners(db, pid, name, node, key, pod):
    conditions = []
    args = []
    for value, column in ((pid, "host_pid"), (node, "node_id"), (key, "process_key"), (pod, "pod_uid")):
        if value is not None:
            conditions.append(f"{column} = ?")
            args.append(value)
    if name is not None:
        prefix = name.encode("utf-8")[:15].decode("utf-8", errors="ignore")
        if name == prefix:
            conditions.append("comm = ?")
            args.append(name)
        else:
            conditions.append("comm = ? AND (exe_path = ? OR substr(exe_path, -length(?) - 1) = '/' || ?)")
            args.extend((prefix, name, name, name))
    query = f"""
        SELECT node_id, process_key, host_pid, comm, pod_uid
        FROM processes WHERE {' AND '.join(conditions)}
        ORDER BY node_id, host_pid, process_key LIMIT ?
    """
    return [dict(row) for row in db.execute(query, (*args, MAX_OWNERS + 1))]


def _fragments(db, owners, preview):
    pairs = ", ".join("(?, ?)" for _ in owners)
    parameters = [value for owner in owners for value in (owner["node_id"], owner["process_key"])]
    cte = f"WITH owner(node_id, process_key) AS (VALUES {pairs}) "
    from_scope = """
        FROM owner CROSS JOIN sessions s
        ON s.node_id = owner.node_id AND s.process_key = owner.process_key
    """
    aggregate = db.execute(cte + """
        SELECT
            COUNT(*) AS fragments, COUNT(b.sha256) AS stored_fragments,
            COALESCE(SUM(b.raw_length < s.byte_length), 0) AS shorter_fragments,
            COALESCE(SUM(EXISTS (
                SELECT 1 FROM socket_owners o
                JOIN sockets t ON t.node_id = o.node_id AND t.sock_addr_be = o.sock_addr_be
                WHERE o.node_id = s.node_id AND o.sock_addr_be = s.sock_addr_be
                  AND o.process_key = s.process_key AND (s.fd IS NULL OR s.fd = o.fd)
            )), 0) AS socket_bound_fragments
        """ + from_scope + " LEFT JOIN content_blobs b ON b.sha256 = s.content_sha256", parameters).fetchone()
    sources = db.execute(cte + """
        SELECT s.source_kind, s.protocol, s.direction, s.temporal_state, COUNT(*) AS count
        """ + from_scope + """
        GROUP BY s.source_kind, s.protocol, s.direction, s.temporal_state
        ORDER BY count DESC, s.source_kind, s.protocol LIMIT 12
        """, parameters).fetchall()
    previews = []
    if preview:
        candidates = db.execute(cte + """
            SELECT s.session_id, s.node_id, s.host_pid, s.protocol, s.temporal_state,
                   substr(s.preview_text, 1, ?) AS preview
            """ + from_scope + """
            JOIN content_blobs b ON b.sha256 = s.content_sha256
            WHERE b.raw_length > 0 AND length(s.preview_text) BETWEEN 1 AND ?
            ORDER BY CASE WHEN lower(s.protocol) IN ('json', 'http', 'http2') THEN 0 ELSE 1 END,
                     s.node_id, s.host_pid, s.session_id LIMIT ?
            """, (*parameters, _PREVIEW_CHARS, _PREVIEW_CHARS, _PREVIEW_CANDIDATES))
        for candidate in candidates:
            excerpt = _safe_excerpt(candidate["preview"])
            if excerpt is None:
                continue
            previews.append({key: candidate[key] for key in ("session_id", "node_id", "host_pid", "protocol", "temporal_state")})
            previews[-1]["excerpt"] = excerpt
            if len(previews) >= MAX_PREVIEWS:
                break
    return {"status": "ok", "owners": owners, **dict(aggregate), "sources": [dict(row) for row in sources],
            "analyst_previews": previews}

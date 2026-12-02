"""Compare two release CLIs on independently published results of the same captures.

Only the Python standard library is required. Run with --help for the arguments.
Each executable receives a standalone analysis.db, with no dumps or exported packs.
"""

import argparse
import collections
import contextlib
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import sqlite3
import statistics
import subprocess
import tempfile
import time


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=True,
                                     separators=(",", ":")).encode()).hexdigest()


def file_sha(path):
    with path.open("rb") as stream:
        h = hashlib.sha256()
        while block := stream.read(1024 * 1024):
            h.update(block)
        return h.hexdigest()


def opened(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)


def table(db, name):
    return bool(db.execute("SELECT 1 FROM sqlite_schema WHERE name=?", [name]).fetchone())


def as_db(path):
    path = Path(path).resolve()
    if path.is_dir():
        path /= "analysis.db"
    if path.name != "analysis.db" or not path.is_file():
        raise ValueError(f"Missing published analysis.db: {path}")
    wal = Path(str(path) + "-wal")
    if wal.exists() and wal.stat().st_size:
        raise ValueError(f"Copy needs a checkpointed database: {path}")
    with contextlib.closing(opened(path)) as db:
        marker = db.execute("SELECT value FROM storage_state WHERE key='view_state'").fetchone()
        if marker != ("complete",):
            raise ValueError(f"Unpublished result: {path}")
    return path


@contextlib.contextmanager
def standalone(path):
    with tempfile.TemporaryDirectory(prefix="query_eval_", dir=path.parent.parent) as directory:
        dest = Path(directory) / "analysis.db"
        os.link(path, dest)
        yield dest


def describe(path):
    with contextlib.closing(opened(path)) as db:
        if is_v12(db) and db.execute("SELECT count(*) FROM main.capture_nodes WHERE node_id!='__cluster__'").fetchone()[0] > 1:
            inputs = db.execute("SELECT node_id||':'||input_id AS input_id,input_kind,file_path,size_bytes,sha256,capture_status,"
                                "captured_started_at,captured_ended_at FROM main.inputs ORDER BY input_id").fetchall()
        else:
            inputs = db.execute("SELECT input_id,input_kind,file_path,size_bytes,sha256,capture_status,"
                                "captured_started_at,captured_ended_at FROM inputs ORDER BY input_id").fetchall()
        runs = [r[0] for r in db.execute("SELECT run_id FROM analysis_runs")]
        if table(db, "node_local_analysis_runs"):
            runs += [r[0] for r in db.execute("SELECT run_id FROM node_local_analysis_runs")]
        return {"db_path": str(path), "schema_version": db.execute("PRAGMA user_version").fetchone()[0],
                "size_bytes": path.stat().st_size, "mtime_ns": path.stat().st_mtime_ns,
                "input_count": len(inputs), "inputs_signature": digest(inputs), "run_ids": sorted(set(runs))}


def show(exe, db, args):
    start = time.perf_counter_ns()
    proc = subprocess.run([str(exe), "show", "-o", str(db), "--json", *args],
                          capture_output=True, check=False, timeout=600)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    if proc.returncode:
        return None, {"exit": proc.returncode, "error": proc.stderr.decode(errors="replace").strip()[:500]}, elapsed
    return json.loads(proc.stdout), None, elapsed


def normalize(value, run_ids):
    if isinstance(value, list):
        return [normalize(v, run_ids) for v in value]
    if isinstance(value, dict):
        return {k: normalize(v, run_ids) for k, v in value.items()}
    if isinstance(value, str):
        for run in run_ids:
            if run:
                value = value.replace(run, "<analysis-run>")
    return value


def normalized(view, value, meta):
    value = normalize(value, meta["run_ids"])
    if view == "summary":
        for key in ("started_at", "ended_at", "schema_version"):
            value.pop(key, None)
    return value


def differences(a, b, path="$", out=None):
    """Report concrete difference paths; do not copy secrets from fixture payloads."""
    if out is None:
        out = []
    if len(out) >= 12 or a == b:
        return out
    if isinstance(a, dict) and isinstance(b, dict):
        for key in sorted(set(a) | set(b)):
            if key not in a or key not in b:
                out.append({"path": f"{path}.{key}", "present_in": "main" if key in a else "feature"})
            else:
                differences(a[key], b[key], f"{path}.{key}", out)
            if len(out) >= 12:
                break
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append({"path": path, "main_count": len(a), "feature_count": len(b)})
        for n, (left, right) in enumerate(zip(a, b)):
            differences(left, right, f"{path}[{n}]", out)
            if len(out) >= 12:
                break
    else:
        safe_value = lambda v: v if v is None or isinstance(v, (bool, int, float)) else {"digest": digest(v)}
        out.append({"path": path, "main": safe_value(a), "feature": safe_value(b)})
    return out


def shape(value):
    if isinstance(value, list):
        return {"rows": len(value)}
    if isinstance(value, dict):
        info = {"collections": {k: len(v) for k, v in value.items() if isinstance(v, list)}}
        if isinstance(value.get("counts"), dict):
            info["counts"] = value["counts"]
        return info
    return {"type": type(value).__name__}


def equality(view, values, errors, metadata):
    if any(errors):
        return {"status": "error", "errors": errors}
    a, b = (normalized(view, v, m) for v, m in zip(values, metadata))
    result = {"status": "equal" if a == b else "different", "main": shape(a), "feature": shape(b),
              "main_sha256": digest(a), "feature_sha256": digest(b)}
    if a != b:
        if isinstance(a, list) and isinstance(b, list) and sorted(map(digest, a)) == sorted(map(digest, b)):
            result["status"] = "row_order_only"
        result["differences"] = differences(a, b)
    return result


def is_v12(db):
    return db.execute("PRAGMA user_version").fetchone()[0] >= 12


def scopes(db):
    if is_v12(db):
        nodes = [r[0] for r in db.execute("SELECT node_id FROM main.capture_nodes WHERE node_id!='__cluster__' ORDER BY node_id")]
        if len(nodes) > 1:
            return [(n, "") for n in nodes]
        return [(None, "")]
    if table(db, "node_local_inputs"):
        return [(r[0], "node_local_") for r in db.execute("SELECT node_id FROM capture_nodes ORDER BY node_id")]
    return [(None, "")]


def plans(command, db):
    # Every primary main show variant except the requested removal (attack) is
    # represented here. The baseline executable's own help is checked below.
    result = {v: [v] for v in ("summary", "nodes", "containers", "account-chains", "image-flows", "pods",
                               "diff", "secrets", "control-sockets", "share-host", "between", "chains",
                               "requests", "sessions", "drift", "timeline")}
    result["pods.controllers"] = ["pods", "--controllers"]
    result["share-host.sharing"] = ["share-host", "--kind", "sharing"]
    result["share-host.access"] = ["share-host", "--kind", "access"]
    for view in result:
        if view not in ("summary", "nodes"):
            result[view] += ["--limit", "8"]
    pod_row = db.execute("SELECT pod_uid,node_name,coalesce(json_extract(dossier_json,'$.runtime_objects[0].address'),"
                         "json_extract(dossier_json,'$.runtime_objects[0].object_id')) AS object_selector "
                         "FROM pod_dossiers ORDER BY object_selector IS NULL,pod_uid,node_name LIMIT 1").fetchone()
    if pod_row:
        uid, node, object_selector = pod_row
        result["pod"] = ["pod", uid, "--node", node, "--section", "boundary", "--limit", "8"]
        result["memory"] = ["memory", object_selector or "0x", "--node", node, "--pod", uid, "--limit", "8"]
    for node, prefix in scopes(db):
        if is_v12(db) and table(db, "kernel_structures"):
            where = " AND node_id=?" if node else ""
            hit = db.execute(f"SELECT hex(address_be) FROM main.kernel_structures WHERE type_key='task_struct'{where} ORDER BY address_be LIMIT 1",
                             [node] if node else []).fetchone()
            if hit:
                result["structure"] = ["structure", "task_struct", hit[0], "--field", "pid"] + (["--node", node] if node else [])
                break
        if not table(db, prefix + "decoded_structure_fields"):
            continue
        join = " AND o.source_node_id=t.source_node_id" if node else ""
        where = " AND o.source_node_id=?" if node else ""
        hit = db.execute(f"SELECT hex(o.address_be) FROM {prefix}structure_obs o JOIN {prefix}type_layout t "
                         f"ON o.layout_id=t.layout_id{join} WHERE t.type_key='task_struct'{where} ORDER BY o.address_be LIMIT 1",
                         [node] if node else []).fetchone()
        if hit:
            result["structure"] = ["structure", "task_struct", hit[0], "--field", "pid"] + (["--node", node] if node else [])
            break
    text = subprocess.check_output([str(command), "show", "--help"], text=True)
    section = text.split("Commands:", 1)[1].split("Options:", 1)[0]
    supported = sorted(set(re.findall(r"^  ([a-z][a-z-]*)\s", section, re.MULTILINE)) - {"help"})
    missing = sorted(set(supported) - {args[0] for args in result.values()} - {"attack"})
    return result, supported, missing


def sqlite_work(db):
    node, prefix = scopes(db)[0]
    scope_col = "node_id" if is_v12(db) else "source_node_id"
    scope = f"{scope_col}=? AND " if node else ""
    args = [node] if node else []
    fd_tbl = "main.kernel_fds" if is_v12(db) else f"{prefix}kernel_fds"
    fd = db.execute(f"SELECT host_pid,fd FROM {fd_tbl} WHERE {scope}1 ORDER BY host_pid,fd LIMIT 1", args).fetchone()
    query = {}
    if fd:
        query["fd_owner"] = (f"SELECT host_pid,fd,file_address,path,kind FROM {fd_tbl} "
                             f"WHERE {scope}host_pid=? AND fd=? ORDER BY id", [*args, *fd])
    if is_v12(db) and table(db, "kernel_structures"):
        ks_scope = "node_id=? AND " if node else ""
        address = db.execute(f"SELECT type_key,address_be FROM main.kernel_structures WHERE {ks_scope}1 ORDER BY type_key,address_be LIMIT 1", args).fetchone()
        if address:
            query["kernel_structure_address"] = (
                f"SELECT hex(address_be),layout_id FROM main.kernel_structures WHERE {ks_scope}type_key=? AND address_be=?",
                [*args, *address],
            )
    elif table(db, prefix + "structure_obs"):
        address = db.execute(f"SELECT capture_id,address_be FROM {prefix}structure_obs WHERE {scope}address_space='kernel_virtual' "
                             "AND owner_key='kernel' ORDER BY capture_id,address_be LIMIT 1", args).fetchone()
        if address:
            query["kernel_structure_address"] = (f"SELECT hex(address_be),layout_id FROM {prefix}structure_obs "
                f"WHERE {scope}capture_id=? AND address_space='kernel_virtual' AND owner_key='kernel' AND address_be=? "
                "ORDER BY layout_id", [*args, *address])
    return query


def new_work(db):
    node, pre = scopes(db)[0]
    v12 = is_v12(db)
    node_arg = ["--node", node] if node else []
    scope_col = "node_id" if v12 else "source_node_id"
    condition = f"{scope_col}=? AND " if node else ""
    args = [node] if node else []
    cli = {"sources": ["memory", "--limit", "8", *node_arg],
           "fields": ["memory", "--fields", "--type", "sock", "--field", "sk_filter", "--limit", "8", *node_arg]}
    if v12 and table(db, "kernel_socket_filters"):
        cli["filters"] = ["memory", "--filters", "--limit", "8", *node_arg]
    sql = {}
    src_table = "main.inputs" if v12 else f"{pre}memory_sources"
    if not table(db, src_table.split(".")[-1]):
        return {}, {}
    source = db.execute(f"SELECT input_id FROM {src_table} WHERE {condition}address_space='process_virtual' "
                     "AND inventory_status IN ('complete','partial') ORDER BY input_id LIMIT 1", args).fetchone()
    if table(db, pre + "function_flow_views") or v12:
        cli["flow"] = ["flow", "--limit", "8", *node_arg]
    if source:
        core = source[0]
        if table(db, pre + "memory_resource_files"):
            object_scope = f" AND o.{scope_col}=f.{scope_col}" if node else ""
            if v12:
                item = db.execute(
                    f"SELECT input_id,fd_number FROM main.memory_resource_files f WHERE {condition}"
                    f"target_type IS NOT NULL ORDER BY EXISTS(SELECT 1 FROM main.memory_resource_bindings b "
                    f"WHERE b.node_id=f.node_id AND b.verified_fd_row_id=f.fd_row_id AND b.object_id IS NOT NULL) DESC,input_id,fd_number LIMIT 1", args
                ).fetchone()
            else:
                item = db.execute(
                    f"SELECT input_id,fd_number FROM {pre}memory_resource_files f WHERE {condition}"
                    f"target_type IS NOT NULL ORDER BY EXISTS(SELECT 1 FROM {pre}memory_resource_objects o "
                    f"WHERE o.fd_row_id=f.fd_row_id{object_scope}) DESC,input_id,fd_number LIMIT 1", args
                ).fetchone()
            if item:
                core, fd = item
                cli["resources"] = ["memory", "--resources", "--input", core, "--fd", str(fd), *node_arg]
                res_tbl = "main.memory_resource_files" if v12 else f"{pre}memory_resource_files"
                sql["resource_fd"] = (f"SELECT fd_number,status,target_type,target_address FROM {res_tbl} "
                                       f"WHERE {condition}input_id=? AND fd_number=?", [*args, core, fd])
        for mode in ("threads", "notes", "mappings", "gaps"):
            cli[mode] = ["memory", "--input", core, "--" + mode, "--limit", "8", *node_arg]
        if v12:
            segment = db.execute(
                f"SELECT region_index,coalesce(file_size,0) FROM main.memory_regions WHERE {condition}"
                "input_id=? AND region_kind='elf_pt_note' AND coalesce(file_size,0)>0 ORDER BY region_index LIMIT 1",
                [*args, core],
            ).fetchone()
        else:
            segment = db.execute(f"SELECT segment_index,stored_size FROM {pre}elf_note_segments "
                                 f"WHERE {condition}input_id=? AND stored_size>0 ORDER BY segment_index LIMIT 1",
                                 [*args, core]).fetchone()
        if segment:
            index, size = segment
            cli["note_bytes"] = ["memory", "--input", core, "--notes", "--region", str(index),
                                 "--address", "0", "--length", str(min(32, size)), *node_arg]
        ext_tbl = "main.memory_extents" if v12 else f"{pre}memory_extents"
        reg_tbl = "main.memory_regions" if v12 else f"{pre}memory_regions"
        note_filter = "AND region_index IN (SELECT region_index FROM main.memory_regions WHERE " + condition + "input_id=? AND region_kind!='elf_pt_note') " if v12 else ""
        part = db.execute(
            f"SELECT region_index,relative_offset,byte_length FROM {ext_tbl} "
            f"WHERE {condition}input_id=? AND status='stored' {note_filter}ORDER BY region_index,relative_offset LIMIT 1",
            ([*args, core, *args, core] if v12 else [*args, core]),
        ).fetchone()
        if part:
            index, offset, size = part
            addr = db.execute(f"SELECT start_address FROM {reg_tbl} WHERE {condition}input_id=? AND region_index=?",
                              [*args, core, index]).fetchone()[0]
            cli["core_bytes"] = ["memory", "--input", core, "--region", str(index), "--address",
                                 hex(int(addr, 16) + offset), "--length", str(min(64, size)), *node_arg]
    ext_tbl = "main.memory_extents" if v12 else f"{pre}memory_extents"
    reg_tbl = "main.memory_regions" if v12 else f"{pre}memory_regions"
    hit = db.execute(f"SELECT region_index,relative_offset,byte_length FROM {ext_tbl} WHERE {condition}"
                     "input_id='lime:primary' AND status='stored' ORDER BY region_index,relative_offset LIMIT 1", args).fetchone()
    if hit:
        region, offset, size = hit
        start = db.execute(f"SELECT start_address FROM {reg_tbl} WHERE {condition}input_id='lime:primary' AND region_index=?",
                           [*args, region]).fetchone()[0]
        cli["physical_bytes"] = ["memory", "--input", "lime:primary", "--address", hex(int(start, 16)+offset),
                                 "--length", str(min(64, size)), *node_arg]
        if v12:
            sql["physical_extent_bytes"] = (
                f"SELECT CASE WHEN encoding='raw' THEN hex(substr(data,1,?)) ELSE hex(data) END FROM main.memory_extents WHERE {condition}"
                "input_id='lime:primary' AND region_index=? AND relative_offset=?",
                [min(64, size), *args, region, offset],
            )
        else:
            sql["physical_extent_bytes"] = (f"SELECT hex(substr(data,1,?)) FROM {pre}memory_extents WHERE {condition}"
                                            "input_id='lime:primary' AND region_index=? AND relative_offset=?",
                                            [min(64, size), *args, region, offset])
    return cli, sql


def timings(values):
    return {"n": len(values), "p50_ms": statistics.median(values),
            "p95_ms": sorted(values)[math.ceil(.95*len(values))-1], "samples_ms": values}


# Compare these columns across *every* row, independent of CLI pagination.
# Numeric identifiers local to the destination database are intentionally omitted.
OBSERVATIONS = {
    "processes": "target_id task_address host_pid ppid comm starttime_ticks pod_uid container_id match_status",
    "kernel_fds": "host_pid fd file_address kind path inode_address sk_address",
    "kernel_sockets": "sock_address netns_inum family protocol state src_ip src_port dst_ip dst_port unix_path",
    "kernel_files_dcache": "path inode_address inode_number size_bytes cached_pages cached_bytes status",
    "goroutines": "target_id goid g_address status_label top_func_name top_pc stack_lo stack_hi",
    "runtime_objects": "target_id address type_name object_kind status",
    "runtime_resource_bindings": "target_id fd_number binding_kind object_id resource_id status confidence",
    "pod_inventory": "node_name pod_uid pod_name pod_namespace pod_ip state netns_inum live_proc_count dead_slab_count",
    "horizontal_relations": "relation_kind tier src_node src_pod_uid src_endpoint dst_node dst_pod_uid dst_endpoint service_vip",
    "session_buffers": "node_name pod_uid host_pid protocol direction source_kind fd local_endpoint remote_endpoint byte_length",
    "secret_lineage": "secret_kind sha256_prefix jwt_service_account origin_node origin_pod_uid sighting_count",
    "container_drift_files": "node_name pod_uid host_pid path inode_address drift_kind recovered_bytes sha256",
    "cross_layer_chains": "chain_kind src_pod_uid src_pid src_fd src_endpoint dst_pod_uid dst_pid dst_fd dst_endpoint confidence",
}


def fingerprints(db):
    values = {}
    if is_v12(db):
        nodes = [r[0] for r in db.execute("SELECT node_id FROM main.capture_nodes WHERE node_id!='__cluster__' ORDER BY node_id")]
        cluster = len(nodes) > 1
        op_scope = "__cluster__" if cluster else nodes[0]
        sources = {
            "processes": ("main.processes", "1=1"),
            "kernel_fds": ("main.kernel_fds", "1=1"),
            "kernel_sockets": ("main.kernel_socket_entries", "socket_lifecycle='live'"),
            "kernel_files_dcache": ("main.kernel_files", "origin_kind='dcache'"),
            "goroutines": ("main.goroutines", "1=1"),
            "runtime_objects": ("main.runtime_objects", "1=1"),
            "runtime_resource_bindings": ("main.memory_resource_bindings", "1=1"),
        }
        node_scoped = set(sources)
        for name, names in OBSERVATIONS.items():
            cols = names.split()
            if name in node_scoped:
                tbl, cond = sources[name]
                columns = (["node_id"] if cluster else []) + cols
                select = (["node_id"] if cluster else []) + cols
                if cluster and name == "processes":
                    select = [
                        ("CASE WHEN target_id LIKE node_id||':%' THEN substr(target_id, length(node_id)+2) ELSE target_id END AS target_id"
                         if c == "target_id" else c)
                        for c in select
                    ]
                    order = ",".join(str(i + 1) for i in range(len(select)))
                else:
                    order = ",".join(select)
                sql = f"SELECT {','.join(select)} FROM {tbl} WHERE {cond} ORDER BY {order}"
                params = []
            else:
                columns = cols
                select = cols
                order = ",".join(select)
                sql = f"SELECT {','.join(select)} FROM main.{name} WHERE scope_key=? ORDER BY {order}"
                params = [op_scope]
            h = hashlib.sha256()
            count = 0
            for row in db.execute(sql, params):
                fields = [{"blob_hex": value.hex()} if isinstance(value, bytes) else value for value in row]
                h.update(json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode())
                h.update(b"\n")
                count += 1
            out_cols = (["source_node_id"] if cluster and name in node_scoped else []) + cols
            values[name] = {"columns": out_cols, "table": tbl if name in node_scoped else f"main.{name}", "rows": count, "sha256": h.hexdigest()}
        return values
    has_local = table(db, "node_local_processes")
    for name, names in OBSERVATIONS.items():
        local = has_local and name in {"processes", "kernel_fds", "kernel_sockets", "kernel_files_dcache",
                                       "goroutines", "runtime_objects", "runtime_resource_bindings"}
        source = ("node_local_" if local else "") + name
        if not table(db, source):
            values[name] = {"status": "missing"}
            continue
        columns = (["source_node_id"] if local else []) + names.split()
        select = ",".join(columns)
        h = hashlib.sha256()
        count = 0
        for row in db.execute(f"SELECT {select} FROM {source} ORDER BY {select}"):
            fields = [{"blob_hex": value.hex()} if isinstance(value, bytes) else value for value in row]
            h.update(json.dumps(fields, ensure_ascii=True, separators=(",", ":")).encode())
            h.update(b"\n")
            count += 1
        values[name] = {"columns": columns, "table": source, "rows": count, "sha256": h.hexdigest()}
    return values


def measure(callables, samples):
    for call in callables:
        call()
    results = [[] for _ in callables]
    for n in range(samples):
        order = range(len(callables)) if n % 2 == 0 else reversed(range(len(callables)))
        for i in order:
            results[i].append(callables[i]())
    return [timings(row) for row in results]


def sql_probe(db, work):
    statement, parameters = work
    plan = [row[3] for row in db.execute("EXPLAIN QUERY PLAN " + statement, parameters)]
    rows = db.execute(statement, parameters).fetchall()

    def run():
        start = time.perf_counter_ns()
        db.execute(statement, parameters).fetchall()
        return (time.perf_counter_ns() - start) / 1e6

    arguments = [v.hex() if isinstance(v, bytes) else v for v in parameters]
    return {
        "sql": statement, "parameters": arguments, "plan": plan,
        "rows": len(rows), "value_sha256": digest(rows),
    }, run


def cli_sample(executable, catalog, command):
    def run():
        _, error, elapsed = show(executable, catalog, command)
        if error:
            raise ValueError(error)
        return elapsed
    return run


def cli_timings(labels, calls, samples):
    try:
        return dict(zip(labels, measure(calls, samples)))
    except (ValueError, subprocess.TimeoutExpired) as error:
        return {"status": "unavailable", "error": str(error)}


def new_shape(name, value):
    info = shape(value)
    if name == "resources":
        info["typed_rows"] = sum(row["status"] == "typed_private_data" for row in value)
        info["object_links"] = sum(len(row["go_objects"]) for row in value)
        info["types"] = sorted({row["target_type"] for row in value if row["target_type"]})
        info["observations"] = [{
            "pid": row["host_pid"], "fd": row["fd"], "resource": row["target_type"],
            "go_types": sorted({o["type_name"] for o in row["go_objects"] if o.get("type_name")}),
            "fields": {f["member"]: f["value"] for f in row["fields"]
                       if f["member"] in ("head", "tail", "count", "id", "ring_size")},
        } for row in value]
    if name == "threads":
        info["sampled_threads"] = len(value)
        info["threads_with_function"] = sum(bool(t["functions"]) for t in value)
        info["threads_with_go_stack"] = sum(bool(t["go_stack_matches"]) for t in value)
    if name in ("physical_bytes", "core_bytes"):
        info["requested_bytes"] = value["length"]
        info["returned_bytes"] = sum(c["length"] for c in value["chunks"] if c["bytes_hex"] is not None)
    if name == "fields":
        info["states"] = dict(collections.Counter(field["status"] for field in value))
    return info


def compare(case, exes, paths, args):
    metadata = [describe(path) for path in paths]
    if metadata[0]["inputs_signature"] != metadata[1]["inputs_signature"]:
        raise ValueError(f"{case}: input identities differ; check capture paths, sizes, and recorded hashes")
    for path, entry in zip(paths, metadata):
        entry["sha256_before_queries"] = file_sha(path)

    report = {
        "case": case, "main_catalog": metadata[0], "feature_catalog": metadata[1],
        "views": {}, "new_views": {}, "legacy": {},
        "cli_timing": {}, "sql_timing": {}, "new_sql_timing": {},
    }
    with contextlib.ExitStack() as stack:
        copies = [stack.enter_context(standalone(path)) for path in paths]
        dbs = [stack.enter_context(contextlib.closing(opened(path))) for path in copies]
        tasks, supported, missing = plans(exes[0], dbs[0])
        report["main_help_commands"] = supported
        report["not_exercised"] = missing
        new_commands, new_sql = new_work(dbs[1])

        if args.phase != "timing":
            old_rows, new_rows = (fingerprints(db) for db in dbs)
            report["all_row_checks"] = {
                name: {
                    "equal": (left.get("columns") == new_rows[name].get("columns")
                              and left.get("rows") == new_rows[name].get("rows")
                              and left.get("sha256") == new_rows[name].get("sha256"))
                    if "rows" in left and "rows" in new_rows[name] else None,
                    "main": left, "feature": new_rows[name],
                }
                for name, left in old_rows.items()
            }
            for view, command in tasks.items():
                before, main_error, _ = show(exes[0], copies[0], command)
                after, feature_error, _ = show(exes[1], copies[1], command)
                feature = equality(view, (before, after), (main_error, feature_error), metadata)
                report["views"][view] = {"arguments": command, **feature}
                legacy, legacy_error, _ = show(exes[1], copies[0], command)
                report["legacy"][view] = equality(
                    view, (before, legacy), (main_error, legacy_error), (metadata[0], metadata[0])
                )

            for name, command in new_commands.items():
                value, error, _ = show(exes[1], copies[1], command)
                info = new_shape(name, value) if error is None else {}
                report["new_views"][name] = {"arguments": command, "shape": info, "error": error}

            _, err, _ = show(exes[0], copies[1], ["summary"])
            report["old_cli_reads_new_db"] = {"success": err is None, "error": err}
            report["excluded_attack_mapping"] = {}
            for index, name in enumerate(("old", "new")):
                value, error, _ = show(exes[index], copies[index], ["attack", "--limit", "1"])
                report["excluded_attack_mapping"][name] = {"error": error, "shape": shape(value)}

        if args.phase != "parity":
            for name in ("summary", "between", "structure", "memory"):
                if name not in tasks:
                    continue
                calls = [cli_sample(exe, db, tasks[name]) for exe, db in zip(exes, copies)]
                report["cli_timing"][name] = cli_timings(("main", "feature"), calls, args.samples)
            for name in ("physical_bytes", "resources", "threads"):
                if name not in new_commands:
                    continue
                call = cli_sample(exes[1], copies[1], new_commands[name])
                report["cli_timing"]["new_" + name] = cli_timings(("feature",), [call], args.samples)

            queries = [sqlite_work(db) for db in dbs]
            for name in sorted(queries[0].keys() & queries[1].keys()):
                probes = [sql_probe(db, query[name]) for db, query in zip(dbs, queries)]
                times = measure([run for _, run in probes], args.sql_samples)
                report["sql_timing"][name] = {
                    key: {**plan, **timing}
                    for key, (plan, _), timing in zip(("main", "feature"), probes, times)
                }
                baseline, feature = [probe[0] for probe in probes]
                report["sql_timing"][name]["same_parameters"] = baseline["parameters"] == feature["parameters"]
                report["sql_timing"][name]["same_rows"] = baseline["value_sha256"] == feature["value_sha256"]
            for name, work in new_sql.items():
                plan, run = sql_probe(dbs[1], work)
                report["new_sql_timing"][name] = {**plan, **measure([run], args.sql_samples)[0]}

    for path, before in zip(paths, metadata):
        if (path.stat().st_mtime_ns, path.stat().st_size) != (before["mtime_ns"], before["size_bytes"]):
            raise RuntimeError(f"Result database changed during comparison: {path}")
        before["sha256_after_queries"] = file_sha(path)
        if before["sha256_before_queries"] != before["sha256_after_queries"]:
            raise RuntimeError(f"Database hash changed during comparison: {path}")
    return report


def proc_value(path, key):
    source = Path(path)
    if source.is_file():
        for line in source.read_text().splitlines():
            label, _, value = line.partition(":")
            if label.strip() == key:
                return value.strip()
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--main-bin", required=True, type=Path)
    parser.add_argument("--feature-bin", required=True, type=Path)
    parser.add_argument("--case", action="append", nargs=3, metavar=("NAME", "MAIN_DB", "FEATURE_DB"), required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--phase", choices=["all", "parity", "timing"], default="all")
    parser.add_argument("--samples", type=int, default=7)
    parser.add_argument("--sql-samples", type=int, default=101)
    args = parser.parse_args()
    if min(args.samples, args.sql_samples) < 3:
        parser.error("Use at least three measured samples")

    exes = [v.resolve(strict=True) for v in (args.main_bin, args.feature_bin)]
    result = {
        "environment": {
            "platform": platform.platform(), "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version, "cpu_count": os.cpu_count(),
            "cpu_model": proc_value("/proc/cpuinfo", "model name"),
            "mem_total": proc_value("/proc/meminfo", "MemTotal"),
            "cpu_affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None,
            "executables": [{"path": str(exe), "sha256": file_sha(exe)} for exe in exes],
        },
        "phase": args.phase, "warmup": 1, "samples": args.samples, "sql_samples": args.sql_samples,
        "p95": "nearest rank",
        "cli_measurement": "fresh process; includes JSON stdout; Python JSON decode after timing",
        "sql_measurement": "one read-only connection per catalog, prepared statement cache warmed; fetch all matched rows",
        "comparison": ("both JSON documents; normalize actual analysis run IDs; ignore summary schema_version, "
                       "started_at and ended_at; keep array order"),
        "results": [],
    }
    for name, left, right in args.case:
        print(f"Comparing {name}", flush=True)
        result["results"].append(compare(name, exes, [as_db(left), as_db(right)], args))
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temp = args.output.with_suffix(args.output.suffix + ".tmp")
        temp.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        temp.replace(args.output)
    for row in result["results"]:
        statuses = collections.Counter(v["status"] for v in row["views"].values())
        print(row["case"], dict(statuses), flush=True)


if __name__ == "__main__":
    main()

"""요약표 (digest): counts computed by code from the whole rrudrok result.

rrudrok returns rows; it does not return totals or breakdowns in JSON. Before
this module, rr-agent asked rrudrok for one page (limit=30), cut that page to
12 KB and let the model generalize from what was left ("30 pods, all dead"
for a run with 27 pods, one of them a target). Now the service asks rrudrok
for every row (--all), counts here, orders the rows, and only then cuts the
page that is shown. The digest is small and is never cut.

Only counts, category values (state, kind, protocol) and pod identities are
taken. No payloads, previews or secret values.
"""
from __future__ import annotations

from collections import Counter

# Category fields counted for each list view, in display order (rrudrok Schema v13 rows).
GROUPS = {
    "pods": ("state",),
    "processes": ("lifecycle", "exec_layer"),
    "drift": ("drift_kind",),
    "secrets": ("secret_kind",),
    "sessions": ("protocol", "source_kind"),
    "between": ("relation_kind", "flow_category"),
    "sockets": ("protocol", "state"),
    "timeline": ("temporal_state", "entry_kind"),
    "activities": ("verb", "temporal_state"),
    "indicators": ("indicator_kind", "source_table", "ip_scope"),
    "host-accesses": ("access_kind", "severity"),
    "diff": ("diff_category", "severity"),
    "code": ("dialect", "status"),
    "log": ("level",),
    "find": ("entity_kind",),
    "anomalies": ("anomaly_kind",),
    "goroutines": ("status_label",),
    "diagnostics": ("severity", "stage"),
    "conntrack": ("protocol",),
    "buffers": ("buffer_kind", "direction"),
    "carved": ("artifact_kind",),
    "files": ("fs_type", "status"),
    "open-files": ("kind",),
    "objects": ("object_kind", "category"),
    "namespaces": ("ns_kind",),
    "bindings": ("runtime_family", "resource_kind", "binding_kind"),
    "vmas": ("perms",),
}
# Views whose rows belong to a pod: count rows per pod as well.
BY_POD = ("processes", "drift", "secrets", "sessions", "between", "host-accesses", "code", "buffers",
          "open-files", "objects", "vmas")
# Lists inside one pod (rrudrok `show pod`), by rr-agent section. rrudrok
# 27204e2 returns the whole dossier; rr-agent keeps the section's lists.
POD_LISTS = {
    "tree": ("processes",),
    "net": ("peer_relations", "sockets"),
    "sessions": ("sessions",),
    "secrets": ("secrets",),
    "drift": ("drift_files",),
    "host-access": ("host_accesses",),
    "activities": ("activities",),
    "diff": ("replica_differences",),
}
# The overview (no section) shows these lists; the rest are counted.
POD_OVERVIEW = ("processes", "peer_relations", "drift_files")


def shown_lists(view: str, selector: dict | None) -> tuple:
    if view != "pod":
        return ()
    section = (selector or {}).get("section") or ""
    keys = [k for s in str(section).split(",") for k in POD_LISTS.get(s, ())]
    return ("pod", *(keys or POD_OVERVIEW))


ALL_POD_LISTS = ("processes", "peer_relations", "sockets", "sessions", "secrets", "drift_files", "host_accesses",
                 "activities", "replica_differences")


def pod_part(data, section):
    """The dossier with only the asked section's lists (all of them counted elsewhere)."""
    if not isinstance(data, dict):
        return data
    keys = [k for s in str(section or "").split(",") for k in POD_LISTS.get(s, ())] or list(POD_OVERVIEW)
    return {key: value for key, value in data.items() if not isinstance(value, list) or key in keys}


# Run counts shown by the summary screen, in order (TableCountSummary keys).
SUMMARY_COUNTS = ("processes", "sockets", "peer_relations", "sessions", "secrets", "drift_files", "host_accesses",
                  "indicators", "activities", "code_units", "goroutines", "runtime_objects", "carved_artifacts",
                  "data_buffers", "conntrack")
TOP = 8  # categories or pods listed per breakdown; the rest are summed as "기타"


def _text(value, limit=80):
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return None
    text = " ".join(str(value).split())
    return text[:limit] if text else None


def pod_label(row: dict, prefix: str = "") -> str | None:
    """namespace/name of the pod a row belongs to; None when unnamed."""
    if not isinstance(row, dict):
        return None
    ns = _text(row.get(prefix + "pod_namespace"), 63)
    name = _text(row.get(prefix + "pod_name"), 120)
    if name and "/" not in name and ns:
        return f"{ns}/{name}"
    return name


def pod_node(row: dict) -> str:
    """Use the node identity for grouping, with the legacy name as fallback."""
    return _text(row.get("node_id"), 128) or _text(row.get("node_name"), 128) or "(노드 미기록)"


def pod_dump_count(row: dict) -> int | None:
    for key in ("target_dump_count", "target_count"):
        count = row.get(key)
        if type(count) is int and count >= 0:
            return count
    return None


def _count(values) -> dict:
    """Counter as an ordered dict: most common first, then '기타'."""
    counter = Counter(v for v in values if v is not None)
    common = counter.most_common(TOP)
    out = {key: n for key, n in common}
    rest = sum(counter.values()) - sum(out.values())
    if rest:
        out["기타"] = rest
    return out


def _get(data: dict, dotted: str):
    value = data
    for part in dotted.split("."):
        value = value.get(part) if isinstance(value, dict) else None
    return value


def _rows_by_pod(rows, view):
    prefix = "src_" if view == "between" else ""
    labels = []
    for row in rows:
        if view == "secrets":
            label = pod_label(row, "origin_") or _text(row.get("origin_pod_name"), 120)
        else:
            label = pod_label(row, prefix)
        labels.append(label or "(파드 미상)")
    return _count(labels)


# ---- row order ----------------------------------------------------------
def pod_rank(row: dict) -> tuple:
    """Same preference as rrudrok's own pod selector: pods with dumps, then
    pods with live processes, then named pods, then the rest."""
    dumps = pod_dump_count(row) or 0
    live = row.get("live_proc_count") if type(row.get("live_proc_count")) is int else 0
    state = str(row.get("state") or "").lower()
    return (dumps <= 0, live <= 0, "dead" in state or "residual" in state, not row.get("pod_name"))


def _process_row(row):
    if isinstance(row, dict) and isinstance(row.get("process"), dict):
        return {**row, **row["process"]}
    return row


def _pid_of(row):
    proc = _process_row(row)
    return (proc.get("host_pid"), proc.get("ppid")) if isinstance(proc, dict) else (None, None)


def tree_order(rows: list) -> list:
    """Processes parent first, children under it (by PID): a lineage, not a flat list.

    Rows whose parent is not in the list start a new branch (12-01 RS04: "계보"
    showed processes without their parents)."""
    pids = {_pid_of(r)[0] for r in rows}
    children = {}
    roots = []
    for row in rows:
        pid, ppid = _pid_of(row)
        (children.setdefault(ppid, []) if ppid in pids and ppid != pid else roots).append(row)
    key = lambda r: (_pid_of(r)[0] if type(_pid_of(r)[0]) is int else 1 << 62)  # noqa: E731
    out, seen = [], set()

    def walk(row):
        if id(row) in seen:
            return
        seen.add(id(row))
        out.append(row)
        for child in sorted(children.get(_pid_of(row)[0], []), key=key):
            walk(child)
    for row in sorted(roots, key=key):
        walk(row)
    out.extend(r for r in rows if id(r) not in seen)  # a PID cycle: keep every row
    return out


_DRIFT_RANK = {kind: n for n, kind in enumerate((
    "memfd_fileless", "identity_mismatch", "modified_exec_vma", "unlinked_artifact", "host_socket_mount",
    "overlay_upper_artifact", "tmpfs_artifact", "volume_artifact", "encrypted_artifact",
    "writable_container_artifact",  # Earlier v13 databases used this undivided kind.
    "temporary_archive", "host_build_artifact", "oci_image_document",
    "host_persistence_config"))}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _drift_key(row):
    if not isinstance(row, dict):
        return (99, True)
    return (_DRIFT_RANK.get(str(row.get("drift_kind")), 50), row.get("unlinked") is not True)


def _secret_key(row):
    if not isinstance(row, dict):
        return (True,) * 3
    return (row.get("holder_mismatch") is not True, row.get("cross_pod_spread") is not True,
            row.get("cross_node_spread") is not True)


def _indicator_key(row):
    kind = str(row.get("indicator_kind")) if isinstance(row, dict) else ""
    return {"sha256": 0, "url": 1, "domain": 2}.get(kind, 3)


def indicator_reputation_counts(rows):
    reports = (_get(row, "reputation.last_analysis_stats") for row in rows)
    stored = [stats for stats in reports if isinstance(stats, dict)]
    if not stored:
        return {}
    flagged = sum(any(type(stats.get(key)) is int and stats[key] > 0 for key in ("malicious", "suspicious"))
                  for stats in stored)
    return {"with_reputation": len(stored), "malicious_or_suspicious": flagged}


def _filter_signature(row):
    if isinstance(row, dict) and type(row.get("insn_count")) is int and row["insn_count"] >= 0:
        return (_text(row.get("filter_kind"), 30) or "unknown", row["insn_count"])
    return None


def _filter_digest(rows):
    """Summarize captured instruction counts even when detail rows are paginated."""
    counts = Counter()
    nodes = {}
    for row in rows:
        signature = _filter_signature(row)
        if signature is None:
            continue
        _, instructions = signature
        counts[instructions] += 1
        node = _text(row.get("node_name") or row.get("node_id"), 60)
        if node:
            nodes.setdefault(instructions, set()).add(node)
    order = sorted(counts, key=lambda n: (counts[n], -n))
    return {
        "filter_total": len(rows),
        "filter_lengths": [
            {"instructions": n, "count": counts[n], "nodes": sorted(nodes.get(n, ()))[:TOP]}
            for n in order[:TOP]
        ],
        "other_filter_lengths": max(0, len(order) - TOP),
    }


def is_saved_reputation_view(view: str, options) -> bool:
    return view == "indicators" and "with_reputation" in (options or ())


def order(view: str, rows: list, *, options=None) -> list:
    """Important rows first, so the first page shows them. Stable otherwise.
    RS01 (12-02, v13): 442 of 546 drift rows were host_persistence_config;
    the memfd and identity rows were behind them."""
    if view == "processes":
        return tree_order(rows)
    if view == "pods":
        return sorted(rows, key=lambda row: pod_rank(row) if isinstance(row, dict) else (True,) * 4)
    if view in ("drift", "drift_files"):
        return sorted(rows, key=_drift_key)
    if view in ("secrets",):
        return sorted(rows, key=_secret_key)
    if view in ("host-accesses", "host_accesses", "diff", "replica_differences"):
        return sorted(rows, key=lambda r: _SEVERITY_RANK.get(str(r.get("severity")).lower(), 5) if isinstance(r, dict) else 9)
    if view == "indicators":
        if is_saved_reputation_view(view, options):
            return rows  # The analyzer ranks saved reports before paginating.
        return sorted(rows, key=_indicator_key)
    if view == "sockets":
        signatures = Counter(signature for row in rows if (signature := _filter_signature(row)) is not None)
        if signatures:
            def rarity(row):
                signature = _filter_signature(row)
                return (signatures[signature], -signature[1]) if signature else (len(rows) + 1, 0)
            return sorted(rows, key=rarity)
    return rows


# ---- digest -------------------------------------------------------------
def summarize(view: str, data, selector: dict | None = None) -> dict:
    """The counts for one view. Never raises on an unexpected shape."""
    try:
        if view == "summary" and isinstance(data, dict):
            return _summary(data)
        if view == "pod" and isinstance(data, dict):
            return _pod(data, (selector or {}).get("section"))
        if view == "nodes" and isinstance(data, list):
            return _nodes(data)
        if view == "code" and isinstance(data, dict) and "pseudocode" in data:
            return _code_unit(data)
        if isinstance(data, list):
            if view == "sockets" and "filters" in ((selector or {}).get("option") or ()):
                nested = [f for row in data if isinstance(row, dict) and isinstance(row.get("filters"), list)
                          for f in row["filters"] if isinstance(f, dict)]
                combined = bool((selector or {}).get("kind") or (selector or {}).get("query")
                                or "timewait" in ((selector or {}).get("option") or ()))
                if combined:
                    return {**_list(view, data), **_filter_digest(nested)}
                return {"total": len(data), "socket_filter_list": True, **_filter_digest(data)}
            return _list(view, data)
        if isinstance(data, dict):
            return {"lists": _lists(data)}
    except (TypeError, ValueError, AttributeError):
        pass
    return {}


def pod_counts(rows):
    """Count identities in a complete legacy list, using the native pod criteria."""
    uids, active, targets = set(), set(), set()
    for row in rows:
        uid = row.get("pod_uid") if isinstance(row, dict) else None
        if not isinstance(uid, str) or not uid.strip():
            continue
        uids.add(uid)
        if row.get("state") == "active" or type(row.get("live_proc_count")) is int and row["live_proc_count"] > 0:
            active.add(uid)
        if row.get("state") == "target" or (pod_dump_count(row) or 0) > 0:
            targets.add(uid)
    return {"observations": len(rows), "unique_uids": len(uids), "active_uids": len(active),
            "target_uids": len(targets)}


def native_pod_counts(page):
    counts = page.get("pod_counts")
    fields = ("observations", "unique_uids", "active_uids", "target_uids")
    if not isinstance(counts, dict) or any(type(counts.get(key)) is not int or counts[key] < 0 for key in fields):
        return None
    if (counts["observations"] != page["total"] or counts["unique_uids"] > counts["observations"]
            or max(counts["active_uids"], counts["target_uids"]) > counts["unique_uids"]):
        return None
    return {key: counts[key] for key in fields}


def _list(view, rows):
    if view == "processes":
        rows = [_process_row(row) for row in rows]
    out = {"total": len(rows)}
    groups = {}
    for key in GROUPS.get(view, ()):
        values = [_text(row.get(key), 60) if isinstance(row, dict) else None for row in rows]
        if any(v is not None for v in values):
            groups[key] = _count(values)
    if groups:
        out["groups"] = groups
    if view == "pods":
        out["pod_counts"] = pod_counts(rows)
        node_counts = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            node = pod_node(row)
            counts = node_counts.setdefault(node, {"observations": 0, "with_dumps": 0, "dump_unrecorded": 0})
            dumps = pod_dump_count(row)
            counts["observations"] += 1
            counts["with_dumps"] += dumps is not None and dumps > 0
            counts["dump_unrecorded"] += dumps is None
        out["with_dumps"] = sum(counts["with_dumps"] for counts in node_counts.values())
        # Keep the digest bounded even for clusters much larger than the displayed page.
        nodes = sorted(node_counts, key=lambda node: (-node_counts[node]["with_dumps"],
                                                      -node_counts[node]["observations"], node))
        out["by_node"] = {node: node_counts[node] for node in nodes[:TOP]}
        out["node_groups"] = len(nodes)
        out["live"] = sum(1 for r in rows if isinstance(r, dict) and type(r.get("live_proc_count")) is int and r["live_proc_count"] > 0)
        out["unnamed"] = sum(1 for r in rows if isinstance(r, dict) and not r.get("pod_name"))
        # Pods from earlier experiments on the same nodes stay in kernel memory
        # (12-01 RS04: 32 dead pods from other namespaces); the namespace
        # breakdown shows that at a glance.
        namespaces = _count(_text(r.get("pod_namespace"), 63) or "(네임스페이스 미상)" for r in rows if isinstance(r, dict))
        if len(namespaces) > 1:
            out["namespaces"] = namespaces
        names = Counter(pod_label(r) for r in rows if isinstance(r, dict) and r.get("pod_name"))
        repeated = {name: n for name, n in names.items() if name and n > 1}
        if repeated:
            out["same_name"] = repeated
    if view in BY_POD and rows:
        out["by_pod"] = _rows_by_pod(rows, view)
    dicts = [r for r in rows if isinstance(r, dict)]
    if view == "indicators":
        out.update(indicator_reputation_counts(dicts))
    if view == "drift":
        out["unlinked"] = sum(1 for r in dicts if r.get("unlinked") is True)
    if view == "secrets":
        out["cross_pod"] = sum(1 for r in dicts if r.get("cross_pod_spread") is True)
        if any("cross_node_spread" in r for r in dicts):
            out["cross_node"] = sum(1 for r in dicts if r.get("cross_node_spread") is True)
        out["holder_mismatch"] = sum(1 for r in dicts if r.get("holder_mismatch") is True)
    if view == "processes":
        flagged = [r for r in dicts if process_flags(r)]
        if flagged:
            out["flagged"] = [{"pid": r.get("host_pid"), "comm": _text(r.get("comm"), 40), "flags": process_flags(r),
                               "pod": pod_label(r)} for r in flagged[:TOP]]
            out["flagged_total"] = len(flagged)
    if view == "code":
        out["processes"] = _count(f"{_text(r.get('comm'), 40) or '?'} (pid {r.get('host_pid')})" for r in dicts)
    if view == "activities":
        out["subjects"] = _count(_text(r.get("subject_label"), 60) for r in dicts)
    return out


# What makes a process row stand out (ProcessView flags).
_PROCESS_FLAGS = (("spoofed_comm", "이름 위장"), ("exe_unlinked", "실행 파일 삭제됨"), ("cred_differs", "권한 바뀜"))


def process_flags(row) -> list:
    return [label for key, label in _PROCESS_FLAGS if isinstance(row, dict) and row.get(key) is True]


def _summary(data):
    counts = data.get("counts") if isinstance(data.get("counts"), dict) else {}
    out = {"status": _text(data.get("overall_status"), 30), "counts": {}}
    for key, value in (("nodes", data.get("total_nodes")), ("pods", data.get("unique_pods")),
                       ("pod_observations", data.get("pod_observations"))):
        if type(value) is int:
            out["counts"][key] = value
    out["counts"].update({key: counts[key] for key in SUMMARY_COUNTS if type(counts.get(key)) is int})
    diagnostics = data.get("diagnostic_counts") if isinstance(data.get("diagnostic_counts"), dict) else {}
    counts_known = {k: v for k, v in diagnostics.items() if type(v) is int}
    if counts_known:
        out["diagnostics"] = {k: v for k, v in counts_known.items() if v} or counts_known
    nodes = data.get("nodes") if isinstance(data.get("nodes"), list) else []
    if nodes:
        out["capture"] = [{"node": _text(n.get("node_name") or n.get("node_id"), 60), "policy": _text(n.get("capture_policy"), 40),
                           "status": _text(n.get("overall_status"), 30),
                           "kernel": _text(n.get("kernel_release"), 60), "pods": n.get("pod_count"),
                           "processes": n.get("process_count"), "started": _text(n.get("capture_started_at"), 40),
                           "finished": _text(n.get("capture_ended_at"), 40)}
                          for n in nodes[:4] if isinstance(n, dict)]
    return out


def _lists(data, keys=None):
    found = {}
    for key in keys or [k for k, v in data.items() if isinstance(v, list)]:
        value = _get(data, key)
        if isinstance(value, list):
            found[key] = len(value)
    return found


def _pod(data, section):
    pod = data.get("pod") if isinstance(data.get("pod"), dict) else {}
    out = {"pod": {"label": pod_label(pod) or _text(pod.get("pod_uid"), 64), "uid": _text(pod.get("pod_uid"), 64),
                   "state": _text(pod.get("state"), 40), "dumps": pod.get("target_dump_count"),
                   "node": _text(pod.get("node_name"), 60), "ip": _text(pod.get("pod_ip"), 60)}}
    sections = [s for s in str(section).split(",") if s in POD_LISTS] if section else []
    out["section"] = ",".join(sections) if sections else None
    out["lists"] = _lists(data, list(ALL_POD_LISTS))  # every list counted, whatever is shown
    if not sections or "net" in sections:
        relations = data.get("peer_relations") if isinstance(data.get("peer_relations"), list) else []
        if relations:
            own = out["pod"]["uid"]
            peers = []
            for rel in relations:
                if not isinstance(rel, dict):
                    continue
                side = "dst_" if not own or rel.get("src_pod_uid") == own else "src_"
                peers.append(pod_label(rel, side) or _text(rel.get(side + "endpoint"), 60) or "(상대 미상)")
            out["peers"] = _count(peers)
    if not sections or "tree" in sections:
        procs = [_process_row(p) for p in data.get("processes") or [] if isinstance(p, dict)]
        if procs:
            out["comms"] = _count(_text(p.get("comm"), 40) for p in procs)
            layers = _count(_text(p.get("exec_layer"), 30) for p in procs)
            if layers:
                out["exec_layers"] = layers
            flagged = [p for p in procs if process_flags(p)]
            if flagged:
                out["flagged"] = [{"pid": p.get("host_pid"), "comm": _text(p.get("comm"), 40),
                                   "flags": process_flags(p)} for p in flagged[:TOP]]
    for section_name, key, field in (("drift", "drift_files", "drift_kind"), ("activities", "activities", "verb"),
                                     ("secrets", "secrets", "secret_kind"), ("sessions", "sessions", "protocol"),
                                     ("host-access", "host_accesses", "access_kind")):
        if section_name in sections or (not sections and key == "drift_files"):
            rows = [r for r in data.get(key) or [] if isinstance(r, dict)]
            if rows:
                out[key + "_kinds"] = _count(_text(r.get(field), 40) for r in rows)
    return out


def _code_unit(data):
    unit = data.get("unit") if isinstance(data.get("unit"), dict) else {}
    return {"function": _text(unit.get("name"), 120), "process": _text(unit.get("comm"), 40),
            "pid": unit.get("host_pid"), "pod": pod_label(unit), "dialect": _text(unit.get("dialect"), 20),
            "status": _text(data.get("status"), 30), "instructions": data.get("instruction_count"),
            "pseudocode_lines": data.get("pseudocode_lines"), "calls": data.get("call_count"),
            "literals": data.get("literal_count"), "callers": data.get("incoming")}


def _nodes(rows):
    out = {"total": len(rows)}
    for key, label in (("pod_count", "pods"), ("process_count", "processes"), ("input_count", "inputs"),
                       ("activity_count", "activities")):
        values = [r.get(key) for r in rows if isinstance(r, dict) and type(r.get(key)) is int]
        if values:
            out[label] = sum(values)
    return out


# ---- the page that is shown ------------------------------------------------
def page(view: str, data, offset: int, limit: int, *, options=None):
    """The shown slice of an ordered full result. Dict results page each list."""
    if isinstance(data, list):
        return order(view, data, options=options)[offset:offset + limit]
    if isinstance(data, dict):
        out = {}
        for key, value in data.items():
            if isinstance(value, list):
                out[key] = order(key, value)[offset:offset + limit]
            elif isinstance(value, dict) and view == "pod":
                out[key] = {k: (v[offset:offset + limit] if isinstance(v, list) else v) for k, v in value.items()}
            else:
                out[key] = value
        return out
    return data

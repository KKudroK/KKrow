"""Conservative redaction and bounded, content-addressed evidence envelopes."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re

SENSITIVE = re.compile(r"(?i)(?:token|password|passwd|authorization|cookie|private.?key|api.?key|secret|(?:^|[._-])key(?:$|[._-])|key_bytes|key_hex|key_material|plaintext|decrypted_preview|raw_bytes|payload|buffer|content_hex)")
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
ASSIGNMENT = re.compile(r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|token|api[_-]?key|secret)[A-Za-z0-9_]*)\s*[:=]\s*[^\r\n,;]+")
HEADERS = re.compile(r"(?im)\b(authorization|proxy-authorization|cookie|set-cookie)\s*:\s*[^\r\n]+")
PEM = re.compile(r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----", re.S)


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def redact(value, roots=(), *, secret_context=False):
    if isinstance(value, dict):
        label = " ".join(str(value.get(k, "")) for k in ("label", "name", "kind", "category", "type"))
        secret = secret_context or bool(SENSITIVE.search(label))
        out = {}
        for k, v in value.items():
            # Preserve secret identity, hash and provenance, never its actual contents.
            safe_metadata = k in {"kind", "category", "type", "name", "label", "id", "secret_id", "secret_kind", "origin_source", "token_id", "sha256", "key_sha256", "key_label", "decrypted_status", "decrypted_basis", "evidence", "source", "confidence", "status", "process_key", "object_key", "thread_key", "capture_id", "container_key", "buffer_id", "buffer_kind"}
            safe_metadata = safe_metadata or (k == "payload_hash_verified" and type(v) is bool)
            safe_metadata = safe_metadata or (type(v) in {int,float,bool} and (k.endswith(("_count","_bytes","_length")) or k in {"secrets","session_buffers","tls_buffers","key_objects"}))
            if (SENSITIVE.search(k) and not safe_metadata) or "preview" in k.lower() or k in {"raw_value","raw","raw_data"} or (secret and k in {"value", "text", "bytes", "hex", "data", "preview"}):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact(v, roots, secret_context=secret and k not in {"evidence", "source", "decrypted_basis"})
        return out
    if isinstance(value, list):
        out=[]
        for i,v in enumerate(value):
            previous=value[i-1] if i else None
            secret_argument=isinstance(previous,str) and previous.startswith("-") and (SENSITIVE.search(previous.lstrip("-")) or previous in {"--auth","--credential"})
            out.append("[REDACTED]" if secret_argument else redact(v,roots,secret_context=secret_context))
        return out
    if isinstance(value, str):
        if value[:1] in {"{","["}:
            try:
                return json.dumps(redact(json.loads(value),roots),ensure_ascii=False)
            except (json.JSONDecodeError,RecursionError):
                pass
        text = PEM.sub("[REDACTED PRIVATE KEY]", value)
        text = JWT.sub("[REDACTED JWT]", text)
        text = HEADERS.sub(lambda m:m.group(1)+": [REDACTED]",text)
        text = re.sub(r"(?i)(https?://)[^/@\s]+@",r"\1[REDACTED]@",text)
        text = ASSIGNMENT.sub(lambda m: m.group(1)+"=[REDACTED]", text)
        text = re.sub(r"(?i)\bBearer\s+\S+", "Bearer [REDACTED]", text)
        for root in sorted(map(str, roots), key=len, reverse=True):
            if root:
                text = text.replace(root, "[LOCAL_PATH]").replace(root.replace("\\", "/"), "[LOCAL_PATH]")
        return text
    return value


# Long provenance fields dropped from shown rows when the rows would not fit
# otherwise. The evidence hash still covers the complete rrudrok result.
# "conditions": an ATT&CK row's rule checks, 1.8–2.6 KB each; 4 techniques
# showed as "4건 중 3건". "data_artifacts", "payload_summary": up to 2.9 KB of a
# chain row; the 연결 근거 screen showed "15건 중 8건" (12-01 RS01).
HEAVY = ("basis", "decrypted_basis", "sightings", "api_usage", "stack_argv", "active_syscalls", "code_anomalies",
         "environ", "conditions", "data_artifacts", "payload_summary",
         # rrudrok Schema v13 (27204e2): JSON blobs and nested provenance lists.
         "detail_json", "evidence", "frames", "summary_json", "host_mounts", "containers", "sources", "filters",
         "findings")
_MIN_ROWS = 10


_STRUCTURED_METADATA = {
    "buffers": frozenset(("buffer_id", "node_id", "buffer_kind", "direction", "temporal_state",
                          "host_pid", "comm", "pod_uid", "pod_name", "byte_length")),
    "carved": frozenset(("carve_id", "node_id", "artifact_kind", "byte_length", "pod_uid", "process_key")),
    "objects": frozenset(("object_id", "node_id", "type_name", "object_kind", "category",
                          "pod_uid", "pod_name", "host_pid")),
}
_SIGHTING_FIELDS = frozenset(("node_id", "pod_namespace", "pod_name", "pod_uid", "location_kind", "host_pid"))
_FILTER_FIELDS = frozenset(("node_id", "sock_addr", "filter_index", "prog_addr", "filter_kind", "insn_count",
                             "summary", "content_sha256", "owners"))
_OWNER_FIELDS = frozenset(("process_key", "fd", "host_pid", "pod_uid", "pod_name", "comm"))

_ENDPOINT_FIELDS = {
    "sockets": ("src_ip", "dst_ip"),
    "conntrack": ("orig_src_ip", "orig_dst_ip", "reply_src_ip", "reply_dst_ip"),
    "sessions": ("local_endpoint", "remote_endpoint"),
    "activities": ("object_id", "object_label"),
}
_PRIVATE_NETWORKS = tuple(ipaddress.ip_network(value)
                          for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))
_ENDPOINT_SCOPES = frozenset(("private", "public", "loopback", "link_local", "other"))


def _legacy_endpoint_scope(value):
    """Older CLI builds can still identify special-use addresses unambiguously."""
    if not isinstance(value, str) or len(value) > 96:
        return None
    protocol, _, rest = value.partition(":")
    if protocol in ("tcp", "udp", "sctp"):
        value = rest
    value = value.strip()
    port = ""
    if value.startswith("["):
        address, closing, tail = value[1:].partition("]")
        if not closing or (tail and not re.fullmatch(r":[0-9]{1,5}", tail)):
            return None
        port = tail.removeprefix(":")
        value = address
    elif value.count(":") == 1 and "." in value.split(":", 1)[0]:
        value, port = value.split(":")
        if not re.fullmatch(r"[0-9]{1,5}", port):
            return None
    if port and int(port) > 65535:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    address = getattr(address, "ipv4_mapped", None) or address
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link_local"
    if any(address in network for network in _PRIVATE_NETWORKS):
        return "private"
    return None


def _with_endpoint_scopes(view, row):
    fields = _ENDPOINT_FIELDS[view]
    if view == "activities" and row.get("object_kind") != "endpoint":
        return row
    native = row.get("endpoint_scopes")
    native = native if isinstance(native, dict) else {}
    scopes = {}
    for key in fields:
        if not isinstance(row.get(key), str) or not row[key]:
            continue
        scope = native.get(key)
        if not isinstance(scope, str) or scope not in _ENDPOINT_SCOPES:
            scope = _legacy_endpoint_scope(row[key])
        if scope:
            scopes[key] = scope
    return {**row, "endpoint_scopes": scopes} if scopes else row


def _fields(row, keys):
    return {key: value for key, value in row.items() if key in keys}


def _filter_metadata(row):
    info = _fields(row, _FILTER_FIELDS)
    if isinstance(info.get("summary"), str):
        info["summary"] = info["summary"][:200]
    if isinstance(info.get("owners"), list):
        info["owners"] = [_fields(owner, _OWNER_FIELDS) for owner in info["owners"][:3] if isinstance(owner, dict)]
    return info


def view_metadata(view, value, selector=None):
    """Project new structured views before evidence, console, or sandbox output."""
    if isinstance(value, list):
        return [view_metadata(view, item, selector) for item in value]
    if view in _STRUCTURED_METADATA:
        if not isinstance(value, dict):
            return {}
        # Buffer text and derived JSON can store credentials in arbitrary
        # fields. Limit output to observed provenance, even in projected rows.
        fields = _fields(value, _STRUCTURED_METADATA[view])
        return {k: v[:200] if isinstance(v, str) else v
                for k, v in fields.items() if isinstance(v, (str, int, float, bool))}
    if not isinstance(value, dict):
        return value
    options = (selector or {}).get("option") or ()
    if view == "sockets" and "filters" in options:
        if "filter_index" in value or "insn_count" in value:
            return _filter_metadata(value)
        if isinstance(value.get("filters"), list):
            filters = [_filter_metadata(item) for item in value["filters"][:4] if isinstance(item, dict)]
            return {**value, "filters": filters, "filter_count": len(value["filters"])}
    if view == "secrets" and "sightings" in options and isinstance(value.get("sightings"), list):
        sightings = [_fields(item, _SIGHTING_FIELDS) for item in value["sightings"][:4] if isinstance(item, dict)]
        return {**value, "sightings": sightings}
    if view in _ENDPOINT_FIELDS:
        return _with_endpoint_scopes(view, value)
    if view == "indicators":
        table, row_id = value.get("source_table"), value.get("source_key")
        if isinstance(table, str) and table and isinstance(row_id, str) and 0 < len(row_id) <= 160:
            # source_key is an analyst-visible row identifier here, never the contents of a key.
            return {**value, "source_ref": {"table": table, "row_id": row_id}}
    return value


def _light(value, keep=()):
    if isinstance(value, dict):
        return {k: _light(v, keep) for k, v in value.items() if k not in HEAVY or k in keep}
    if isinstance(value, list):
        return [_light(v, keep) for v in value]
    return value


def _prefix(items, budget):
    kept = []
    for item in items:
        if len(canonical(kept + [item])) > budget:
            break
        kept.append(item)
    return kept


def _shrink(value: dict, budget: int, depth=0, protect=()):
    """Cut a dict's lists (longest first) until it fits; never return a byte prefix.

    A pod dossier is a dict of lists (processes, relations, sockets, ...): a
    15.6 KB dossier used to come back as only {"bytes_total": 15612}. Lists
    in protect (the ones the screen numbers) are cut last."""
    value = dict(value)
    for _ in range(60):
        size = len(canonical(value))
        if size <= budget:
            return value
        sizes = {key: len(canonical(item)) for key, item in value.items()}
        others = {k: n for k, n in sizes.items() if k not in protect and n > 64}
        key = max(others or sizes, key=(others or sizes).get)
        item = value[key]
        if isinstance(item, list) and len(item) > 1:
            value[key] = item[:len(item) // 2]
        elif isinstance(item, dict) and depth < 2 and sizes[key] > 64:
            value[key] = _shrink(item, max(32, sizes[key] - (size - budget)), depth + 1)
        elif sizes[key] > 64:
            value[key] = {"omitted_bytes": sizes[key]}
        else:
            break
    return value if len(canonical(value)) <= budget else None


def bounded(value, budget: int, protect=(), keep=()):
    if len(canonical(value)) <= budget:
        return value, False
    if isinstance(value, list):
        kept = _prefix(value, budget)
        if len(kept) < min(len(value), _MIN_ROWS):
            # Keep more rows rather than every provenance field of a few rows.
            light = _prefix(_light(value, keep), budget)
            if len(light) > len(kept):
                kept = light
        if kept:
            return kept, True
        if value and isinstance(value[0], dict):
            first = _shrink(_light(value[0], keep), budget - 2, protect=keep)
            if first is not None:
                return [first], True
    if isinstance(value, dict):
        shrunk = _shrink(_light(value, keep), budget, protect=(*protect, *keep)) if protect or keep else None
        shrunk = shrunk or _shrink(value, budget) or _shrink(_light(value, keep), budget)
        if shrunk is not None:
            return shrunk, True
    # A structured prefix is explicitly partial, never parsed back as full evidence.
    prefix = canonical(value)[:max(0, budget - 100)].decode("utf-8", errors="ignore")
    return {"partial_json_preview": prefix, "bytes_total":len(canonical(value))}, True


def _bounded_code_detail(value, budget, protect):
    """Keep the bounded CFG and its original line references atomic."""
    if len(canonical(value)) <= budget:
        return value, False
    base = dict(value)
    flow = base.pop("code_flow")
    protect = (*protect, "unit", "pseudocode", "code_sites")
    # Reserve room for the sidecar's key, payload and separating comma.
    space = budget - len(canonical({"code_flow": flow})) + 1
    if space > 0:
        shaped, _ = bounded(base, space, protect=protect)
        unit = shaped.get("unit") if isinstance(shaped, dict) else None
        if (isinstance(unit, dict) and isinstance(unit.get("unit_id"), str)
                and isinstance(shaped.get("pseudocode"), list) and shaped["pseudocode"]):
            return {**shaped, "code_flow": flow}, True
    # If the configured budget is too small for both, preserve the ordinary
    # function view. Do not emit only half a cross-referenced graph.
    shaped, _ = bounded(base, budget, protect=protect)
    return shaped, True


DIGEST_BYTES = 4000


def _redact_counts(value, roots=()):
    """Mask text in a digest without field-name rules.

    Digest keys are category values and pod names ({"wire_payload": 4}), not
    field names: the key rule would hide the count of a protocol called
    wire_payload (11-30 EC2). Text inside keys and values is still masked."""
    if isinstance(value, dict):
        return {(redact(k, roots) if isinstance(k, str) else k): _redact_counts(v, roots) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_counts(v, roots) for v in value]
    return redact(value, roots) if isinstance(value, str) else value


def _bounded_digest(value: dict) -> dict:
    value = dict(value or {})
    for key in ("capture", "same_name", "by_pod", "peers", "comms", "engines_not_ok"):
        if len(canonical(value)) <= DIGEST_BYTES:
            break
        value.pop(key, None)
    if len(canonical(value)) <= DIGEST_BYTES:
        return value
    return {key: value[key] for key in ("total", "pod_counts", "partial", "known_total", "digest_rows", "group_counts") if key in value}


def shape(run_id: str, view: str, data, budget: int, roots=(), selector=None, summary=None, raw=None, protect=()) -> dict:
    """One evidence envelope.

    data is the shown page; raw (when given) is the complete rrudrok result the
    page and the digest (summary) were taken from. The hash covers raw."""
    raw_hash = digest(raw if raw is not None else data)
    safe = redact(view_metadata(view, data, selector), roots, secret_context=view == "secrets")
    table = _redact_counts(_bounded_digest(summary), roots) if summary else None
    space = max(budget // 2, budget - len(canonical(table))) if table else budget
    options = (selector or {}).get("option") or ()
    keep = ("filters",) if view == "sockets" and "filters" in options else ()
    if view == "secrets" and "sightings" in options:
        keep = ("sightings",)
    if view == "code" and isinstance(safe, dict) and isinstance(safe.get("code_flow"), dict):
        safe, truncated = _bounded_code_detail(safe, space, protect)
    else:
        safe, truncated = bounded(safe, space, protect=protect, keep=keep)
    scope = {"run_id":run_id,"view":view,"selector":selector or {},"sha256":raw_hash}
    envelope = {"id":"E-"+digest(scope)[:16],"run_id":run_id,"view":view,"selector":selector or {},"data":safe,"sha256":raw_hash,"truncated":truncated,"interpretation":"rrudrok observation; presence does not establish execution or causality"}
    if table is not None:
        table = dict(table)
        if isinstance(safe, list):
            table["shown"] = len(safe)
            table["offset"] = (selector or {}).get("offset", 0)
        envelope["digest"] = table
    return envelope


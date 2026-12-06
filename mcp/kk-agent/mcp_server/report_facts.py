"""Turn stored evidence into the sections of a readable report.

Everything here is fixed code: the same evidence always gives the same
sections. Values are copied from kkrow rows; the only words added are fixed
sentence frames and the port-use table below. No model is called.
"""
from __future__ import annotations

import ipaddress
import json
import re
from typing import Any

# Common uses of well-known ports. A label says what the port is usually used
# for; it is not a lookup of the remote server.
PORT_USES = {
    22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 2375: "Docker API", 2379: "etcd",
    3333: "채굴(Stratum)", 6443: "쿠버네티스 API", 6667: "IRC", 6697: "IRC", 8080: "HTTP",
    8443: "HTTPS", 10250: "kubelet", 14444: "채굴(Stratum)",
}
METADATA_ADDRESSES = {"169.254.169.254": "클라우드 메타데이터"}

VIEW_NAMES = {
    "summary": "요약", "nodes": "노드", "pods": "파드", "pod": "파드 상세", "processes": "프로세스",
    "sockets": "소켓", "between": "통신 관계", "sessions": "세션", "secrets": "비밀정보",
    "tampering": "변조 흔적", "host-accesses": "호스트 접근", "indicators": "지표", "activities": "행위",
    "timeline": "타임라인", "log": "커널 로그", "find": "전체 검색", "files": "파일", "code": "코드",
    "bindings": "자원 연결", "goroutines": "고루틴", "objects": "객체", "buffers": "버퍼",
}

_ENDPOINT = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})(?!\d)")
_PID = re.compile(r"\b(?:pid[ =:]?)(\d{1,7})\b", re.I)
_POD_IN_LABEL = re.compile(r"\bpod=([^,)\s]+)")
# kkrow temporal_state: in_progress (going on at capture), retained (its process or
# socket still existed at capture), residual (left over after it ended).
TEMPORAL_WORDS = {"in_progress": "진행 중", "retained": "수집 시점에 남아 있음", "residual": "끝난 뒤 남은 흔적"}
_TEMP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")
_HIDDEN_SELECTOR_KEYS = {"offset", "limit", "fields", "page"}


def _rows(evidence: dict) -> list[dict]:
    data = evidence.get("data")
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    if isinstance(data, dict):
        for key in ("rows", "items", evidence.get("view")):
            if isinstance(key, str) and isinstance(data.get(key), list):
                return [row for row in data[key] if isinstance(row, dict)]
    return []


def row_total(evidence: dict):
    digest = evidence.get("digest")
    if isinstance(digest, dict) and type(digest.get("total")) is int:
        return digest["total"]
    data = evidence.get("data")
    return len(data) if isinstance(data, list) else None


def selector_text(selector: Any) -> str:
    if not isinstance(selector, dict):
        return ""
    parts = []
    for key, value in selector.items():
        if key in _HIDDEN_SELECTOR_KEYS or value in (None, "", [], {}):
            continue
        if isinstance(value, (list, tuple)):
            value = ",".join(str(item) for item in value)
        elif isinstance(value, dict):
            value = json.dumps(value, ensure_ascii=False, sort_keys=True)
        parts.append(f"--{key} {value}")
    text = " ".join(parts)
    return text if len(text) <= 90 else text[:89] + "…"


# Addresses that stay inside a cluster or host. Everything else counts as outside,
# including the documentation ranges (198.51.100.0/24 etc.) that lab scenarios use
# as stand-ins for internet hosts; Python's is_private/is_global would hide those.
_INSIDE = tuple(ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4", "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"))


def outside(ip: Any):
    """'metadata', 'public', or None for addresses inside the cluster or host."""
    if not isinstance(ip, str):
        return None
    if ip in METADATA_ADDRESSES:
        return "metadata"
    try:
        address = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        return None
    if getattr(address, "ipv4_mapped", None):
        address = address.ipv4_mapped
    return None if any(address in network for network in _INSIDE if network.version == address.version) else "public"


def port_use(ip: str, port) -> str:
    if ip in METADATA_ADDRESSES:
        return METADATA_ADDRESSES[ip]
    return PORT_USES.get(port, "") if type(port) is int else ""


def _int(value):
    if type(value) is int:
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _text(value, limit=120) -> str:
    text = "" if value is None else str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


class _Processes:
    """What the evidence says about each process: name, file, parent, pod."""

    def __init__(self):
        self.by_pid: dict[int, dict] = {}

    def note(self, pid, **fields):
        pid = _int(pid)
        if pid is None:
            return
        entry = self.by_pid.setdefault(pid, {"pid": pid})
        for key, value in fields.items():
            if value not in (None, "") and not entry.get(key):
                entry[key] = value

    def label(self, pid):
        entry = self.by_pid.get(pid, {"pid": pid})
        return {"pid": pid, "name": entry.get("exe") or entry.get("comm") or ""}


def collect(evidence: list[dict]) -> dict:
    processes = _Processes()
    pod_names: dict[str, str] = {}
    links: dict[tuple, dict] = {}

    def link(key, item):
        current = links.get(key)
        if current is None:
            links[key] = item
        else:
            current["ids"] += [i for i in item["ids"] if i not in current["ids"]]

    for entry in evidence:
        for row in _rows(entry):
            if entry.get("view") == "processes" or "ppid" in row:
                processes.note(row.get("host_pid"), comm=row.get("comm"), exe=row.get("exe_path"),
                               ppid=_int(row.get("ppid")), parent_comm=row.get("parent_comm"),
                               pod=row.get("pod_name"))
            if row.get("verb") == "clone" and row.get("object_kind") == "process":
                parent, child = _PID.search(str(row.get("subject_label", ""))), _PID.search(str(row.get("object_label", "")))
                detail = row.get("detail_json") if isinstance(row.get("detail_json"), dict) else {}
                pod = _POD_IN_LABEL.search(str(row.get("object_label", "")))
                if parent and child:
                    processes.note(int(parent.group(1)), comm=str(row.get("subject_label", "")).split(" (")[0])
                    processes.note(int(child.group(1)), exe=detail.get("child_exe_path"), ppid=int(parent.group(1)),
                                   comm=str(row.get("object_label", "")).split(" (")[0], pod=pod.group(1) if pod else None)
            for holder in [row, *[o for o in row.get("owners") or [] if isinstance(o, dict)]]:
                if isinstance(holder.get("pod_uid"), str) and isinstance(holder.get("pod_name"), str):
                    pod_names.setdefault(holder["pod_uid"], holder["pod_name"])

    for entry in evidence:
        view, evidence_id = entry.get("view"), entry.get("id")
        for row in _rows(entry):
            if view == "sockets" or ("dst_ip" in row and "state" in row):
                ip, port = row.get("dst_ip"), _int(row.get("dst_port"))
                where = outside(ip)
                if not where:
                    continue
                owners = [o for o in row.get("owners") or [] if isinstance(o, dict)]
                state = _text(row.get("state"), 20) or ("TIME_WAIT" if row.get("is_timewait") else "")
                ended = bool(row.get("is_timewait")) or state.upper() == "TIME_WAIT"
                local = row.get("src_ip") or ""
                if local and _int(row.get("src_port")) is not None:
                    local = f"{local}:{row['src_port']}"
                endpoint = f"{ip}:{port}" if port is not None else ip
                for owner in owners or [None]:
                    pid = _int(owner.get("host_pid")) if owner else None
                    if owner:
                        processes.note(pid, comm=owner.get("comm"), pod=owner.get("pod_name"))
                    pod = (owner or {}).get("pod_name") or pod_names.get(row.get("attributed_pod_uid") or "", "")
                    link(("sock", endpoint, pid, None if pid is not None else local), {
                        "endpoint": endpoint, "ip": ip, "port": port, "use": port_use(ip, port), "where": where,
                        "pid": pid, "pod": pod, "pod_ip": row.get("src_ip") or "", "local": local, "state": state,
                        "live": not ended and state.upper() == "ESTABLISHED", "ended": ended,
                        "verb": "연결 흔적" if ended else "연결", "source": "sockets", "subject": "",
                        "ids": [evidence_id]})
            elif view == "activities" or ("verb" in row and "object_label" in row):
                if row.get("verb") not in ("send", "receive"):
                    continue
                detail = row.get("detail_json") if isinstance(row.get("detail_json"), dict) else {}
                text = " ".join(str(part) for part in (row.get("object_label"), detail.get("remote_endpoint")) if part)
                found = [(ip, int(port)) for ip, port in _ENDPOINT.findall(text) if outside(ip)]
                if not found:
                    continue
                ip, port = found[-1]
                label = str(row.get("subject_label") or "")
                subject = _text(label, 60)
                pid_match = _PID.search(label) if row.get("subject_kind") == "process" else None
                pid = int(pid_match.group(1)) if pid_match else None
                temporal = _text(row.get("temporal_state"), 20)
                live = temporal in ("in_progress", "retained")
                pod_match = _POD_IN_LABEL.search(label)
                pod = pod_names.get(row.get("subject_pod_uid") or "", "") or (pod_match.group(1) if pod_match else "")
                if pid is not None:
                    processes.note(pid, comm=label.split(" (")[0], pod=pod)
                link(("act", f"{ip}:{port}", pid, subject if pid is None else None), {
                    "endpoint": f"{ip}:{port}", "ip": ip, "port": port, "use": port_use(ip, port),
                    "where": outside(ip), "pid": pid, "pod": pod, "pod_ip": "", "local": "",
                    "state": TEMPORAL_WORDS.get(temporal, temporal) + (f" · {_text(row.get('basis'), 30)}" if row.get("basis") else ""),
                    "live": live, "ended": not live,
                    "verb": row.get("verb"), "source": "activities", "subject": subject, "ids": [evidence_id]})

    # A socket and an activity for the same process and address are one link; the socket wins.
    items = []
    for key, item in links.items():
        twin = links.get(("sock", item["endpoint"], item["pid"], None))
        if key[0] == "act" and item["pid"] is not None and twin is not None:
            twin["ids"] += [i for i in item["ids"] if i not in twin["ids"]]
            continue
        items.append(item)
    for item in items:
        if item["pid"] is not None:
            known = processes.by_pid.get(item["pid"], {})
            item["name"] = known.get("exe") or known.get("comm") or ""
            item["pod"] = item["pod"] or known.get("pod") or ""
            item["ppid"] = known.get("ppid")
            item["parent_comm"] = known.get("parent_comm") or ""
    items.sort(key=lambda i: (not i["live"], i["ended"], i["endpoint"], i["pid"] or 0))
    return {"links": items, "processes": processes}


def flow_groups(collected: dict, limit: int = 8) -> list[dict]:
    processes: _Processes = collected["processes"]
    groups: dict[str, dict] = {}
    for item in collected["links"][:limit]:
        pod = item.get("pod") or "파드 미상"
        group = groups.setdefault(pod, {"pod": pod, "pod_ip": "", "parents": [], "branches": []})
        if not group["pod_ip"] and item.get("pod_ip") and not outside(item["pod_ip"]):
            group["pod_ip"] = item["pod_ip"]
        parent = None
        if item.get("ppid"):
            known = processes.by_pid.get(item["ppid"], {})
            parent = {"pid": item["ppid"], "name": known.get("exe") or known.get("comm") or item.get("parent_comm") or ""}
            if parent not in group["parents"]:
                group["parents"].append(parent)
        child = {"pid": item["pid"], "name": item.get("name", "")} if item["pid"] is not None else None
        group["branches"].append({
            "child": child, "subject": item.get("subject", ""),
            "edge1": "실행" if parent and child else ("" if child else "파드 주소"),
            "edge2": item["verb"], "endpoint": item["endpoint"], "use": item["use"],
            "where": item["where"], "state": item["state"], "ids": item["ids"],
            "dashed": item["ended"] and not item["live"],
        })
    return list(groups.values())


def headline(collected: dict, questions: int, evidence_count: int) -> tuple[str, list[str]]:
    links = collected["links"]
    live = [i for i in links if i["live"]]
    if live:
        pods = sorted({i["pod"] for i in live if i["pod"]})
        pids = sorted({i["pid"] for i in live if i["pid"] is not None})
        addresses = sorted({i["endpoint"] for i in live})
        ports = sorted({i["port"] for i in live if type(i["port"]) is int})
        names = [collected["processes"].by_pid.get(pid, {}).get("exe") or "" for pid in pids]
        temp_dir = next((d.rstrip("/") for d in _TEMP_DIRS if names and all(n.startswith(d) for n in names)), "")
        uses = [PORT_USES[p] for p in ports if p in PORT_USES]
        port_text = "·".join(dict.fromkeys(uses)) + " 포트" if uses else "포트 " + "·".join(map(str, ports))
        who = f"{pods[0]} 파드" if len(pods) == 1 else (f"파드 {len(pods)}개" if pods else "")
        what = f"{temp_dir} 실행 파일 {len(pids)}개" if temp_dir else f"프로세스 {len(pids)}개"
        place = f"외부 {port_text}에" if len(addresses) > 1 else f"외부 주소 {addresses[0]}에"
        if pids:
            title = (f"{who}에서 " if who else "") + f"{what}가 {place} 연결돼 있었습니다"
        else:
            title = (f"{who}에서 " if who else "") + f"{place} 열린 연결 {len(live)}건이 있었습니다"
        lede = [f"수집 당시 열려 있던 외부 연결 {len(live)}건" + (f"은 모두 {who}의 프로세스였습니다." if who else "이 있었습니다.")]
        ended = [i for i in links if i["ended"]]
        metadata = [i for i in ended if i["where"] == "metadata"]
        if metadata:
            lede.append(f"클라우드 메타데이터 주소로 간 연결도 끝난 상태({metadata[0]['state'] or 'TIME_WAIT'})로 남아 있었습니다.")
        elif ended:
            lede.append(f"끝난 외부 연결 흔적 {len(ended)}건도 남아 있었습니다.")
        return title, lede
    if links:
        addresses = sorted({i["endpoint"] for i in links})
        return (f"외부 주소 {len(addresses)}곳으로 간 흔적이 남아 있었습니다",
                ["수집 순간에 열려 있던 외부 연결은 근거에 없습니다. 아래 흐름은 끝났거나 커널에 남은 기록입니다."])
    return (f"질문 {questions}개로 근거 {evidence_count}건을 확인했습니다",
            ["모은 근거에는 클러스터 밖 주소와의 연결이 없습니다."])


def cautions(collected: dict, evidence: list[dict], overview: dict | None) -> list[str]:
    notes = []
    links = collected["links"]
    if any(i["source"] == "sockets" and i["ended"] for i in links):
        notes.append("TIME_WAIT 연결은 소유 프로세스가 이미 끝나 주체를 파드 주소로만 알 수 있습니다.")
    if any(i["source"] == "activities" and i["ended"] for i in links):
        notes.append("커널에 남은 연결 기록(conntrack 등)은 보낸 내용과 성공 여부까지 알려 주지 않습니다.")
    if any(entry.get("truncated") for entry in evidence):
        notes.append("길어서 앞부분만 저장한 근거가 있습니다. 부록 표에 표시했습니다.")
    status = (overview or {}).get("overall_status")
    if isinstance(status, str) and status and status != "complete":
        notes.append(f"분석 상태가 {status}입니다. 빠진 수집 범위가 있을 수 있습니다.")
    nodes = (overview or {}).get("total_nodes")
    if type(nodes) is int and nodes > 1:
        notes.append("노드를 차례로 수집했기 때문에 노드마다 수집 시각이 몇 초씩 다릅니다.")
    return notes


def zero_results(evidence: list[dict]) -> list[dict]:
    found = []
    for entry in evidence:
        if row_total(entry) == 0:
            view = str(entry.get("view", ""))
            found.append({"id": entry.get("id"), "view": VIEW_NAMES.get(view, view),
                          "selector": selector_text(entry.get("selector"))})
    return found

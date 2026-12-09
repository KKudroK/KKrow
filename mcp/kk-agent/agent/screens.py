"""Analyzer command results as screens: the digest (요약표), then numbered rows.

Written by code from the evidence envelope the service returned. The digest
counts the whole rrudrok result (mcp_server/digest.py); rows are the first
rows of the ordered result. Row numbers here are the memo's #numbers, so
"두 번째 파드" points at line 2 of this screen (memo.py uses display_rows).

No model writes any of this text, so a number here is always rrudrok's.
"""
from __future__ import annotations

import re

from mcp_server.digest import indicator_reputation_counts, pod_dump_count, pod_label, pod_node, process_flags
from mcp_server.shaping import redact
from .router import safe_evidence
from .style import CODE_PREFIX

ROWS = 10  # numbered rows per screen; memo.MAX_ITEMS is the same

TITLES = {"summary": "전체 요약", "nodes": "노드", "pods": "파드 목록", "diff": "레플리카 비교", "pod": "파드 상세",
          "pod-namespaces": "Kubernetes 네임스페이스 목록",
          "processes": "프로세스", "code": "코드", "sockets": "소켓", "between": "통신 관계", "sessions": "세션",
          "process_behavior": "프로세스 역할 근거",
          "secrets": "비밀정보", "drift": "변조 흔적", "host-accesses": "호스트 접근", "indicators": "지표",
          "activities": "행위", "timeline": "타임라인", "log": "커널 로그", "find": "전체 검색",
          "anomalies": "코드 이상", "goroutines": "고루틴", "objects": "런타임 객체", "conntrack": "conntrack",
          "buffers": "데이터 버퍼", "carved": "카빙 조각", "diagnostics": "진단", "inputs": "입력", "coverage": "수집 범위",
          "flow": "호출 흐름", "socket-filters": "소켓 필터", "files": "파일",
          "open-files": "열린 파일", "namespaces": "네임스페이스",
          "bindings": "런타임 객체와 커널 자원 연결", "vmas": "메모리 매핑"}
UNITS = {"nodes": "개", "code": "개", "socket-filters": "개", "pod-namespaces": "개"}
# rr-agent section of the pod dossier → (Korean name, lists whose rows are shown).
SECTIONS = {"tree": ("프로세스", ("processes",)), "net": ("통신", ("peer_relations", "sockets")),
            "sessions": ("세션", ("sessions",)), "secrets": ("비밀정보", ("secrets",)),
            "drift": ("변조 흔적", ("drift_files",)), "host-access": ("호스트 접근", ("host_accesses",)),
            "activities": ("행위", ("activities",)), "diff": ("레플리카 차이", ("replica_differences",))}
OVERVIEW_ROWS = ("processes", "peer_relations", "drift_files")  # the dossier overview numbers these
LIST_NAMES = {"processes": "프로세스", "peer_relations": "통신 관계", "sockets": "소켓", "sessions": "세션",
              "secrets": "비밀정보", "drift_files": "변조 흔적", "host_accesses": "호스트 접근", "activities": "행위",
              "replica_differences": "레플리카 차이"}
GROUP_NAMES = {"state": "상태", "drift_kind": "종류", "secret_kind": "종류", "protocol": "프로토콜",
               "source_kind": "출처", "kind": "종류", "relation_kind": "종류", "flow_category": "흐름",
               "status": "상태", "lifecycle": "상태", "exec_layer": "실행 파일 출처", "temporal_state": "시점", "entry_kind": "종류", "verb": "동사",
               "indicator_kind": "종류", "source_table": "나온 곳", "ip_scope": "IP 범위", "access_kind": "종류", "severity": "심각도",
               "diff_category": "종류", "dialect": "언어", "level": "수준", "entity_kind": "대상",
               "anomaly_kind": "종류", "status_label": "상태", "stage": "단계",
               "buffer_kind": "버퍼 종류", "direction": "방향", "artifact_kind": "조각 종류",
               "fs_type": "파일시스템", "object_kind": "객체 종류", "category": "분류",
               "ns_kind": "네임스페이스 종류", "runtime_family": "런타임", "resource_kind": "자원 종류",
               "binding_kind": "연결 근거", "perms": "권한"}
SUMMARY_LINES = (  # (Korean label, digest count key) per line of the summary screen
    (("노드", "nodes"), ("파드", "pods"), ("파드 관측", "pod_observations"), ("프로세스", "processes")),
    (("소켓", "sockets"), ("통신 관계", "peer_relations"), ("세션", "sessions"), ("conntrack", "conntrack")),
    (("비밀정보", "secrets"), ("변조 흔적", "drift_files"), ("호스트 접근", "host_accesses"), ("지표", "indicators")),
    (("행위", "activities"), ("코드(함수)", "code_units"), ("고루틴", "goroutines"), ("런타임 객체", "runtime_objects"),
     ("카빙 조각", "carved_artifacts"), ("데이터 버퍼", "data_buffers")),
)
# KAIROS verbs of rrudrok 62873ad first; the 27204e2 names stay for runs analyzed before 12-04.
VERBS = {"start": "컨테이너 안 시작", "close": "종료", "clone": "프로세스 생성", "open": "열기", "exec": "실행",
         "read": "읽기", "write": "쓰기", "send": "보냄", "receive": "받음",
         "spawn": "프로세스 생성", "execute": "실행", "load": "로드", "listen": "대기", "connect": "접속",
         "accept": "접속 받음", "attach": "붙음", "trace": "추적", "change_identity": "신원 변경",
         "enter": "네임스페이스 진입", "modify": "수정", "delete": "삭제"}
STATES = {"in_progress": "수집 순간 진행 중", "retained": "남아 있음", "residual": "잔존"}
# rrudrok's process lifecycle values, as the analyst reads them (12-03: "exited_slab" was shown as is).
LIFECYCLES = {"live": "실행 중", "exited_slab": "종료됨(커널에 남은 흔적)", "core_only": "코어 덤프에만",
              "census_only": "목록에만"}
# Values of a grouped field, in Korean where rrudrok writes a code.
VALUE_NAMES = {"lifecycle": LIFECYCLES, "verb": VERBS, "temporal_state": STATES}
NOTE = "※ 관측값입니다. 실행·성공·인과관계를 따로 입증하지 않습니다."

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def v(value, limit=60) -> str | None:
    """One observed value as short plain text, masked; None when absent."""
    if value is None or value == "" or isinstance(value, (dict, list)):
        return None
    if type(value) is bool:
        return "예" if value else "아니오"
    text = _CTRL.sub(" ", safe_evidence(redact(str(value))))
    text = " ".join(text.split())
    if not text:
        return None
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _join(*parts, sep=" · ") -> str:
    return sep.join(p for p in parts if p)


def _get(data, dotted):
    for part in dotted.split("."):
        data = data.get(part) if isinstance(data, dict) else None
    return data


def _groups(groups: dict) -> list[str]:
    lines = []
    for key, counts in (groups or {}).items():
        if isinstance(counts, dict) and counts:
            names = VALUE_NAMES.get(key, {})
            lines.append(f"{GROUP_NAMES.get(key, key)}: " + " · ".join(f"{names.get(str(k)) or v(k, 40)} {n}"
                                                                    for k, n in counts.items()))
    return lines


def _top(label, counts: dict | None) -> str | None:
    if not isinstance(counts, dict) or not counts:
        return None
    return f"{label}: " + " · ".join(f"{v(k, 70)} {n}" for k, n in counts.items())


# ---- rows ------------------------------------------------------------------------
def _pid(value):
    return f"pid {value}" if type(value) is int else None


def _endpoint(row, prefix):
    return pod_label(row, prefix) or v(row.get(prefix + "endpoint"), 50) or v(row.get(prefix + "node"), 40)


_ADDRESS_SCOPE_LABELS = {"private": "사설", "public": "공인", "loopback": "루프백",
                         "link_local": "링크 로컬", "other": "기타 범위"}


def _scope_label(row, key, address):
    scopes = row.get("endpoint_scopes")
    scope = scopes.get(key) if isinstance(scopes, dict) else None
    label = _ADDRESS_SCOPE_LABELS.get(scope) if isinstance(scope, str) else None
    return f"{address} ({label})" if address and label else address


def _address(row, prefix):
    key = prefix + "_ip"
    ip = v(row.get(key), 46)
    port = v(row.get(prefix + "_port"), 6)
    address = f"[{ip}]:{port}" if ip and port and ":" in ip else _join(ip, port, sep=":")
    return _scope_label(row, key, address)


def _owners(row):
    owners = row.get("owners")
    if not isinstance(owners, list):
        return ""
    return ", ".join(_join(v(o.get("comm"), 24),
                          _pid(o.get("host_pid") if "host_pid" in o else o.get("pid")),
                          v(o.get("pod_name"), 40), sep=" ")
                     for o in owners[:3] if isinstance(o, dict)).strip(", ")


def _size(value):
    return f"{value}바이트" if type(value) is int and value >= 0 else None


def _filter_line(row):
    count = row.get("insn_count")
    return _join(v(row.get("filter_kind"), 20), f"{count}개 명령" if type(count) is int else None,
                 v(row.get("node_name") or row.get("node_id"), 45), v(row.get("sock_addr"), 24),
                 _owners(row), v(row.get("summary"), 160))


def _indicator_line(row):
    kind, value = row.get("indicator_kind"), row.get("indicator_value")
    count = row.get("occurrence_count")
    sources = row.get("source_tables")
    source = _join(*(v(s, 30) for s in sources), sep=", ") if isinstance(sources, list) else None
    source = source or v(row.get("source_table"), 30)
    source_ref = row.get("source_ref")
    if not sources and isinstance(source_ref, dict) and source_ref.get("table") == row.get("source_table"):
        source = "관측 출처 " + _join(source, v(source_ref.get("row_id"), 45), sep="/")
    target = row.get("lookup_target")
    target_label = None
    if isinstance(target, dict) and target.get("value") and (target.get("kind"), target["value"]) != (kind, value):
        target_label = "target=" + _join(v(target.get("kind"), 10), v(target["value"], 253), sep=":")
    report = row.get("reputation")
    reputation = None
    if isinstance(report, dict):
        stats = report.get("last_analysis_stats")
        counts = [f"{key}={stats[key]}개" for key in ("malicious", "suspicious", "harmless", "undetected", "timeout")
                  if isinstance(stats, dict) and type(stats.get(key)) is int and stats[key] >= 0]
        dates = [f"{key}={report[key]}" for key in ("last_analysis_date", "fetched_at") if type(report.get(key)) is int]
        reputation = _join("VirusTotal", *counts, *dates, sep=" ")
    return _join(v(kind, 10), v(value, 70), v(row.get("ip_scope"), 16),
                 f"count={count}" if type(count) is int else None, source,
                 v(row.get("file_path"), 50), _pid(row.get("host_pid")), target_label, reputation)


def line(view: str, row, kind: str | None = None) -> str:
    """One row as one line; kind names the list a pod dossier row came from."""
    if not isinstance(row, dict):
        return v(row, 120) or "(확인 불가)"
    key = kind or view
    if key == "pod-namespaces":
        return _join(v(row.get("namespace"), 63), f"파드 관측 {row['observations']}건"
                     if type(row.get("observations")) is int else None)
    if key == "pods":
        dumps = pod_dump_count(row)
        node = v(row.get("node_name") or row.get("node_id"), 40)
        return _join(pod_label(row) or f"(이름 없음) {v(row.get('pod_uid'), 13)}", v(row.get("state"), 30),
                     f"Pod 덤프 {dumps}" if dumps else None,
                     f"살아 있는 프로세스 {row['live_proc_count']}" if type(row.get("live_proc_count")) is int and row["live_proc_count"] > 0 else None,
                     v(row.get("pod_ip"), 40), f"노드 {node}" if node else None)
    if key in ("drift", "drift_files"):
        size = row.get("recovered_bytes") if type(row.get("recovered_bytes")) is int else row.get("size_bytes")
        return _join(v(row.get("drift_kind"), 30), v(row.get("path"), 70), _pid(row.get("host_pid")),
                     "삭제됨" if row.get("unlinked") is True else None,
                     f"{size}바이트" if type(size) is int and size > 0 else None, pod_label(row))
    if key == "secrets":
        if not row.get("secret_kind") and row.get("location_kind"):
            return _join(v(row.get("location_kind"), 30), v(row.get("pod_name"), 60),
                         v(row.get("node_id"), 40), _pid(row.get("host_pid")))
        origin = pod_label(row, "origin_") or v(row.get("origin_pod_name"), 60)
        spread = [t for t, k in (("여러 파드", "cross_pod_spread"), ("여러 노드", "cross_node_spread"),
                                 ("가진 곳이 출처와 다름", "holder_mismatch")) if row.get(k) is True]
        sightings = row.get("sightings")
        locations = list(dict.fromkeys(location for item in sightings
                                       if isinstance(item, dict) and
                                       (location := pod_label(item) or v(item.get("node_id"), 40)))) \
            if isinstance(sightings, list) else []
        return _join(v(row.get("secret_kind"), 30), v(row.get("jwt_service_account"), 50),
                     f"출처 {origin}" if origin else None,
                     f"목격 {row['sighting_count']}회" if type(row.get("sighting_count")) is int else None,
                     ", ".join(spread) or None, "관측 위치 " + ", ".join(locations) if locations else None)
    if key == "sessions":
        what = _join(v(row.get("protocol"), 16), v(row.get("method"), 10), v(row.get("host_header"), 40),
                     v(row.get("path_or_uri"), 50), v(row.get("status_code"), 6), v(row.get("tls_sni"), 40), sep=" ")
        local, remote = (_scope_label(row, field, v(row.get(field), 60))
                         for field in ("local_endpoint", "remote_endpoint"))
        return _join(what, _join(local, remote, sep=" → "),
                     _join(v(row.get("comm"), 24), _pid(row.get("host_pid")), sep=" "), pod_label(row),
                     v(row.get("direction"), 20), _size(row.get("byte_length")),
                     "복호화됨" if row.get("decrypted") is True else None)
    if key == "timeline":
        when = v(row.get("timestamp_utc"), 32) or (f"순서 {row['order_ns']}" if type(row.get("order_ns")) is int else None)
        return _join(when, STATES.get(str(row.get("temporal_state")), v(row.get("temporal_state"), 20)),
                     v(row.get("summary"), 100) or _join(v(row.get("subject_label"), 40), VERBS.get(str(row.get("verb")), v(row.get("verb"), 20)),
                                                         v(row.get("object_label"), 50), sep=" "))
    if key == "activities":
        observed_object = _scope_label(row, "object_label", v(row.get("object_label"), 60))
        return _join(_join(v(row.get("subject_label"), 40), "→", VERBS.get(str(row.get("verb")), v(row.get("verb"), 20)),
                           observed_object, sep=" "),
                     STATES.get(str(row.get("temporal_state")), v(row.get("temporal_state"), 20)), v(row.get("certainty"), 12))
    if key in ("between", "peer_relations"):
        return _join(v(row.get("relation_kind"), 30), _join(_endpoint(row, "src_"), _endpoint(row, "dst_"), sep=" → "),
                     v(row.get("protocol"), 10), v(row.get("service_vip"), 40) and f"VIP {v(row.get('service_vip'), 40)}",
                     v(row.get("tier"), 24))
    if key == "sockets":
        if "filter_index" in row or "insn_count" in row:
            return _filter_line(row)
        src, dst = (_address(row, side) for side in ("src", "dst"))
        filters = row.get("filters")
        filter_text = " / ".join(_filter_line(item) for item in filters[:2] if isinstance(item, dict)) \
            if isinstance(filters, list) else ""
        owner = _owners(row)
        if not row.get("owners") and (uid := v(row.get("attributed_pod_uid"), 80)):
            basis = v(row.get("attribution_basis"), 50)
            owner = f"pod={uid}" + (f" ({basis})" if basis else "")
        return _join(v(row.get("protocol"), 10), _join(src, dst, sep=" → ") or v(row.get("unix_path"), 60),
                     v(row.get("state"), 16), owner, filter_text)
    if key == "conntrack":
        original = _join(_address(row, "orig_src"), _address(row, "orig_dst"), sep=" → ")
        reply = _join(_address(row, "reply_src"), _address(row, "reply_dst"), sep=" → ")
        return _join(v(row.get("protocol"), 12), original, f"응답 {reply}" if reply else None,
                     "주소 변환 관측" if row.get("translated") is True else None, v(row.get("node_id"), 40))
    if key == "buffers":
        return _join(v(row.get("buffer_kind"), 24), v(row.get("direction"), 16),
                     v(row.get("temporal_state"), 18), _size(row.get("byte_length")),
                     v(row.get("comm"), 24), _pid(row.get("host_pid")), pod_label(row))
    if key == "carved":
        return _join(v(row.get("artifact_kind"), 28), _size(row.get("byte_length")),
                     v(row.get("carve_id"), 30), v(row.get("process_key"), 40), v(row.get("node_id"), 40))
    if key == "files":
        pages, cached = row.get("cached_pages"), _size(row.get("cached_bytes"))
        cache = _join(f"{pages}페이지" if type(pages) is int and pages >= 0 else None, cached, sep=" / ")
        return _join(v(row.get("path"), 75), v(row.get("fs_type"), 20), _size(row.get("size_bytes")),
                     "링크 해제" if row.get("unlinked") is True else None,
                     f"캐시 {cache}" if cache else None, v(row.get("status"), 20))
    if key == "open-files":
        fd = row.get("fd")
        return _join(f"fd {fd}" if type(fd) is int else None, v(row.get("kind"), 20),
                     v(row.get("path") or row.get("sk_addr"), 70), v(row.get("comm"), 24),
                     _pid(row.get("host_pid")), pod_label(row))
    if key == "objects":
        return _join(v(row.get("type_name"), 70), v(row.get("object_kind"), 20), v(row.get("category"), 20),
                     v(row.get("object_id"), 34), _pid(row.get("host_pid")), pod_label(row))
    if key == "goroutines":
        return _join(v(row.get("goid"), 18), v(row.get("status_label"), 20), v(row.get("waitreason"), 32),
                     v(row.get("top_func_name"), 70), _pid(row.get("host_pid")), pod_label(row))
    if key == "diagnostics":
        return _join(v(row.get("severity"), 16), v(row.get("stage"), 26), v(row.get("code"), 36),
                     v(row.get("message"), 95), v(row.get("node_id"), 40))
    if key == "coverage":
        omitted = row.get("omitted_count")
        return _join(v(row.get("node_id"), 40), v(row.get("subsystem"), 30), v(row.get("scope_kind"), 24),
                     v(row.get("status"), 24), f"누락 {omitted}건" if type(omitted) is int and omitted >= 0 else None,
                     "수집 한도 도달" if row.get("capped") is True else None, v(row.get("note"), 90))
    if key == "namespaces":
        inode = v(row.get("ns_inum"), 24)
        matches = row.get("matching_pods")
        locations = ", ".join(label for item in matches if (label := v(item, 65))) if isinstance(matches, list) else ""
        more = row.get("matching_pod_count")
        if locations and type(more) is int and more > len(matches):
            locations += f" 외 {more - len(matches)}개"
        return _join(v(row.get("ns_kind"), 20), f"inode {inode}" if inode else None,
                     "호스트 초기 네임스페이스" if row.get("is_host_init") is True else None,
                     f"프로세스 {row['process_count']}개" if type(row.get("process_count")) is int else None,
                     v(row.get("node_id"), 40), f"같은 netns의 파드 {locations}" if locations else None)
    if key == "bindings":
        fd = row.get("fd")
        return _join(v(row.get("runtime_family"), 16), v(row.get("object_id"), 40),
                     v(row.get("resource_kind"), 20), f"fd {fd}" if type(fd) is int else None,
                     _join(v(row.get("local_endpoint"), 40), v(row.get("remote_endpoint"), 40), sep=" → ")
                     or v(row.get("file_path") or row.get("sock_addr"), 60), v(row.get("binding_kind"), 30))
    if key == "vmas":
        return _join(_join(v(row.get("start_va"), 24), v(row.get("end_va"), 24), sep="–"),
                     v(row.get("perms"), 12), v(row.get("path"), 64),
                     "익명" if row.get("is_anonymous") is True else None,
                     "링크 해제" if row.get("unlinked") is True else None,
                     _pid(row.get("host_pid")), pod_label(row))
    if key == "processes":
        proc = row.get("process") if isinstance(row.get("process"), dict) else row
        parent = _join(_pid(proc.get("ppid")), v(proc.get("parent_comm"), 24), sep=" ")
        layer = v(proc.get("exec_layer"), 30)
        backing = v(proc.get("exec_backing_path"), 90)
        return _join(_join(_pid(proc.get("host_pid")), v(proc.get("comm"), 24), sep=" "), v(proc.get("exe_path"), 70),
                     f"실행 파일 출처 {layer}" if layer else None, f"근거 경로 {backing}" if backing else None,
                     f"부모 {parent}" if parent else None,
                     ", ".join(process_flags(proc)) or None,
                     LIFECYCLES.get(str(proc.get("lifecycle"))) or v(proc.get("lifecycle"), 16))
    if key in ("host-accesses", "host_accesses"):
        return _join(v(row.get("access_kind"), 24), v(row.get("severity"), 10),
                     v(row.get("host_path"), 60) or v(row.get("resource_path"), 60) or v(row.get("devname"), 30),
                     _pid(row.get("host_pid")), pod_label(row))
    if key == "indicators":
        return _indicator_line(row)
    if key in ("diff", "replica_differences"):
        return _join(v(row.get("severity"), 10), v(row.get("diff_category"), 20), v(row.get("summary"), 90),
                     v(row.get("workload_stem"), 40))
    if key == "code":
        return _join(v(row.get("name"), 70), _join(v(row.get("comm"), 24), _pid(row.get("host_pid")), sep=" "),
                     v(row.get("dialect"), 8), v(row.get("start_addr"), 20), v(row.get("status"), 16), pod_label(row))
    if key == "log":
        return _join(f"[{row['level']}]" if type(row.get("level")) is int else None, v(row.get("message"), 110))
    if key == "find":
        return _join(v(row.get("entity_kind"), 20), v(row.get("label"), 60), v(row.get("matched"), 60),
                     f"({v(row.get('match_field'), 20)})" if v(row.get("match_field"), 20) else None)
    if key == "nodes":
        return _join(v(row.get("node_name"), 50), v(row.get("kernel_release"), 40), v(row.get("capture_policy"), 24),
                     f"파드 {row.get('pod_count')}" if type(row.get("pod_count")) is int else None,
                     f"프로세스 {row.get('process_count')}" if type(row.get("process_count")) is int else None)
    # Anything else: the first few short scalar fields as key=value.
    parts = []
    for name, value in row.items():
        text = v(value, 40)
        if text and not name.endswith(("_preview", "_hex", "basis")) and name not in ("raw_value",):
            parts.append(f"{name}={text}")
        if len(parts) >= 4:
            break
    return " · ".join(parts) or "(표시할 필드 없음)"


def _pod_namespaces(envelope: dict) -> bool:
    selector = envelope.get("selector")
    return (envelope.get("view") == "pods" and isinstance(selector, dict)
            and "group_namespace" in (selector.get("option") or ()))


def display_rows(envelope: dict) -> list[tuple[str, dict]]:
    """(list name, row) in screen order: what is numbered on the screen."""
    if not isinstance(envelope, dict):
        return []
    data, view = envelope.get("data"), envelope.get("view")
    if isinstance(data, list):
        kind = "pod-namespaces" if _pod_namespaces(envelope) else view
        rows = [(kind, row) for row in data if isinstance(row, dict)][:ROWS]
        if kind == "pods" and envelope.get("group_by") == "node":
            rows.sort(key=lambda entry: pod_node(entry[1]))
        return rows
    if not isinstance(data, dict) or "partial_json_preview" in data:
        return []
    if view != "pod":
        return []
    section = ((envelope.get("digest") or {}).get("section") or (envelope.get("selector") or {}).get("section") or "")
    keys = [k for s in str(section).split(",") if s in SECTIONS for k in SECTIONS[s][1]] or list(OVERVIEW_ROWS)
    rows = []
    for key in keys:
        value = _get(data, key)
        if isinstance(value, list):
            rows.extend((key.split(".")[-1], row) for row in value if isinstance(row, dict))
        if len(rows) >= ROWS:
            break
    return rows[:ROWS]


def visible_pod_names(evidence) -> frozenset[str]:
    """Pod labels from the same bounded rows the answer can show."""
    envelopes = evidence if isinstance(evidence, list) else [evidence]
    return frozenset(label for env in envelopes for _, row in display_rows(env)
                     for prefix in ("", "src_", "dst_", "origin_") if (label := pod_label(row, prefix)))


def row_target(view: str, kind: str, row: dict) -> dict:
    """What a numbered row points at, for #n: its pod (by UID when known), and
    for a function row the function itself (cells/query_fixed.py)."""
    if view == "indicators" and type(row.get("occurrence_count")) is int:
        # The representative observation's pod is not a scope of the value group.
        value = row.get("indicator_value")
        return {"ioc": value} if isinstance(value, str) and value else {}
    if kind in ("between", "peer_relations"):
        # The other side of a relation; a pod list row is the pod itself.
        prefix = "dst_" if row.get("dst_pod_uid") or row.get("dst_pod_name") else "src_"
    elif kind == "secrets" or view == "secrets":
        prefix = "origin_"
    else:
        prefix = ""
    label = pod_label(row, prefix)
    uid = row.get(prefix + "pod_uid") if isinstance(row.get(prefix + "pod_uid"), str) else None
    target = {}
    if label:
        target["pod"] = label
    if uid:
        target["pod_uid"] = uid
    process = _row_process(kind or view, row)
    if process:
        target["process"] = process
    if (kind or view) == "code" and isinstance(row.get("unit_id"), str):
        target["code_unit"] = row["unit_id"][:200]
        if type(row.get("host_pid")) is int:
            target["pid"] = row["host_pid"]
        if isinstance(row.get("node_id"), str):
            target["node"] = row["node_id"]
    return target


_IDENTITY = re.compile(r"[A-Za-z0-9_:.@-]{1,128}")


def _row_process(kind, row):
    if kind == "sockets":
        owners = row.get("owners")
        if not isinstance(owners, list) or len(owners) != 1:
            return None
        process = owners[0]
    elif kind in ("processes", "drift", "drift_files"):
        process = row.get("process", row) if kind == "processes" else row
    else:
        return None
    if not isinstance(process, dict):
        return None
    node = process.get("node_id") or process.get("node_name")
    pid = process.get("host_pid")
    if not isinstance(node, str) or not _IDENTITY.fullmatch(node) or type(pid) is not int or pid <= 0:
        return None
    target = {"node": node, "pid": pid}
    key = process.get("process_key")
    if isinstance(key, str) and _IDENTITY.fullmatch(key):
        target["key"] = key
    return target


# ---- digest lines ------------------------------------------------------------------
COUNT_NAMES = {"pods": "파드 관측", "pod-namespaces": "파드에서 관측된 Kubernetes 네임스페이스",
               "nodes": "노드", "timeline": "타임라인 항목", "code": "함수", "find": "검색 결과"}


def pod_counts_text(table: dict) -> str:
    total = table.get("total")
    if type(total) is not int:
        return ""
    counts = table.get("pod_counts")
    prefix = "읽은 페이지의 " if table.get("partial") and not table.get("known_total") else ""
    observations = f"{prefix}파드 관측 {total}건"
    fields = (("unique_uids", "고유 파드"), ("active_uids", "활성 고유 파드"),
              ("target_uids", "덤프 대상 고유 파드"))
    if isinstance(counts, dict) and all(type(counts.get(key)) is int for key, _ in fields):
        return " · ".join([observations, *(f"{label} {counts[key]}개" for key, label in fields)])
    return observations + " · 고유 파드 수 미확인"


def pod_counts_lead(result: dict) -> str | None:
    if result.get("status") not in {"ok", "limited"}:
        return None
    evidence = result.get("evidence")
    if isinstance(evidence, list):
        evidence = evidence[0] if len(evidence) == 1 else None
    if not isinstance(evidence, dict) or evidence.get("view") != "pods":
        return None
    table = evidence.get("digest")
    if _pod_namespaces(evidence):
        return _count_line("pod-namespaces", table) if isinstance(table, dict) and type(table.get("total")) is int else None
    return (pod_counts_text(table) or None) if isinstance(table, dict) else None


def _count_line(view, table) -> str:
    if view == "pods":
        return pod_counts_text(table) or "파드 관측"
    total = table.get("total")
    unit = UNITS.get(view, "건")
    name = COUNT_NAMES.get(view, TITLES.get(view, "결과"))
    return f"{name} {total}{unit}" if type(total) is int else name


SAME_NAMES = 3  # same-name pods listed by name; the rest are counted


def _destination_count_lines(table):
    counts = table.get("destination_counts")
    if not isinstance(counts, dict) or type(counts.get("unique_total")) is not int or not isinstance(counts.get("buckets"), list):
        return []
    unique, buckets = counts["unique_total"], counts["buckets"]
    lines = [f"목적지 IP {unique}개 · 연결 흔적 {table['total']}건"]
    for bucket in buckets:
        if isinstance(bucket, dict) and (address := v(bucket.get("destination_ip"), 45)) and type(bucket.get("count")) is int:
            lines.append(f"· {address} {bucket['count']}건")
    if counts.get("complete") is False and unique >= len(buckets):
        lines.append(f"목적지 IP {unique - len(buckets)}개의 개별 집계는 생략했습니다.")
    return lines


def digest_lines(view: str, table: dict, rows=()) -> list[str]:
    if not isinstance(table, dict) or not (table or rows):
        return []
    lines = []
    if view == "summary":
        status = table.get("status")
        lines.append("분석 상태: " + (v(status, 30) or "기록 없음"))
        counts = table.get("counts") or {}
        for group in SUMMARY_LINES:
            parts = [f"{label} {counts[key]}" for label, key in group if type(counts.get(key)) is int]
            if parts:
                lines.append(" · ".join(parts))
        diagnostics = table.get("diagnostics")
        if isinstance(diagnostics, dict) and diagnostics:
            names = {"error": "오류", "warning": "경고", "info": "정보"}
            lines.append("분석 진단: " + " · ".join(f"{names.get(k, v(k, 20))} {n}" for k, n in diagnostics.items()))
        if str(status).lower() == "partial":
            lines.append("일부 결과만 있습니다. 진단과 수집 범위가 제공되는 경우 확인할 수 있습니다.")
        for node in table.get("capture") or []:
            if isinstance(node, dict):
                when = (f" · 수집 {v(node.get('started'), 30) or '?'} ~ {v(node.get('finished'), 30) or '?'}"
                        if node.get("started") or node.get("finished") else "")
                lines.append(_join(f"노드 {v(node.get('node'), 40) or '-'}", v(node.get("kernel"), 40),
                                   f"분석 {v(node.get('status'), 30)}" if node.get("status") else None,
                                   f"수집 정책 {v(node.get('policy'), 30)}" if v(node.get("policy"), 30) else None,
                                   f"파드 {node['pods']}" if type(node.get("pods")) is int else None,
                                   f"프로세스 {node['processes']}" if type(node.get("processes")) is int else None) + when)
        return lines
    if view == "pod":
        pod = table.get("pod") or {}
        lines.append(_join(f"파드 {v(pod.get('label'), 120) or '(이름 없음)'}", v(pod.get("state"), 30),
                           f"Pod 덤프 {pod['dumps']}" if type(pod.get("dumps")) is int else None,
                           f"노드 {v(pod.get('node'), 40)}" if v(pod.get("node"), 40) else None,
                           f"IP {v(pod.get('ip'), 40)}" if v(pod.get("ip"), 40) else None))
        section = table.get("section")
        lists = table.get("lists") or {}
        names = " · ".join(f"{LIST_NAMES.get(k, k)} {n}" for k, n in lists.items() if type(n) is int)
        if section:
            label = ", ".join(SECTIONS.get(s, (s,))[0] for s in section.split(","))
            lines.append(f"[{label}] 이 파드 전체: " + (names or "항목 없음"))
        else:
            lines.append("[전체 개요] " + (names or "항목 없음"))
        flagged = [f"pid {f.get('pid')} {v(f.get('comm'), 30) or '?'}({', '.join(f.get('flags') or [])})"
                   for f in table.get("flagged") or [] if isinstance(f, dict)]
        if flagged:
            lines.append("눈에 띄는 프로세스: " + ", ".join(flagged))
        for text in (_top("통신 상대", table.get("peers")), _top("프로세스 이름", table.get("comms")),
                     _top("실행 파일 출처", table.get("exec_layers")),
                     _top("변조 종류", table.get("drift_files_kinds")), _top("행위 동사", table.get("activities_kinds")),
                     _top("비밀정보 종류", table.get("secrets_kinds")), _top("세션 프로토콜", table.get("sessions_kinds")),
                     _top("호스트 접근 종류", table.get("host_accesses_kinds"))):
            if text:
                lines.append(text)
        if not section:
            lines.append("자세히 보려면 통신·프로세스·변조 흔적·세션·비밀정보·행위 중 하나를 골라 물어봐 주세요.")
        return lines
    if view == "nodes":
        parts = [f"노드 {table['total']}개"] if type(table.get("total")) is int else []
        parts += [f"{label} 합계 {table[key]}" for key, label in (("pods", "파드"), ("processes", "프로세스"),
                                                               ("inputs", "입력"), ("activities", "행위"))
                  if type(table.get(key)) is int]
        return [" · ".join(parts)] if parts else []
    if view == "code" and "function" in table:
        return [_join(f"함수 {v(table.get('function'), 100)}", v(table.get("dialect"), 10),
                      _join(v(table.get("process"), 30), _pid(table.get("pid")), sep=" "), v(table.get("pod"), 80),
                      f"명령어 {table['instructions']}개" if type(table.get("instructions")) is int else None,
                      v(table.get("status"), 20))]
    if "total" in table:
        destinations = _destination_count_lines(table) if view == "conntrack" else []
        lines.extend(destinations or [_count_line(view, table)])
        if view == "conntrack" and table.get("destination_counts_unavailable"):
            lines.append("목적지 IP 개수는 확인하지 못했습니다.")
        whole = table.get("unfiltered_total")
        if type(whole) is int and type(table.get("total")) is int and whole != table["total"] and table["total"] > 0:
            lines.append(f"조건 없이 보면 {COUNT_NAMES.get(view, TITLES.get(view, '결과'))} {whole}{UNITS.get(view, '건')}입니다.")
    groups = _groups(table.get("groups"))
    if view == "pods":
        groups = [f"관측 {group}" for group in groups]
    lines.extend(groups)
    extra = []
    if view == "indicators":
        counts = table
        scope = "읽은 범위에서 " if table.get("partial") else ""
        if "with_reputation" not in table:
            # Older saved digests and later pages can have reports only in the displayed rows.
            counts = indicator_reputation_counts(row for _, row in rows)
            scope = "표시된 행 중 "
        elif table.get("known_total") and type(table.get("digest_rows")) is int:
            scope = f"처음 읽은 {table['digest_rows']}건 중 "
        if counts.get("with_reputation"):
            extra.append(f"{scope}저장된 평판이 있는 지표 {counts['with_reputation']}건"
                         f" · 악성 또는 의심 판정이 있는 지표 {counts['malicious_or_suspicious']}건")
    if view == "pods" and type(table.get("unnamed")) is int:
        extra.append(f"이름 없는 파드 관측 {table['unnamed']}건")
    if view == "drift" and type(table.get("unlinked")) is int:
        extra.append(f"삭제된 채 남은 파일 {table['unlinked']}")
    if view == "secrets":
        for key, label in (("cross_pod", "여러 파드에서 보인 것"), ("cross_node", "여러 노드에서 보인 것"),
                           ("holder_mismatch", "가진 곳이 출처와 다른 것")):
            if type(table.get(key)) is int:
                extra.append(f"{label} {table[key]}")
    if extra and table.get("total") != 0:
        lines.append(" · ".join(extra))
    if type(table.get("filter_total")) is int and not table.get("socket_filter_list"):
        lines.append(f"이 소켓들의 필터 {table['filter_total']}개")
    for group in table.get("filter_lengths") or []:
        if not isinstance(group, dict):
            continue
        nodes = ", ".join(value for node in group.get("nodes", []) if (value := v(node, 55)))
        lines.append(_join(f"명령어 {group.get('instructions')}개인 필터 {group.get('count')}개", nodes))
    if table.get("other_filter_lengths"):
        lines.append(f"이외 명령어 수 {table['other_filter_lengths']}종")
    flagged = [f"pid {f.get('pid')} {v(f.get('comm'), 30) or '?'}({', '.join(f.get('flags') or [])})"
               for f in table.get("flagged") or [] if isinstance(f, dict)]
    if flagged:
        rest = (table.get("flagged_total") or len(flagged)) - len(flagged)
        lines.append("눈에 띄는 프로세스: " + ", ".join(flagged) + (f" 외 {rest}개" if rest > 0 else ""))
    if view == "code":
        if type(table.get("same_name")) is int:
            lines.append(f"같은 이름 함수({v(table.get('query'), 80)})가 {table['same_name']}곳에 있습니다. "
                         "프로세스 이름을 넣어(예: 프로세스명의 함수명) 다시 묻거나 번호로 골라 주세요(예: 2번 코드 보여 줘).")
        elif table.get("process_functions") is True:
            lines.append(f"'{v(table.get('query'), 60)}'라는 함수는 없어서 그 이름의 프로세스가 가진 함수를 보여 줍니다. "
                         "번호로 골라 코드를 볼 수 있습니다(예: 1번 코드 보여 줘).")
        processes = _top("프로세스별", table.get("processes"))
        if processes:
            lines.append(processes)
    subjects = _top("주체", table.get("subjects"))
    if subjects:
        lines.append(subjects)
    by_pod = _top("파드별", table.get("by_pod"))
    if by_pod:
        lines.append(by_pod)
    namespaces = _top("네임스페이스", table.get("namespaces"))
    if namespaces:
        lines.append(namespaces)
    same = table.get("same_name")
    if isinstance(same, dict) and same:
        # 16 pairs made one line of ~1,000 characters (12-01 RS04).
        shown = list(same.items())[:SAME_NAMES]
        rest = len(same) - len(shown)
        lines.append("같은 이름 파드: " + ", ".join(f"{v(k, 80)} {n}개" for k, n in shown)
                     + (f" 외 {rest}가지" if rest > 0 else "") + " (UID로 구분합니다)")
    if isinstance(table.get("lists"), dict) and table["lists"]:
        lines.append(" · ".join(f"{LIST_NAMES.get(k, k)} {n}" for k, n in table["lists"].items()))
    return lines


def _depths(rows) -> dict:
    """Depth of each shown process under its shown parent (lineage indentation)."""
    procs = {}
    for kind, row in rows:
        if kind == "processes" and isinstance(row, dict):
            proc = row.get("process") if isinstance(row.get("process"), dict) else row
            if type(proc.get("host_pid")) is int:
                procs[proc["host_pid"]] = (proc.get("ppid"), row)
    depth = {}
    for pid, (ppid, row) in procs.items():
        n, seen = 0, {pid}
        while ppid in procs and ppid not in seen and n < 8:
            seen.add(ppid)
            n += 1
            ppid = procs[ppid][0]
        depth[id(row)] = n
    return depth


# ---- one function's code -------------------------------------------------------------
def code_text(text) -> str:
    """One pseudocode line: masked like every value, indentation kept."""
    text = safe_evidence(redact(str(text))).expandtabs(4)
    return _CTRL.sub(" ", text).rstrip()


def code_lines(data: dict) -> list[str]:
    """Pseudocode as a block (style.py colors lines that start with CODE_PREFIX),
    then what the function calls, its strings and who calls it."""
    unit = data.get("unit") if isinstance(data.get("unit"), dict) else {}
    out = []
    where = _join(_join(v(unit.get("start_addr"), 20), v(unit.get("end_addr"), 20), sep="–"),
                  f"원본 {v(unit.get('source_file'), 90)}:{unit.get('source_line')}" if v(unit.get("source_file"), 90) else None,
                  f"모듈 {v(unit.get('module_path'), 60)}" if v(unit.get("module_path"), 60) else None)
    if where:
        out.append("위치: " + where)
    code = [line for line in data.get("pseudocode") or [] if isinstance(line, str)]
    total = data.get("pseudocode_lines") if type(data.get("pseudocode_lines")) is int else len(code)
    mode = {"structured": "구조화", "linear": "선형"}.get(str(data.get("mode")), v(data.get("mode"), 20))
    out.append(f"의사코드 {total}줄" + (f" 중 앞 {len(code)}줄" if len(code) < total else "") + (f" ({mode})" if mode else ""))
    out.extend(f"{CODE_PREFIX}L{number:03d}  {code_text(line)}" for number, line in enumerate(code, 1))
    if not code:
        out.append("이 함수는 의사코드를 만들지 못했습니다(복원 상태를 확인).")
    calls = [c for c in data.get("calls") or [] if isinstance(c, dict)]
    if calls:
        count = data.get("call_count") if type(data.get("call_count")) is int else len(calls)
        out.append(f"호출하는 함수 {count}개: " + " · ".join(
            f"{v(c.get('name'), 60)}" + (f" ×{c['count']}" if type(c.get("count")) is int and c["count"] > 1 else "")
            for c in calls[:10]))
    literals = [x for x in data.get("literals") or [] if isinstance(x, str)]
    if literals:
        count = data.get("literal_count") if type(data.get("literal_count")) is int else len(literals)
        out.append(f"문자열 {count}개: " + " · ".join(f'"{v(x, 50)}"' for x in literals[:8]))
    callers = [x for x in data.get("callers") or [] if isinstance(x, str)]
    if callers:
        out.append("이 함수를 부르는 곳: " + " · ".join(v(x, 60) for x in callers[:6]))
    for issue in (data.get("issues") or [])[:2]:
        out.append(f"복원 메모: {v(issue, 120)}")
    return out


# ---- the screen --------------------------------------------------------------------
def render_screen(envelope: dict, start: int = 1) -> tuple[str, int]:
    """(text, number of numbered rows). Rows are numbered from start."""
    view = envelope.get("view")
    table = envelope.get("digest") if isinstance(envelope.get("digest"), dict) else {}
    selector = envelope.get("selector") if isinstance(envelope.get("selector"), dict) else {}
    conditions = [f"{key}={v(selector[key], 40)}" for key in
                  ("kind", "query", "value_match", "section", "node", "pid", "comm", "exec_layer",
                   "scope", "destination_scope", "destination_ip", "destination_match", "distinct", "target_only") if selector.get(key)]
    excluded = selector.get("exclude_namespace")
    if excluded:
        names = excluded if isinstance(excluded, list) else [excluded]
        conditions.append("exclude_namespace=" + _join(*(v(name, 63) for name in names), sep=", "))
    where = selector.get("where")
    if isinstance(where, dict):
        for key in ("path", "path_or_uri", "orig_src_ip", "orig_dst_ip", "src_ip", "dst_ip"):
            value = where.get(key)
            if isinstance(value, dict):
                value = value.get("value")
            if isinstance(value, str) and value:
                conditions.append(f"{key}={v(value, 64)}")
    options = selector.get("option") or ()
    grouped_namespaces = _pod_namespaces(envelope)
    if isinstance(options, (list, tuple)):
        option_labels = [text for opt in options if opt != "group_namespace" and (text := v(opt, 30))]
        if option_labels:
            conditions.append("option=" + "+".join(option_labels))
    condition = ", ".join(conditions)
    display_view = view
    if grouped_namespaces:
        display_view = "pod-namespaces"
    elif view == "sockets" and table.get("socket_filter_list"):
        display_view = "socket-filters"
    title = TITLES.get(display_view, "결과") + (f" ({condition})" if condition else "")
    # Report the executed filter so a Pod count is never read as a run count.
    scope = envelope.get("scope") if isinstance(envelope.get("scope"), dict) else {}
    pod_scope = None if view == "pod" else (scope.get("pod") or selector.get("pod"))
    if pod_scope:
        title += f" · 파드 {v(pod_scope, 120)}만"
    lines = [f"■ {title} [{envelope.get('id')}]"]
    rows = display_rows(envelope)
    overview = digest_lines(display_view, table, rows)
    grouped_indicators = view == "indicators" and (selector.get("distinct") or "distinct" in options)
    if grouped_indicators and overview and type(table.get("total")) is int:
        counts = [row.get("occurrence_count") for _, row in rows]
        partial = table.get("partial") and not table.get("known_total")
        observations = (f" · 관측 {sum(counts)}건" if not partial and rows and table["total"] == len(rows)
                        and all(type(count) is int for count in counts) else "")
        overview[0] = f"고유 지표 {table['total']}개{' 이상' if partial else ''}{observations}"
    lines.extend(overview)
    if view == "conntrack" and selector.get("destination_scope") == "public":
        lines.append("공인 목적지 기준 · 커널 연결 추적에서 관측된 원래 목적지")
    data = envelope.get("data")
    if view == "code" and isinstance(data, dict) and isinstance(data.get("pseudocode"), list):
        lines.extend(code_lines(data))
    grouped_pods = display_view == "pods" and envelope.get("group_by") == "node"
    if grouped_pods:
        counts = table.get("by_node") or {}
        for node, items in counts.items():
            unknown = items["dump_unrecorded"]
            missing = f" · 덤프 여부 미기록 {unknown}" if unknown else ""
            lines.append(f"노드 {v(node, 64)} · 파드 관측 {items['observations']} · 덤프 대상 {items['with_dumps']}{missing}")
        node_groups = table.get("node_groups")
        if type(node_groups) is int and node_groups > len(counts):
            lines.append(f"외 {node_groups - len(counts)}개 그룹의 집계는 생략했습니다.")
    depth = _depths(rows)
    previous_node = None
    for number, (kind, row) in enumerate(rows, start):
        if grouped_pods and (node := pod_node(row)) != previous_node:
            lines.append(f"[{v(node, 64)}]")
            previous_node = node
        indent = ("  " * (depth.get(id(row), 0) - 1) + "└ ") if depth.get(id(row), 0) > 0 else ""
        lines.append(f"{number}. {indent}{line(view, row, kind)}")
    total = table.get("total")
    if view == "pod":
        totals = table.get("lists") or {}
        total = sum(totals.get(k, 0) for k in [k for s in str(table.get("section") or "").split(",") if s in SECTIONS
                                               for k in SECTIONS[s][1]] if type(totals.get(k)) is int) or None
    if type(total) is int and total == 0 and (not table.get("partial") or table.get("known_total")):
        if view == "indicators" and "with_reputation" in options:
            lines.append("조회 범위에 저장된 평판 항목이 없습니다.")
        else:
            if type(table.get("unfiltered_total")) is int:
                lines.append(f"조건 없이 보면 {COUNT_NAMES.get(view, TITLES.get(view, '결과'))} {table['unfiltered_total']}{UNITS.get(view, '건')}입니다.")
            lines.append("이 조건으로 조회된 항목이 0건입니다. 수집 범위 밖이었을 수 있으니 '없었다'는 뜻은 아닙니다.")
    elif rows and type(total) is int and total > len(rows):
        order = " (중요한 순: Pod 덤프 → 살아 있는 프로세스 → 이름 있는 파드)" if display_view == "pods" else ""
        unit = "개" if grouped_indicators or grouped_namespaces else "건"
        lines.append(f"전체 {total}{unit} 중 {len(rows)}{unit} 표시{order}. 나머지는 조건(종류·파드·검색어)을 붙여 물어봐 주세요.")
    if view == "namespaces" and "host" in options:
        if any("matching_pods" in row for _, row in rows):
            lines.append("같은 노드·네임스페이스 inode에서 연결된 파드 관측값입니다. Kubernetes 설정 확인은 별도입니다.")
        elif selector.get("kind") == "net":
            lines.append("호스트 네트워크 네임스페이스 관측값입니다. 파드의 네임스페이스 연결 정보는 별도 확인이 필요합니다.")
    if view in ("buffers", "carved", "objects") and rows:
        lines.append("내용에 자격증명이나 개인 데이터가 섞일 수 있어 유형과 출처를 표시합니다.")
    if pod_scope:
        if scope.get("pinned", True):
            lines.append("선택된 파드만 본 결과입니다. run 전체를 보려면 /pod 만 입력해 파드 선택을 풀어 주세요.")
        else:
            lines.append("이 질문에서 지정한 파드의 결과입니다.")
    elif scope.get("unscoped_pod"):
        lines.append("이 조회는 파드 필터를 지원하지 않아 run 전체의 근거를 표시합니다.")
    elif scope.get("whole_run"):
        lines.append(f"질문이 전체를 물어서 선택된 파드({v(scope['whole_run'], 120)})로 좁히지 않고 run 전체를 봤습니다. "
                     "파드 선택은 그대로입니다.")
    if table.get("partial") is True and table.get("known_total") is True:
        if view == "pods" and table.get("pod_counts"):
            lines.append("※ 관측 건수와 고유 파드 수는 조회 전체 기준입니다. 상태·노드별 세부 집계는 읽은 페이지 기준입니다.")
        else:
            lines.append("※ 전체 건수는 kkrow의 조회 결과입니다. 세부 집계는 읽은 페이지 기준입니다.")
    elif table.get("partial") is True:
        lines.append("※ 결과가 너무 커서 한 페이지만 읽었습니다. 위 개수는 이 페이지 기준입니다.")
    elif envelope.get("truncated") is True and not rows and not table:
        lines.append("※ 결과가 커서 일부 필드만 담았습니다. 원본 전체는 --json으로 볼 수 있습니다.")
    return "\n".join(lines), len(rows)


def render_screens(envelopes: list, failed=None) -> str:
    parts, number = [], 1
    for env in envelopes:
        if isinstance(env, dict):
            text, count = render_screen(env, number)
            parts.append(text)
            number += count
    for item in failed or []:
        if isinstance(item, dict):
            parts.append(f"※ {TITLES.get(item.get('view'), '일부')} 화면은 조회하지 못했습니다. 조회 실패라서 결과가 없다고 판단할 수 없습니다.")
    parts.append(NOTE)
    return "\n\n".join(parts)

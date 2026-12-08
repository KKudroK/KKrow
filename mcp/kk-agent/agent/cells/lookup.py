"""Scope exact read-only requests after a compatible screen is chosen."""
import ipaddress
import re

from .. import memo
from ..router import RouteDecision, safe_text

_NAME = r"[\w][\w.\-]{0,79}"
_ADDRESS = r"(?:\[[0-9a-f:.]+\]|[0-9a-f:.]+)"
_SHOW = r"(?:\s*(?:보여\s*(?:줘|주세요)|알려\s*(?:줘|주세요)|조회(?:해\s*(?:줘|주세요))?))?"
_PROCESS_STATE = r"종료된|끝난|실행\s*중인|살아\s*있는"
_PROCESS_END = r"(?:\s*(?:있어|있니|있나요|목록|보여\s*(?:줘|주세요)|알려\s*(?:줘|주세요)))?"
_PROCESS = re.compile(
    rf"(?:(?P<state>{_PROCESS_STATE})\s+)?(?:(?P<comm>{_NAME})\s+)?프로세스{_PROCESS_END}", re.I,
)
_PROCESS_MEMBER = re.compile(
    rf"(?P<state>{_PROCESS_STATE})\s+프로세스\s+중(?:에서)?\s+(?P<comm>{_NAME}){_PROCESS_END}", re.I,
)
# These are qualifiers or grammatical words, not an explicitly named comm.
_PROCESS_NO_NAME = {"종료된", "끝난", "실행중인", "살아있는", "아닌", "않은", "없는", "다른", "모든", "전체", "그", "이", "저"}
_STAGE = re.compile(r"s\d+|t(?:plus|\+)\d+", re.I)
_IP_TOKEN = re.compile(rf"(?<![\w.:%/])({_ADDRESS})(?![A-Za-z0-9.:%/])", re.I)
_ENDPOINT_EXCLUSION = re.compile(r"말고|대신|아닌|제외|비교|보고서|삭제|재분석|들어온|받은\s*연결|수신\s*연결", re.I)
_NETWORK_VIEWS = frozenset({"sockets", "conntrack", "sessions", "activities"})
_POD_SOURCE_WORDS = (r"(?<![\w/.-])([a-z0-9][a-z0-9/.-]*)"
                     r"(?:의?\s+(?:파드|pod)\s*(?:ip|주소)?)?(?:에서|로부터)")
_POD_SOURCE = re.compile(_POD_SOURCE_WORDS + r"\s*$", re.I)
_EMBEDDED_POD_SOURCE = re.compile(_POD_SOURCE_WORDS + r"(?=[\s,]|$)", re.I)
_ENGLISH_POD_SOURCE = re.compile(r"\bfrom\s+(?:the\s+)?pod\s+([a-z0-9][a-z0-9/.-]*)\s+to\s*$", re.I)
_OUTBOUND = ["outbound", "request", "client", "send", "write"]
_MEMORY_PEER_SCOPE = re.compile(r"(?:그|해당|직전|방금)\s*(?:연결|소켓)|"
                               r"(?:보낸|받은|송신한|수신한)\s*(?:데이터|내용|바이트)|"
                               r"\b(?:inbound|outbound)\b", re.I)


def _one(view, **selectors):
    return {"view": view, **selectors}


def process_selectors(question):
    """Normalize a complete process-list request; never use a qualifier as comm.

    Qualified and unqualified lifecycle requests share this grammar with the
    regular query planner. Compounds and negations stay with that planner.
    """
    text = question.strip().rstrip("?!").strip()
    match = _PROCESS.fullmatch(text) or _PROCESS_MEMBER.fullmatch(text)
    if match is None:
        return None
    selectors = {}
    if state := match["state"]:
        selectors["kind"] = "exited_slab" if state in {"종료된", "끝난"} else "live"
    if comm := match["comm"]:
        if comm in _PROCESS_NO_NAME:
            return None
        selectors["query"] = comm_prefix(comm)
    return selectors


def plan(question):
    """Offline (no model) fast path: a plain process list or a function's code.

    Sentence-shaped plans for one wording were removed on 12-03; with a
    model, the router plans every question (cells/query.py)."""
    text = question.strip().rstrip("?!").strip()
    if (selectors := process_selectors(text)) is not None:
        return {"screens": [_one("processes", **selectors)]}
    if match := re.fullmatch(rf"(?P<name>[A-Za-z_]\w*(?:\.\w+)+)\s+(?:의사코드|코드){_SHOW}", text):
        from .query import function_name
        if function_name(match["name"]) is not None:
            return {"screens": [_one("code", query=match["name"])]}
    if match := re.fullmatch(rf"(?:#(?P<ref>[1-9][0-9]?)|(?P<num>[1-9][0-9]?)번)\s+(?:의사코드|코드){_SHOW}", text):
        return {"ref": "#" + (match["ref"] or match["num"])}
    return None


def comm_prefix(name, *, trim_particle=False):
    if trim_particle and name.endswith("의"):
        name = name[:-1]
    return name.encode("utf-8")[:15].decode("utf-8", errors="ignore")


def _evidence(result):
    evidence = result.get("evidence")
    return evidence if result.get("status") in {"ok", "limited"} and isinstance(evidence, dict) else None


def _combine(results, **extra):
    evidence = [_evidence(result) for result in results]
    if not any(evidence):
        return results[0]
    failure = [{"view": result.get("lookup_view", "조회"), "status": result.get("status")}
               for result, item in zip(results, evidence) if item is None]
    status = "limited" if any(result.get("status") == "limited" for result in results) else "ok"
    return {"status": status, "evidence": [item for item in evidence if item is not None],
            "failed": failure, **extra}


def _previous_process(agent, run_id):
    targets = getattr(agent, "targets", None) or {}
    rows = targets.get("items") or (agent.state.get("memo") or {}).get("items", [])
    identities = set()
    for item in rows:
        target = item.get("target") or {}
        process = target.get("process") or {}
        if process.get("run_id", item.get("run_id")) != run_id:
            continue
        node, pid, key = process.get("node"), process.get("pid"), process.get("key") or process.get("process_key")
        if isinstance(node, str) and node and type(pid) is int and pid > 0 and isinstance(key, str) and key:
            identities.add((node, pid, key))
    return identities.pop() if len(identities) == 1 else None


def process_memory_target(agent, plan, question):
    """Bind a planned fragment read to the plan's process, or to the previous one.

    The process comes from the plan (target → process_pid / process_name, or the
    resolved subject's node and key); it is not read again from the question's
    wording (12-08). The fragment reader checks it against the run's rows."""
    from .query import _ports

    if plan.get("intent") != "process_memory":
        return None
    run_id = agent.state["run_id"]
    target = {"run_id": run_id, "preview": plan.get("memory_output") == "preview"}
    if (any(_ip_value(match[1]) for match in _IP_TOKEN.finditer(question)) or _ports(question)
            or _MEMORY_PEER_SCOPE.search(question)):
        return {**target, "needs_peer_scope": True}
    pid, node, key = plan.get("process_pid"), plan.get("process_node"), plan.get("process_key")
    if pid and node and key:
        return {**target, "node": node, "pid": pid, "process_key": key}
    if pid:
        target["pid"] = pid
    names = {name for name in [plan.get("process_name"), *(screen.get("process_comm") for screen in plan["screens"])]
             if name}
    if len(names) > 1:
        return {"run_id": run_id, "preview": target["preview"]}
    if names and not pid:
        target["process_name"] = names.pop()
    if "pid" in target or "process_name" in target:
        return target
    if plan.get("basis") == "previous":
        if getattr(agent, "scoped_process_evidence", False) and (agent.targets or {}).get("items"):
            if identity := _previous_process(agent, run_id):
                node, pid, key = identity
                return {**target, "node": node, "pid": pid, "process_key": key}
            return target
        if previous := memo.last_process_memory(agent.state):
            return {**previous, **target}
        if identity := _previous_process(agent, run_id):
            node, pid, key = identity
            return {**target, "node": node, "pid": pid, "process_key": key}
    return target


def process_memory(agent, target):
    """Return validated fragment counts and an optional separate analyst display."""
    from ..resolve import pod_scope

    if target.get("needs_peer_scope"):
        return {"status": "clarification",
                "message": "특정 연결의 내용을 보려면 상대 IP와 어느 방향의 송수신인지 지정해 주세요."}
    if not any(target.get(key) is not None for key in ("pid", "process_name", "process_key")):
        return {"status": "clarification", "message": "복원 조각을 볼 프로세스 이름이나 PID를 지정해 주세요."}
    run_id = target["run_id"]
    pod, _ = pod_scope(agent, "processes", run_id=run_id)
    if "pod" in target:
        if pod and pod != target["pod"]:
            return {"status": "clarification", "message": "직전 프로세스와 현재 파드 선택이 다릅니다. 조회할 대상을 지정해 주세요."}
        pod = target["pod"]
    scope = {key: target[key] for key in ("pid", "process_name", "node", "process_key") if target.get(key) is not None}
    if pod:
        scope["pod"] = pod
    raw = agent.call("process_session_fragments", {"run_id": run_id, **scope, "preview": target["preview"]})
    status = raw.get("status")
    if status == "error":
        return raw
    if status == "ambiguous_process":
        return {"status": "clarification", "message": "프로세스가 여러 개입니다. 파드나 노드를 좁혀서 지정해 주세요."}
    if status != "ok":
        message = {
            "not_ready": "선택한 run에 완료된 분석 결과가 없습니다.",
            "unsupported_schema": "이 기능은 Schema v13 분석 결과에서 조회할 수 있습니다.",
            "process_not_found": "지정한 프로세스 식별자를 확인하지 못했습니다.",
        }.get(status, "복원 조각 조회를 완료하지 못했습니다. 전체 건수는 미확인입니다.")
        return {"status": "limited", "grounded_conclusion": message, "answer_mode": "scoped_memory"}

    owners = raw["owners"]
    count, bound = raw["fragments"], raw["socket_bound_fragments"]
    name = safe_text(scope["process_name"]) if "process_name" in scope else f"PID {scope.get('pid', owners[0]['host_pid'])}"
    lead = f"{name} 프로세스 {len(owners)}개에 귀속된 복원 메모리 조각 {count}건을 확인했습니다."
    if count:
        lead += (f" 소켓에 귀속된 조각은 {bound}건입니다. "
                 "특정 연결에서 오간 본문을 확인하려면 본문 범위까지 이어지는 근거가 필요합니다.")
    env = raw["evidence"]
    lines = [f"■ 메모리 조각 근거 [{env['id']}]",
             f"저장 조각 {raw['stored_fragments']}건 · 기록된 조각 길이보다 짧게 저장된 조각 {raw['shorter_fragments']}건"]
    for item in raw["sources"]:
        labels = " · ".join(safe_text(item[key]) for key in ("source_kind", "protocol", "direction", "temporal_state"))
        lines.append(f"- {labels} · {item['count']}건")
    preview_lines = []
    if target["preview"]:
        preview_lines.append("■ 저장된 조각의 구조화 미리보기 · 원문 값 가림")
        for item in raw["analyst_previews"]:
            preview_lines.append(f"- {safe_text(item['session_id'])} · {safe_text(item['protocol'])} · {item['excerpt']}")
        if len(preview_lines) == 1:
            preview_lines.append("표시할 수 있는 구조화된 텍스트를 찾지 못했습니다.")
    remembered = {"run_id": run_id, **scope, "pod": pod}
    if len(owners) == 1:
        remembered.update(node=owners[0]["node_id"], process_key=owners[0]["process_key"], pid=owners[0]["host_pid"])
    return {"status": "ok", "answer_mode": "scoped_memory", "grounded_conclusion": lead, "message": "\n".join(lines),
            "evidence": env, "process_memory_target": remembered, "analyst_previews": "\n".join(preview_lines)}


def _source_address(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        return None  # link-local addresses need a network namespace or interface scope
    return address


def _endpoint_pod(agent, origin, selected):
    """Resolve a current-run UID and, when unambiguous, its observed (node, IP)."""
    from ..resolve import match, pod_rows

    rows = pod_rows(agent)
    candidates = [row for row in rows if row["uid"] == selected] if selected else []
    if origin:
        direct = [row for row in rows if row["uid"] == origin]
        labels = list(dict.fromkeys(row["label"] for row in rows if row.get("label")))
        label, _ = match(origin, labels)
        candidates = direct or [row for row in rows if label and row.get("label") == label]
        if selected:
            candidates = [row for row in candidates if row["uid"] == selected]
        elif len({row["uid"] for row in candidates}) > 1:
            previous = (agent.state.get("memo") or {}).get("last_pod") or {}
            if previous.get("run_id") == agent.state["run_id"]:
                candidates = [row for row in candidates if row["uid"] == previous.get("uid")]
    uids = {row["uid"] for row in candidates}
    if len(uids) != 1:
        return None, None
    uid = uids.pop()
    catalog = agent.state.get("catalog") or {}
    if (catalog.get("pods_truncated") or {}).get(agent.state["run_id"]) is not False:
        return uid, None

    endpoints = set()
    for row in candidates:
        value = row.get("pod_ip")
        if value is None or value == "":
            continue  # This observation cannot establish a competing endpoint.
        node = row.get("node")
        address = _source_address(value)
        if not isinstance(node, str) or not node.strip() or address is None:
            return uid, None
        endpoints.add((node, address))
    if len(endpoints) != 1:
        return uid, None

    node, address = endpoints.pop()
    for row in rows:
        if row["uid"] == uid:
            continue
        other_node = row.get("node")
        if isinstance(other_node, str) and other_node.strip() and other_node != node:
            continue
        if _source_address(row.get("pod_ip")) == address:
            return uid, None
    return uid, (node, str(address))


def _ip_value(value):
    if not isinstance(value, str) or "%" in value:
        return None
    try:
        return str(ipaddress.ip_address(value.rstrip(".").strip("[]")))
    except ValueError:
        return None


def _source_pod(text):
    origin = _POD_SOURCE.search(text) or _ENGLISH_POD_SOURCE.search(text)
    explicit = bool(origin or re.search(r"(?:파드|pod)\s*(?:ip|주소)?\s*(?:에서|로부터)$", text, re.I))
    return origin[1] if origin else None, explicit


def network_delivery(agent, question, *, screens=(), pid=None):
    """Resolve a scoped destination and inspect separate connection and delivery evidence.

    pid: the process the plan's target names; this check is scoped by the
    destination and the source pod, not by one process."""
    from .query import _ports

    run_id = agent.state["run_id"]
    if not run_id:
        return agent.need_run()
    clarification = {"status": "clarification", "message": "조회할 전송 대상 IP를 하나 지정해 주세요."}
    if _ENDPOINT_EXCLUSION.search(question) or (screens and not any(s.get("view") in _NETWORK_VIEWS for s in screens)):
        return clarification
    if _ports(question) or pid is not None:
        return {"status": "clarification",
                "message": "전송 근거는 목적지 IP와 출발 파드 범위로 확인할 수 있습니다. 이 범위로 조회할까요?"}

    mentions = [(ip, match) for match in _IP_TOKEN.finditer(question) if (ip := _ip_value(match[1]))]
    # Bind numbered references to the current screen. An older screen can still be
    # present in resolver targets when this turn also switches runs.
    current_items = (agent.state.get("memo") or {}).get("items", [])
    targets = getattr(agent, "targets", None) or {}
    references = {_ip_value((item.get("target") or {}).get("ioc")) for item in targets.get("items", [])
                  if item in current_items and item.get("run_id", run_id) == run_id}
    addresses = {ip for ip, _ in mentions} | (references - {None})
    if len(addresses) != 1:
        return clarification

    before, after = question, ""
    if mentions:
        _, destination = mentions[0]
        before, after = question[:destination.start()], question[destination.end():]
        if re.search(r"\bsource(?:\s+ip)?\s*[:=]?\s*$", before, re.I) or re.match(r"\s*(?:에서|으?로부터)", after):
            return clarification
    origin, explicit_source = _source_pod(before.rstrip())
    named_sources = set(_EMBEDDED_POD_SOURCE.findall(before + " " + after))
    if origin:
        named_sources.add(origin)
    if len(named_sources) > 1 or re.search(r"\bfrom\b", after, re.I) or (
            not explicit_source and not named_sources and re.search(r"\bfrom\b", before, re.I)):
        return {"status": "clarification", "message": "연결의 출발 파드를 하나 지정해 주세요."}
    if named_sources:
        origin, explicit_source = named_sources.pop(), True
    return _read_network_endpoint(agent, addresses.pop(), origin=origin, pod_source=explicit_source,
                                  owner=False, previous=False, http=True, send=True, tcp=True)


def _read_network_endpoint(agent, ip, *, origin, pod_source, owner, previous, http, send, tcp):
    from ..resolve import pod_scope
    from .query_fixed import checked_rows, expected_check

    run_id = agent.state["run_id"]
    selected, scope = pod_scope(agent)
    if pod_source and scope.get("pinned"):
        selected = None
    pod_uid, source = _endpoint_pod(agent, origin, selected) if pod_source or selected else (None, None)
    if (pod_source or selected) and pod_uid is None:
        return {"status": "clarification", "message": "연결의 출발 파드를 하나 지정해 주세요."}

    results = []
    checks = []
    compound = http and send
    tcp_scope = {"kind": "tcp"} if tcp else {}
    roles = {"sockets": "tcp_socket" if tcp_scope else "view",
             "conntrack": "tcp_conntrack" if tcp_scope else "view",
             "sessions": "http_request", "activities": "send_activity"}

    def find(view, where, **filters):
        args = {"run_id": run_id, "view": view, "where": where, "limit": 10, **filters}
        check = expected_check(roles[view], args) if compound else None
        # Every check reads to the end (12-08: no shared 4-second clock); each call keeps its own timeout.
        result = agent.call("find_rows", args)
        if check is not None:
            check = checked_rows(check, result)
        if check is not None:
            checks.append(check)
        result = {**result, "lookup_view": view}
        results.append(result)
        return result

    notes = []
    unresolved_reference = False
    node_scope = {"node": source[0]} if source else {}
    uid_scope = {"pod": pod_uid} if pod_uid else {}
    sock_where = {"dst_ip": ip, "state": {"op": "ne", "value": "LISTEN"}}
    ct_where = {"orig_dst_ip": ip}
    if pod_uid is None or source:
        if source:
            sock_where["src_ip"] = source[1]
            ct_where["orig_src_ip"] = source[1]
            notes.append("같은 run과 노드에서 파드 주소와 일치하는 출발 IP의 연결 흔적을 표시합니다.")
        sockets = find("sockets", sock_where, **tcp_scope, **node_scope)
        socket_evidence = _evidence(sockets) or {}
        rows = socket_evidence.get("data")
        rows = rows if isinstance(rows, list) else []
        incomplete_owners = (socket_evidence.get("truncated") is True or sockets.get("complete") is False
                             or type(sockets.get("matched")) is int and sockets["matched"] > len(rows))
        owners = [(entry.get("node_id") or row.get("node_id"), entry.get("host_pid"), entry.get("process_key"))
                  for row in rows if isinstance(row, dict) and isinstance(row.get("owners"), list)
                  for entry in row["owners"] if isinstance(entry, dict) and type(entry.get("host_pid")) is int
                  and entry["host_pid"] > 0
                  and (not row.get("node_id") or entry.get("node_id") in (None, row["node_id"]))
                  and (pod_uid is None or entry.get("pod_uid") == pod_uid
                       and isinstance(entry.get("process_key"), str) and entry["process_key"])]
        if owner and previous:
            identity = _previous_process(agent, run_id)
            if identity and identity in owners:
                notes.append(f"직전 프로세스(PID {identity[1]})를 이 조건의 소켓 소유자에서 확인했습니다.")
            elif identity:
                if incomplete_owners:
                    unresolved_reference = True
                notes.append(f"표시된 소켓에서 직전 프로세스(PID {identity[1]})와 일치하는 소유자는 확인되지 않았습니다.")
            else:
                unresolved_reference = True
                notes.append("직전 프로세스를 하나로 확인하지 못해 관측된 소켓 소유자를 표시합니다.")
        if owner and not owners:
            unresolved_reference = unresolved_reference or incomplete_owners
            notes.append("표시된 소켓에서 해당 파드의 소유 프로세스는 확인되지 않았습니다." if pod_uid else
                         "표시된 소켓에서 소유 프로세스는 확인되지 않았습니다.")
        elif owner and pod_uid and not previous:
            notes.append("해당 파드 UID와 일치하는 프로세스를 표시된 소켓의 소유자에서 확인했습니다.")
        if http and send or not owners:
            find("conntrack", ct_where, **tcp_scope, **node_scope)
    else:
        notes.append("파드의 출발 IP와 노드를 유일하게 확인할 수 없어 소켓과 연결 추적의 파드 범위를 확인하지 못했습니다.")
        for view, where in (("sockets", sock_where), ("conntrack", ct_where)):
            results.append({"status": "limited", "lookup_view": view})
            if compound:
                args = {"run_id": run_id, "view": view, "where": where, **tcp_scope, **uid_scope}
                checks.append({**expected_check(roles[view], args), "status": "scope_unresolved"})
    if http:
        find("sessions", {"remote_ip": ip, "direction": _OUTBOUND}, kind="http", **uid_scope, **node_scope)
    if send:
        send_where = {"object_label": {"op": "endpoint_ip", "value": ip}}
        if pod_uid:
            send_where["subject_pod_uid"] = {"op": "eq", "value": pod_uid}
        find("activities", send_where, kind="send", **uid_scope, **node_scope)
        notes.append("HTTP 요청과 전송 행위는 각 근거로 표시합니다. TCP 연결만으로 전송 성공을 판정할 수 없습니다.")

    result = _combine(results, notes=notes)
    if checks:
        result = {**result, "answer_checks": checks}
    if any(entry.get("status") != "ok" for entry in results):
        if not any(_evidence(entry) for entry in results):
            if pod_uid and not source:
                return {"status": "limited", "answer_state": "partial", "message": notes[0],
                        **({"answer_checks": checks} if checks else {})}
            return result
        return {**result, "status": "limited", "answer_state": "partial"}
    return {**result, "answer_state": "partial"} if unresolved_reference else result


def compare_runs(agent, alias, screen):
    """The same screen in another run and in the current one, side by side.

    The model names the other run as the analyst wrote it (a run ID, or a
    stage such as S0 within the same family of runs). Only completed runs
    count; the current run never changes."""
    from . import query_fixed

    current = agent.state["run_id"]
    rows = memo.load_catalog(agent).get("runs") or []
    names = [r["run_id"] for r in rows if r.get("status") == "complete" and r.get("run_id") != current]
    if alias in names:
        candidates = [alias]
    elif _STAGE.fullmatch(alias):
        def stage(name):
            parts = re.split(r"[-_.]+", name.casefold())
            return next(((tuple(parts[:index]), part.replace("+", "plus"), tuple(parts[index + 1:]))
                         for index, part in enumerate(parts) if index and _STAGE.fullmatch(part)), (None, None, ()))

        family, _, tail = stage(current)
        wanted = alias.casefold().replace("+", "plus")
        candidates = [name for name in names if family and stage(name)[:2] == (family, wanted)]
        # The same stage analyzed twice (12-04: rrudrok 27204e2 and 62873ad runs side by side):
        # the run from the same batch as the current one (same name after the stage).
        same_batch = [name for name in candidates if stage(name)[2] == tail]
        if len(candidates) > 1 and len(same_batch) == 1:
            candidates = same_batch
    else:
        candidates = []
    if len(candidates) != 1:
        suffix = " 후보: " + ", ".join(safe_text(name) for name in candidates[:5]) if candidates else ""
        listed = "" if candidates else " 완료된 run: " + (", ".join(safe_text(n) for n in names[:5]) or "없음")
        return {"status": "clarification", "message": f"비교할 run을 하나 지정해 주세요.{suffix}{listed}"}
    prior = candidates[0]
    filters = {key: value for key, value in screen.items() if key != "view"}
    scope = filters.get("k8s_scope") or {}
    if screen["view"] == "pod" and scope.get("kind") == "pod":
        name = scope["value"]
        if "/" in name:
            filters["pod"] = name  # each capture resolves its own Pod UID
        elif name != filters["pod"]:
            return {"status": "clarification", "message": "파드 상세를 비교하려면 namespace/name 또는 파드 UID를 알려 주세요."}
    decision = RouteDecision("query", view=screen["view"], filters=filters)
    # The same selectors on both runs; a PID belongs to one capture, so none is read from the question.
    a = query_fixed.run(agent, decision, run_id=prior, whole_run=True, infer_pid=False, answer_role="view")
    b = query_fixed.run(agent, decision, run_id=current, whole_run=True, infer_pid=False, answer_role="view")
    notes = [f"비교 기준 {safe_text(prior)} → 현재 {safe_text(current)}"]
    checks = [check for result in (a, b) for check in result.get("answer_checks", [])]
    if (len(checks) == 2 and checks[0]["selector"] == checks[1]["selector"]
            and checks[0]["evidence_id"] != checks[1]["evidence_id"]
            and all(check["view"] == screen["view"] and check["complete"] is True for check in checks)):
        left, right = (check["count"] for check in checks)
        notes.append(f"관측 행 {left} → {right}건 (차이 {right - left:+d}건).")
    return {**_combine([a, b], notes=notes), "answer_checks": checks}


def clarify_code_candidates(result, question):
    """For an ambiguous, process-specific pseudocode lookup, keep real numbered references."""
    if not re.search(r"의사코드|\bpseudocode\b", question, re.I):
        return result
    env = _evidence(result)
    if not env or env.get("view") != "code" or not isinstance(env.get("data"), list):
        return result
    digest = env.get("digest") or {}
    count = digest.get("same_name")
    selector = env.get("selector") or {}
    comms = {row["comm"].lower() for row in env["data"]
             if isinstance(row, dict) and isinstance(row.get("comm"), str) and len(row["comm"]) >= 3}
    names_process = selector.get("process_comm") or any(comm in question.lower() for comm in comms)
    if not names_process or type(count) is not int or count < 2:
        return result
    from ..screens import display_rows, render_screen

    # Use the same row order as the ordinary display so selecting a numbered
    # candidate will point to the actual recovered unit in the next turn.
    candidate_table = {key: value for key, value in digest.items() if key != "same_name"}
    rendered, displayed = render_screen({**env, "digest": candidate_table})
    if displayed == 0:
        return result
    rows = [row for _, row in display_rows(env)]
    pids = [row["host_pid"] for row in rows if type(row.get("host_pid")) is int]
    choice = "PID를 지정하거나 화면의 번호로 골라 주세요."
    if len(set(pids)) < len(pids):
        nodes = [f"{index}번 {safe_text(row['node_id'])[:64]}" for index, row in enumerate(rows, 1)
                 if isinstance(row.get("node_id"), str) and row["node_id"]]
        choice = "같은 PID를 가진 후보가 있어 화면의 번호로 골라 주세요."
        if nodes:
            choice += " 후보 노드: " + " · ".join(nodes) + "."
    message = (f"같은 함수 후보가 {count}개입니다. 어느 PID에서 복원한 함수를 볼까요? "
               + choice + " 예: 1번 의사코드 보여 줘.")
    return {**result, "status": "clarification", "clarification_kind": "code_unit",
            "message": message + "\n\n" + rendered}


def run(agent, lookup):
    from . import query_fixed

    if not agent.state["run_id"]:
        return agent.need_run()
    screens = lookup.get("screens", [])
    whole_run = lookup.get("whole_run", False)
    if len(screens) == 1:
        screen = screens[0]
        view = screen["view"]
        filters = {key: value for key, value in screen.items() if key != "view"}
        return query_fixed.run(agent, RouteDecision("query", view=view, filters=filters), whole_run=whole_run)
    return query_fixed.run_screens(agent, screens, whole_run=whole_run)



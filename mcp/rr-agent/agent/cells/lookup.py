"""Explicit read-only requests that can be resolved without a model."""
import ipaddress
import re
import time

from .. import memo
from ..router import RouteDecision, safe_text

_NAME = r"[\w][\w.\-]{0,79}"
_ADDRESS = r"(?:\[[0-9a-f:.]+\]|[0-9a-f:.]+)"
_PATH = r"/[^\s`\"'<>]+"
_SHOW = r"(?:\s*(?:보여\s*(?:줘|주세요)|알려\s*(?:줘|주세요)|조회(?:해\s*(?:줘|주세요))?))?"
_PATH_QUESTION = re.compile(rf"(?P<path>{_PATH})\s+(?:경로\s+)?변조\s*흔적{_SHOW}", re.I)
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
_ENDPOINT = re.compile(
    rf"(?P<ip>{_ADDRESS})(?:으로|로|에)\s+"
    r"(?P<request>연결된\s+소켓(?:\s+있(?:어|니|나요))?|접속한\s+프로세스(?:\s+(?:전부|누구야|있(?:어|니|나요)))?|"
    r"연결\s*흔적(?:\s+아직)?\s+남아\s*있어|(?:간|보낸)\s+http\s+요청(?:\s+내용)?|(?:유출|전송)한\s+기록)"
    rf"{_SHOW}", re.I,
)
_HTTP_PATH = re.compile(rf"(?P<path>{_PATH})(?:으로|로)\s+보낸\s+http\s+요청(?:\s+내용)?{_SHOW}", re.I)
_FILE_ACTION = re.compile(
    rf"(?P<target>{_PATH}|{_NAME})(?:에서|에)?\s+(?P<verb>읽은|쓴)\s+(?:파일\s+)?기록{_SHOW}", re.I,
)
_CODE = re.compile(rf"(?P<comm>{_NAME})의\s+(?P<name>[A-Za-z_][\w./*()\-]+)\s+(?:의사코드|코드){_SHOW}")
_BINDINGS = re.compile(rf"(?P<comm>{_NAME})(?:의)?\s+Go\s+객체가\s+잡고\s+있는\s+소켓{_SHOW}", re.I)
_COMPARE = re.compile(rf"노드(?:끼리|\s*간)\s+통신\s*관계{_SHOW}\s*\(?(?P<run>[\w.+-]{{1,96}})(?:과|와)\s+비교\)?")
_STAGE = re.compile(r"s\d+|t(?:plus|\+)\d+", re.I)
_DESTINATION = re.compile(rf"(?<![\w.:\[])({_ADDRESS})\s*(?:으로|로|에)\s*", re.I)
_POD_SOURCE = re.compile(r"(?<![\w/.-])([a-z0-9][a-z0-9/.-]*)"
                         r"(?:의?\s+(?:파드|pod)\s*(?:ip|주소)?)?(?:에서|로부터)\s*$", re.I)
_PREVIOUS_PROCESS = re.compile(r"(?:방금|아까|직전(?:에)?)\s*(?:본|확인한|보여\s*준)?\s*프로세스")
_OUTBOUND = ["outbound", "request", "client", "send", "write"]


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
    """A full match is required. Compound requests stay with the regular router."""
    text = question.strip().rstrip("?!").strip()
    if match := _PATH_QUESTION.fullmatch(text):
        return {"screens": [_one("drift", query=match["path"])]}
    if match := _HTTP_PATH.fullmatch(text):
        return {"endpoint": {"uri": match["path"], "view": "sessions"}}
    if (selectors := process_selectors(text)) is not None:
        return {"screens": [_one("processes", **selectors)]}
    if match := _ENDPOINT.fullmatch(text):
        try:
            ip = str(ipaddress.ip_address(match["ip"].strip("[]")))
        except ValueError:
            return None
        request = match["request"].lower()
        view = "sessions" if "http" in request or "기록" in request else (
            "conntrack" if "흔적" in request else "sockets")
        return {"endpoint": {"ip": ip, "view": view}}
    if match := _FILE_ACTION.fullmatch(text):
        target = match["target"]
        if target.endswith("에서"):
            target = target[:-2]
        elif target.endswith("에"):
            target = target[:-1]
        verb = "read" if match["verb"] == "읽은" else "write"
        return {"screens": [_one("activities", kind=verb, query=target), _one("files", query=target)]}
    if match := _CODE.fullmatch(text):
        return {"screens": [_one("code", query=match["name"], process_comm=comm_prefix(match["comm"]))]}
    if match := re.fullmatch(rf"(?P<name>[A-Za-z_]\w*(?:\.\w+)+)\s+(?:의사코드|코드){_SHOW}", text):
        from .query import function_name
        if function_name(match["name"]) is not None:
            return {"screens": [_one("code", query=match["name"])]}
    if match := _BINDINGS.fullmatch(text):
        return {"screens": [_one("bindings", option=["socket"], process_comm=comm_prefix(match["comm"], trim_particle=True))]}
    if match := _COMPARE.fullmatch(text):
        return {"compare": match["run"]}
    if re.fullmatch(rf"노드(?:끼리|\s*간)\s+통신\s*관계{_SHOW}", text):
        return {"screens": [_one("between", option=["cross_node"])]}
    if match := re.fullmatch(rf"(?:#(?P<ref>[1-9][0-9]?)|(?P<num>[1-9][0-9]?)번)\s+(?:의사코드|코드){_SHOW}", text):
        return {"ref": "#" + (match["ref"] or match["num"])}
    if re.fullmatch(rf"삭제한\s+파일{_SHOW}", text):
        return {"screens": [_one("activities", kind="delete"), _one("files", option=["unlinked"])]}
    if re.fullmatch(rf"외부\s+ip\s*목록{_SHOW}", text, re.I):
        return {"external": True}
    if re.fullmatch(rf"클라우드\s+자격\s*증명{_SHOW}", text, re.I):
        return {"screens": [_one("secrets", kind="cloud_credential")], "whole_run": True}
    if re.fullmatch(r"분석\s*(?:다\s*)?끝났(?:어|나요)\?\s*(?:빠진\s*(?:데|곳)\s*(?:있어|있나요))", text):
        return {"status": True}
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


def _endpoint(agent, request):
    from ..resolve import pod_scope

    run_id = agent.state["run_id"]
    ip = request.get("ip")
    view = request["view"]

    def find(name, query, where, **filters):
        args = {"run_id": run_id, "view": name, "where": where, "limit": 10, **filters}
        if ip is None or ":" not in ip:
            args["query"] = query
        pod, scope = pod_scope(agent, name)
        if pod:
            args["pod"] = pod
        result = agent.call("find_rows", args)
        item = _evidence(result)
        if item is not None and scope:
            item["scope"] = scope
        return {**result, "lookup_view": name}

    if view == "conntrack":
        return find(view, ip, {"orig_dst_ip": ip})
    if view == "sockets":
        primary = find(view, ip, {"dst_ip": ip})
        item = _evidence(primary)
        if item is None or any(row.get("owners") for row in item.get("data", []) if isinstance(row, dict)):
            return primary
    else:
        uri = request.get("uri")
        where = {"path_or_uri": uri} if uri else {"remote_ip": ip}
        where["direction"] = ["outbound", "request", "client", "send", "write"]
        primary = find(view, uri or ip, where, kind="http")
        if ip is None or _evidence(primary) is None or primary.get("matched", 0):
            return primary
    # Conntrack has node scope only. Keep its source distinct from a Pod-scoped search.
    secondary = find("conntrack", ip, {"orig_dst_ip": ip})
    notes = (["연결 기록만으로 프로세스 소유자를 지정할 수 없습니다."] if view == "sockets" else
             ["TCP 연결 흔적으로 HTTP 요청이나 전송을 확인할 수 없습니다."])
    return _combine([primary, secondary], notes=notes)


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


def contextual_endpoint(agent, question, *, screens=()):
    """Use a chosen network view to satisfy explicit follow-ups after routing."""
    from mcp_server.service import MAX_SCAN_SECONDS
    from ..resolve import pod_scope

    if not any(s.get("view") in {"sockets", "conntrack", "sessions", "activities"} for s in screens):
        return None
    if re.search(r"말고|대신|아닌|제외|비교|보고서|삭제|재분석|들어온|받은\s*연결|수신\s*연결", question):
        return None
    destinations = list(_DESTINATION.finditer(question))
    if len(destinations) != 1:
        return None
    dest = destinations[0]
    try:
        ip = str(ipaddress.ip_address(dest[1].strip("[]")))
    except ValueError:
        return None
    text = question[dest.end():]
    previous = bool(_PREVIOUS_PROCESS.search(text))
    owner = "소유" in text and "프로세스" in text
    http = bool(re.search(r"\bhttp\s*(?:요청|세션)", text, re.I))
    send = bool(re.search(r"(?:데이터\s*)?전송|유출", text))
    connection = bool(re.search(r"\bTCP\b|연결|소켓", text, re.I))
    origin_text = question[:dest.start()].rstrip()
    origin = _POD_SOURCE.search(origin_text)
    names_pod_source = bool(origin or re.search(r"(?:파드|pod)\s*(?:ip|주소)?\s*(?:에서|로부터)$", origin_text, re.I))
    if not (connection and (owner and (previous or names_pod_source) or http and send)):
        return None

    run_id = agent.state["run_id"]
    selected, scope = pod_scope(agent)
    if names_pod_source and scope.get("pinned"):
        selected = None
    pod_uid, source = _endpoint_pod(agent, origin[1] if origin else None, selected) if names_pod_source or selected else (None, None)
    if (names_pod_source or selected) and pod_uid is None:
        return {"status": "clarification", "message": "연결의 출발 파드를 하나 지정해 주세요."}

    deadline = time.monotonic() + MAX_SCAN_SECONDS
    results = []

    def find(view, where, **filters):
        if time.monotonic() >= deadline:
            result = {"status": "limited"}
        else:
            result = agent.call("find_rows", {"run_id": run_id, "view": view, "where": where, "limit": 10, **filters})
        result = {**result, "lookup_view": view}
        results.append(result)
        return result

    notes = []
    unresolved_reference = False
    node_scope = {"node": source[0]} if source else {}
    uid_scope = {"pod": pod_uid} if pod_uid else {}
    tcp_scope = {"kind": "tcp"} if re.search(r"\bTCP\b", text, re.I) else {}
    if pod_uid is None or source:
        sock_where = {"dst_ip": ip, "state": {"op": "ne", "value": "LISTEN"}}
        ct_where = {"orig_dst_ip": ip}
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
        results.extend({"status": "limited", "lookup_view": view} for view in ("sockets", "conntrack"))
    if http:
        find("sessions", {"remote_ip": ip, "direction": _OUTBOUND}, kind="http", **uid_scope, **node_scope)
    if send:
        send_where = {"object_label": {"op": "endpoint_ip", "value": ip}}
        if pod_uid:
            send_where["subject_pod_uid"] = {"op": "eq", "value": pod_uid}
        find("activities", send_where, kind="send", **uid_scope, **node_scope)
        notes.append("HTTP 요청과 전송 행위는 각 근거로 표시합니다. TCP 연결만으로 전송 성공을 판정할 수 없습니다.")

    result = _combine(results, notes=notes)
    if any(entry.get("status") != "ok" for entry in results):
        if not any(_evidence(entry) for entry in results):
            if pod_uid and not source:
                return {"status": "limited", "answer_state": "partial", "message": notes[0]}
            return result
        return {**result, "status": "limited", "answer_state": "partial"}
    return {**result, "answer_state": "partial"} if unresolved_reference else result


def _compare(agent, alias):
    from . import query_fixed

    current = agent.state["run_id"]
    rows = memo.load_catalog(agent).get("runs") or []
    names = [r["run_id"] for r in rows if r.get("status") == "complete" and r.get("run_id") != current]
    if alias in names:
        candidates = [alias]
    elif _STAGE.fullmatch(alias):
        def stage(name):
            parts = re.split(r"[-_.]+", name.casefold())
            return next(((tuple(parts[:index]), part.replace("+", "plus"))
                         for index, part in enumerate(parts) if index and _STAGE.fullmatch(part)), (None, None))

        family, _ = stage(current)
        candidates = [name for name in names if family and stage(name) == (family, alias.casefold().replace("+", "plus"))]
    else:
        candidates = []
    if len(candidates) != 1:
        suffix = " 후보: " + ", ".join(safe_text(name) for name in candidates[:5]) if candidates else ""
        return {"status": "clarification", "message": f"비교할 등록 run ID를 하나 지정해 주세요.{suffix}"}
    prior = candidates[0]
    screen = RouteDecision("query", view="between", filters={"option": ["cross_node"]})
    a = query_fixed.run(agent, screen, run_id=prior, whole_run=True)
    b = query_fixed.run(agent, screen, run_id=current, whole_run=True)
    nums = [(_evidence(result) or {}).get("digest", {}) for result in (a, b)]
    notes = [f"비교 기준 {safe_text(prior)} → 현재 {safe_text(current)}"]
    if all(type(d.get("total")) is int and not d.get("partial") for d in nums):
        left, right = (d["total"] for d in nums)
        notes.append(f"관측 행 {left} → {right}건 (차이 {right - left:+d}건).")
    return _combine([a, b], notes=notes)


def run(agent, lookup):
    from . import analyze, query_fixed

    if not agent.state["run_id"]:
        return agent.need_run()
    if lookup.get("status"):
        return analyze.run(agent, RouteDecision("analyze", action="get_status"))
    if lookup.get("external"):
        return _external_ips(agent)
    if lookup.get("compare"):
        return _compare(agent, lookup["compare"])
    if lookup.get("endpoint"):
        return _endpoint(agent, lookup["endpoint"])
    screens = lookup["screens"]
    whole_run = lookup.get("whole_run", False)
    if len(screens) == 1:
        view = screens[0]["view"]
        filters = {key: value for key, value in screens[0].items() if key != "view"}
        return query_fixed.run(agent, RouteDecision("query", view=view, filters=filters), whole_run=whole_run)
    return query_fixed.run_screens(agent, screens, whole_run=whole_run)


def _external_ips(agent):
    """Classify addresses using recovered topology; an unknown private address may be local."""
    results = []
    incomplete = False
    limit = min(getattr(getattr(agent.service.config, "limits", None), "max_rows", 100), 30)

    def rows(view, **filters):
        nonlocal incomplete
        for offset in range(0, 20 * limit, limit):
            result = agent.call("get_result", {"run_id": agent.state["run_id"], "view": view,
                                                 "limit": limit, "offset": offset, **filters})
            results.append(result)
            evidence = _evidence(result)
            if evidence is None or not isinstance(evidence.get("data"), list):
                incomplete = True
                return
            data = evidence["data"]
            yield from (row for row in data if isinstance(row, dict))
            digest = evidence.get("digest") or {}
            if evidence.get("truncated") or (digest.get("partial") and not digest.get("known_total")):
                incomplete = True
                return
            total = digest.get("total")
            if type(total) is int and offset + limit >= total or len(data) < limit:
                return
        incomplete = True

    def address(value):
        try:
            return ipaddress.ip_address(value) if isinstance(value, str) else None
        except ValueError:
            return None

    internal = {address(row.get("pod_ip")) for row in rows("pods")}
    internal.update(address(row.get("service_vip")) for row in rows("between"))
    observed = {address(row.get("value") or row.get("indicator_value")) for row in rows("indicators", kind="ip")}
    observed.discard(None)
    candidates = [ip for ip in observed - internal if not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)]
    public = sorted(str(ip) for ip in candidates if ip.is_global)
    unknown = sorted(str(ip) for ip in candidates if not ip.is_global)
    if not any(_evidence(result) for result in results):
        return results[0]
    lines = ["캡처의 IP 지표와 복구된 파드·서비스 주소를 대조했습니다.",
             f"복구된 파드·서비스 주소와 일치한 지표 {len(observed & internal)}개",
             f"공개 라우팅 주소 후보 {len(public)}개",
             f"토폴로지에서 확인되지 않은 비공인 주소 {len(unknown)}개"]
    for label, values in (("공개 주소 후보", public), ("범위 미분류", unknown)):
        if values:
            lines.append(f"{label}: " + ", ".join(values[:25]) + (f" 외 {len(values)-25}개" if len(values) > 25 else ""))
    if incomplete:
        lines.append("일부 조회가 제한되어 표시된 수는 확인한 범위 기준입니다.")
    ids = [evidence["id"] for result in results if (evidence := _evidence(result)) and evidence.get("id")]
    if ids:
        lines.append("근거: " + ", ".join(ids))
    return {"status": "ok", "message": "\n".join(lines), "evidence_ids": ids}

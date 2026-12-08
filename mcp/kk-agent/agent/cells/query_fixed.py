"""Fixed screens: one rrudrok view per call, selectors checked by the cell."""
from copy import deepcopy
import re

from mcp_server.rrudrok_cli import GLOBAL_FILTERS, TYPED_QUERY_FILTERS

from ..evidence import semantic_selector
from ..manual import SELECTORS
from ..resolve import pod_scope
from ..router import VIEWS, RouteDecision, safe_text

FIXED_SELECTORS = (*SELECTORS, "process_comm", "pid", "node", "pod", "where", "group_by", "k8s_scope")
_COUNTABLE_VIEWS = frozenset({"activities", "between", "conntrack", "drift", "files", "open-files",
                             "processes", "sessions", "sockets", "timeline"})
_PID_END = r"(?=$|[\s`?!,)]|\.(?![0-9])|(?:에서|으로|에게|부터|까지|번|의|와|과|을|를|이|가|은|는|도|만)(?=$|[\s?!.,)]))"
_PID_LABELS = (
    re.compile(rf"(?<![\w-])(?:host\s+)?pid\b\s*[:=]?\s*`?([1-9][0-9]{{0,9}}){_PID_END}", re.I),
    re.compile(r"(?<![\w.:/])([1-9][0-9]{0,9})\s*(?:번\s*)?pid\b", re.I),
)
def expected_check(role, args):
    """Keep the requested scope independently of the returned evidence."""
    return {"role": role, "run_id": args["run_id"], "view": args["view"],
            "selector": deepcopy(semantic_selector(args)), "status": "not_run",
            "evidence_id": None, "complete": None, "count": None}


def checked_rows(check, result):
    """A row count is exact only for the completed, requested scope."""
    status = result.get("status")
    if not isinstance(status, str) or not status:
        status = "error"
    check = {**check, "status": status}
    if status not in {"ok", "limited"}:
        return check
    env = result.get("evidence")
    if not isinstance(env, dict):
        return check
    evidence_id = env.get("id")
    if not isinstance(evidence_id, str) or not re.fullmatch(r"E-[a-f0-9]{16}", evidence_id):
        evidence_id = None
    selector = env.get("selector")
    scope = env.get("scope")
    run_id, view = env.get("run_id"), env.get("view")
    if (isinstance(run_id, str) and run_id != check["run_id"]
            or isinstance(view, str) and view != check["view"]
            or isinstance(selector, dict) and semantic_selector(selector) != check["selector"]
            or scope is not None and (not isinstance(scope, dict) or scope.get("unscoped_pod")
                                      or scope.get("whole_run") and check["selector"].get("pod"))):
        # The answer layer uses the rejected ID only to exclude the mismatched
        # envelope from display and memo. The service has already audited it.
        return {**check, "status": "scope_mismatch", "evidence_id": evidence_id}
    if not isinstance(run_id, str) or not isinstance(view, str) or not isinstance(selector, dict):
        return {**check, "status": "scope_unverified"}
    if evidence_id is None:
        return check
    digest = env.get("digest")
    if not isinstance(digest, dict):
        return {**check, "evidence_id": evidence_id}
    # A full find_rows scan is required even when its display page was truncated.
    # get_result can instead carry an exact native total before all rows are read.
    scan_complete = (result.get("complete") is True if "where" in check["selector"]
                     else result.get("complete") is not False)
    complete = (status == "ok" and scan_complete
                and (digest.get("partial") is not True or digest.get("known_total") is True))
    total = digest.get("total")
    matched = result.get("matched")
    rows = env.get("data")
    if (type(total) is not int or total < 0
            or "matched" in result and (type(matched) is not int or matched != total)
            or isinstance(rows, list) and len(rows) > total):
        return {**check, "evidence_id": evidence_id, "complete": False}
    if not complete:
        # The service reports this many matches in the range it read. An
        # incomplete scan with zero matches cannot establish absence.
        observed = matched if type(matched) is int and matched > 0 else None
        return {**check, "evidence_id": evidence_id, "complete": False, "count": observed}
    return {**check, "evidence_id": evidence_id, "complete": True, "count": total}


def _screen_roles(screens):
    """Give paired file observations their own labels, and keep other row counts generic."""
    roles = ["view" if screen["view"] in _COUNTABLE_VIEWS
             and not (screen["view"] == "sockets" and "filters" in (screen.get("option") or ()))
             else None for screen in screens]
    for index, screen in enumerate(screens):
        verb = screen.get("kind")
        if screen["view"] != "activities" or verb not in {"read", "write"}:
            continue
        where = screen.get("where") or {}
        target = where.get("object_label")
        if (not isinstance(target, dict) or target.get("op") not in {"eq", "basename"}
                or where.get("verb") != {"op": "eq", "value": verb}):
            continue
        for other, file_screen in enumerate(screens):
            if file_screen["view"] == "files" and (file_screen.get("where") or {}).get("path") == target:
                roles[index], roles[other] = f"file_{verb}", "file_trace"
    return roles


def _which_pod(agent):
    """Ask with the real pod names (each once) instead of a fixed example."""
    from ..resolve import _pods
    pods = _pods(agent)
    if not pods:
        return {"status": "clarification", "message": "어떤 파드를 볼까요? /pod namespace/name 으로 선택할 수 있습니다."}
    shown = ", ".join(pods[:10]) + (f" 외 {len(pods) - 10}개" if len(pods) > 10 else "")
    return {"status": "clarification",
            "message": f"어떤 파드를 볼까요? 있는 파드: {shown}. 이름을 넣어 다시 말씀하거나 /pod namespace/name 으로 골라 주세요."}


def explicit_pids(question):
    """Match labelled PIDs, excluding quoted text and numeric URI components."""
    text = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'|`[^`\n]*[a-zA-Z][^`\n]*`', " ", question or "")
    return {int(pid) for pattern in _PID_LABELS for pid in pattern.findall(text) if int(pid) <= 2**31 - 1}


def _code_row_matches(row, args):
    if not isinstance(row, dict):
        return False
    for key, field in (("pid", "host_pid"), ("node", "node_id"), ("unit", "unit_id")):
        if key in args and row.get(field) != args[key]:
            return False
    pod, uid = args.get("pod"), row.get("pod_uid")
    if pod and uid:
        from mcp_server.digest import pod_label
        return pod in (uid, row.get("pod_name"), pod_label(row))
    return True


def _process_scope(agent, args, process_comm=None, *, infer_pid=True):
    """Use an explicit PID, or resolve a named owner to one observed process.

    infer_pid reads a labelled PID from the question's text. Only the offline
    path (no model) does that; with a model the plan's target carries the PID
    (agent/subject.py) and every caller passes infer_pid=False."""
    view = args["view"]
    if "pid" not in GLOBAL_FILTERS.get(view, ()):
        return None
    question = agent.state.get("question") or ""
    pids = explicit_pids(question) if infer_pid and "pid" not in args else set()
    if len(pids) > 1:
        return {"status": "clarification", "message": "조회할 PID를 하나 골라 주세요."}
    if pids:
        args["pid"] = pids.pop()
        return None
    # The process the model named for this screen (plan "process"); a code
    # screen keeps its own candidate handling (service._code).
    if not process_comm or view == "code":
        return None
    process_name = process_comm
    from .lookup import comm_prefix
    comm = comm_prefix(process_name)
    match = agent.call("find_rows", {"run_id": args["run_id"], "view": "processes", "query": comm,
                                     "where": {"comm": comm},
                                     "fields": ["comm", "host_pid", "node_id"], "limit": 20,
                                     **({"pod": args["pod"]} if args.get("pod") else {})})
    if match.get("status") not in {"ok", "limited"}:
        return match
    rows = (match.get("evidence") or {}).get("data") or []
    identities = set()
    for row in rows:
        if not isinstance(row, dict) or str(row.get("comm", "")).casefold() != comm.casefold():
            continue
        node = row.get("node_id") or row.get("node_name") or row.get("node")
        pid = row.get("host_pid")
        if type(pid) is int and pid > 0 and (node is None or isinstance(node, str)):
            identities.add((node, pid))
    matched = match.get("matched")
    if not identities and type(matched) is int and matched <= len(rows) and match.get("complete") is not False:
        return {"status": "clarification",
                "message": f"이 run에서 '{safe_text(process_name)}' 프로세스를 찾지 못했습니다. 이름을 확인하거나 PID를 알려 주세요."}
    if len(identities) != 1 or type(matched) is not int or matched > len(rows) or match.get("complete") is False:
        candidates = ", ".join(f"{safe_text(node or '노드 미확인')} PID {pid}"
                               for node, pid in sorted(identities, key=lambda pair: (pair[0] or "", pair[1]))[:6])
        hint = f" 확인된 후보: {candidates}." if candidates else ""
        return {"status": "clarification",
                "message": f"{safe_text(process_name)}의 PID를 하나로 확인할 수 없습니다.{hint} 파드나 PID를 지정해 주세요."}
    node, args["pid"] = identities.pop()
    if node:
        args["node"] = node
    elif not args.get("pod"):
        return {"status": "clarification",
                "message": f"{safe_text(process_name)}의 노드 범위가 확인되지 않습니다. 파드를 지정해 주세요."}
    if str(args.get("query", "")).casefold() in {process_name.casefold(), comm.casefold()}:
        args.pop("query")
    targets = getattr(agent, "targets", None)
    if isinstance(targets, dict):
        targets.setdefault("matched", []).append(f"{safe_text(process_name)} · PID {args['pid']}" +
                                                 (f" · {safe_text(node)}" if node else ""))
    return None


def run(agent, decision, *, run_id=None, whole_run=False, infer_pid=True, answer_role=None):
    run_id = run_id or agent.state["run_id"]
    if not run_id:
        return agent.need_run()
    if decision.view not in VIEWS:
        raise ValueError("Unsupported fixed view")
    from ..screens import ROWS
    # The screen numbers ROWS rows; the digest counts the whole result anyway.
    args = {"run_id": run_id, "view": decision.view, "limit": ROWS, "offset": 0}
    for key in SELECTORS:
        value = decision.filters.get(key)
        if value:
            args[key] = value
    if "pid" in decision.filters and "pid" in GLOBAL_FILTERS.get(decision.view, ()):
        args["pid"] = decision.filters["pid"]
    if isinstance(decision.filters.get("node"), str) and "node" in GLOBAL_FILTERS.get(decision.view, ()):
        args["node"] = decision.filters["node"]  # the one process's node (agent/subject.py)
    if decision.view == "pods" and decision.filters.get("group_by") == "namespace":
        args["option"] = list(dict.fromkeys([*args.get("option", ()), "group_namespace"]))
    roster = decision.filters.get("k8s_scope")
    pod, scope = pod_scope(agent, decision.view, run_id=run_id, options=args.get("option", ()),
                           whole_run=whole_run or bool(roster))
    if roster and roster["kind"] == "pod":
        pod = decision.filters["pod"]
        scope = {"pod": roster["value"], "pinned": False}
    if pod:
        args["pod"] = pod
    if decision.view == "pod" and "pod" not in args:
        return _which_pod(agent)
    process_comm = decision.filters.get("process_comm")
    early = _process_scope(agent, args, process_comm, infer_pid=infer_pid)
    if early is not None:
        if answer_role:
            check = expected_check(answer_role, args)
            return {**early, "answer_checks": [checked_rows(check, early)]}
        return early
    unit = (getattr(agent, "targets", None) or {}).get("code_unit")
    if decision.view == "code" and isinstance(unit, dict) and unit.get("unit"):
        # "2번 코드 보여 줘" after a list of functions: that function, in that process.
        if args.get("pid") is not None and args["pid"] != unit.get("pid"):
            return {"status": "clarification", "message": "질문에 지정한 PID와 가리킨 함수의 PID가 다릅니다. 어느 쪽을 볼까요?"}
        args.pop("query", None)
        args["unit"] = unit["unit"]
        if type(unit.get("pid")) is int:
            args["pid"] = unit["pid"]
        if isinstance(unit.get("node"), str):
            args["node"] = unit["node"]
    elif decision.view == "code" and process_comm:
        args["process_comm"] = process_comm
    where = decision.filters.get("where")
    if where:
        if decision.view == "drift" and "host_pid" in where and re.search(r"방금|직전", agent.state.get("question", "")):
            from .lookup import _previous_process
            identity = _previous_process(agent, run_id)
            if identity and identity[1] == args.get("pid"):
                args["node"] = identity[0]
                where = {**where, "process_key": {"op": "eq", "value": identity[2]}}
        args.pop("offset")
        args["where"] = where
    check = expected_check(answer_role, args) if answer_role else None
    result = agent.call("find_rows" if where else "get_result", args)
    if decision.view == "code" and "unit" not in args and "pid" not in args and not process_comm:
        result = _code_by_process(agent, args, result)
    env = result.get("evidence")
    if isinstance(env, dict):
        if scope:
            env["scope"] = scope
        if decision.view == "pods" and decision.filters.get("group_by") == "node":
            env["group_by"] = "node"
        if decision.view == "code" and ("pid" in args or "unit" in args):
            data = env.get("data")
            code_rows = [data.get("unit")] if isinstance(data, dict) and data.get("unit") else data if isinstance(data, list) else []
            if not all(_code_row_matches(row, args) for row in code_rows):
                return {"status": "unverified", "answer_state": "mismatch",
                        "message": "조회 결과의 함수 소유 프로세스나 함수 식별자가 요청과 일치하지 않습니다."}
        typed_read = any(key in args for key in TYPED_QUERY_FILTERS)
        if typed_read or where or "pid" in decision.filters or (
                decision.view == "processes" and args.get("kind") and args.get("query")):
            keys = ("kind", "query", "where", "pid", "pod", "node", *TYPED_QUERY_FILTERS)
            expected = {key: args[key] for key in keys if key in args}
            result = {**result, "query_requirements": [{"view": decision.view, "selector": expected}]}
    if check is not None:
        check = checked_rows(check, result)
        # Older callers can supply a screen without its run or selector. Keep
        # the existing screen for generic reads without claiming a verified count.
        if answer_role != "view" or check["status"] != "scope_unverified":
            result = {**result, "answer_checks": [check]}
    return result


def _code_by_process(agent, args, result):
    """Same function name in several processes: the question names one of
    them ("stratum_miner의 main.main") → that process's function."""
    env = result.get("evidence") if isinstance(result, dict) else None
    if not isinstance(env, dict) or type((env.get("digest") or {}).get("same_name")) is not int:
        return result
    from ..resolve import _NAMED_POD
    question = _NAMED_POD.sub(" ", (agent.state.get("question") or "").lower())
    rows = [r for r in env.get("data") or [] if isinstance(r, dict)]
    named = {(r.get("comm"), r.get("host_pid")) for r in rows
             if isinstance(r.get("comm"), str) and len(r["comm"]) >= 3
             and re.search(r"(?<![a-z0-9_.-])" + re.escape(r["comm"].lower()) + r"(?![a-z0-9_.-])", question)
             and type(r.get("host_pid")) is int}
    if len(named) != 1:
        return result
    comm, pid = named.pop()
    again = agent.call("get_result", dict(args, pid=pid))
    if isinstance(again.get("evidence"), dict):
        targets = getattr(agent, "targets", None)
        if isinstance(targets, dict):
            targets.setdefault("matched", []).append(f"같은 이름 함수 중 {comm}(pid {pid})의 함수")
        return again
    return result


def run_screens(agent, screens, *, whole_run=False):
    """need=show with several screens: each one as it is, side by side, no CodeAct.

    One result with every envelope in screen order; the memo numbers their
    rows the same way. A screen that failed is listed, never dropped quietly."""
    results = []
    for screen, role in zip(screens, _screen_roles(screens)):
        decision = RouteDecision("query", view=screen["view"],
                                 filters={key: screen[key] for key in FIXED_SELECTORS if screen.get(key)})
        result = run(agent, decision, whole_run=whole_run, infer_pid=False, answer_role=role)
        if result.get("status") == "clarification":
            return result  # e.g. which pod: one question, before any partial answer
        results.append((screen, result))
    shown = [(screen, result) for screen, result in results
             if result.get("status") in ("ok", "limited") and isinstance(result.get("evidence"), dict)]
    checks = [check for _, result in results for check in result.get("answer_checks", [])]
    if not shown:
        return {**results[0][1], **({"answer_checks": checks} if checks else {})}
    combined = {"status": "ok", "evidence": [result["evidence"] for _, result in shown],
                "views": [screen["view"] for screen, _ in shown]}
    requirements = [item for _, result in results for item in result.get("query_requirements", [])]
    if requirements:
        combined["query_requirements"] = requirements
    if any(result.get("status") == "limited" for _, result in shown):
        combined["status"] = "limited"
    failed = [{"view": screen["view"], "status": result.get("status"),
               "error": safe_text(str(result.get("error") or ""))[:200]}
              for screen, result in results if (screen, result) not in shown]
    if failed:
        combined["failed"] = failed
    if checks:
        combined["answer_checks"] = checks
    return combined

"""Fixed screens: one rrudrok view per call, selectors checked by the cell."""
import re

from mcp_server.rrudrok_cli import GLOBAL_FILTERS

from ..manual import POD_VIEWS, SELECTORS, WHOLE_RUN_WORDS
from ..router import VIEWS, RouteDecision, safe_text

_PID_LABELS = (
    re.compile(r"(?<![\w-])(?:host\s+)?pid\b\s*[:=]?\s*([1-9][0-9]{0,9})(?![\w.:/])", re.I),
    re.compile(r"(?<![\w.:/])([1-9][0-9]{0,9})\s*(?:번\s*)?pid\b", re.I),
)
_OWNER = re.compile(
    r"(?<![\w./-])([A-Za-z_][A-Za-z0-9_.-]{1,63})"
    r"(?:에\s*붙은|가\s*(?:열고\s*있는|연\s*파일)|의\s+(?:c?bpf|필터|(?:go\s+)?객체)|"
    r"\s+(?:go\s+객체|(?:프로세스\s+)?c?bpf))",
    re.I,
)


def _which_pod(agent):
    """Ask with the real pod names (each once) instead of a fixed example."""
    from ..resolve import _pods
    pods = _pods(agent)
    if not pods:
        return {"status": "clarification", "message": "어떤 파드를 볼까요? /pod namespace/name 으로 선택할 수 있습니다."}
    shown = ", ".join(pods[:10]) + (f" 외 {len(pods) - 10}개" if len(pods) > 10 else "")
    return {"status": "clarification",
            "message": f"어떤 파드를 볼까요? 있는 파드: {shown}. 이름을 넣어 다시 말씀하거나 /pod namespace/name 으로 골라 주세요."}


def _process_scope(agent, args, process_comm=None):
    """Use an explicit PID, or resolve a named owner to one observed process."""
    view = args["view"]
    if "pid" not in GLOBAL_FILTERS.get(view, ()):
        return None
    question = agent.state.get("question") or ""
    pids = {int(pid) for pattern in _PID_LABELS for pid in pattern.findall(question) if int(pid) <= 2**31 - 1}
    if len(pids) > 1:
        return {"status": "clarification", "message": "조회할 PID를 하나 골라 주세요."}
    if pids:
        args["pid"] = pids.pop()
        return None
    if view not in {"bindings", "open-files"} and not (view == "sockets" and "filters" in args.get("option", ())):
        return None
    names = [process_comm] if process_comm else list(dict.fromkeys(_OWNER.findall(question)))
    if len(names) != 1:
        return None
    process_name = names[0]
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


def run(agent, decision, *, run_id=None, whole_run=False):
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
    # A pod the analyst named or pointed at was matched into focus by resolve
    # (its UID when known: names repeat). A question that asks for the whole
    # run, without naming a pod itself, is not narrowed by a pod picked earlier.
    focus = agent.state["focus"].get("pod")
    whole_run = whole_run or (bool(focus) and _asks_whole_run(agent, decision.view, args.get("option", ())))
    # Only views that rrudrok narrows by pod (--pod) get the selected pod.
    if focus and not whole_run and (decision.view in POD_VIEWS or decision.view == "pod"):
        args["pod"] = focus
    if decision.view == "pod" and "pod" not in args:
        return _which_pod(agent)
    process_comm = decision.filters.get("process_comm")
    early = _process_scope(agent, args, process_comm)
    if early is not None:
        return early
    unit = (getattr(agent, "targets", None) or {}).get("code_unit")
    if decision.view == "code" and isinstance(unit, dict) and unit.get("unit"):
        # "2번 코드 보여 줘" after a list of functions: that function, in that process.
        args.pop("query", None)
        args["unit"] = unit["unit"]
        if type(unit.get("pid")) is int:
            args["pid"] = unit["pid"]
        if isinstance(unit.get("node"), str):
            args["node"] = unit["node"]
    elif decision.view == "code" and process_comm:
        args["process_comm"] = process_comm
    result = agent.call("get_result", args)
    if decision.view == "code" and "unit" not in args and not process_comm:
        result = _code_by_process(agent, args, result)
    if "pod" in args and isinstance(result.get("evidence"), dict):
        # Shown on the screen: which pod this result was narrowed to, by name.
        result["evidence"]["scope"] = {"pod": agent.state["focus"].get("pod_label") or args["pod"]}
    elif focus and whole_run and decision.view in POD_VIEWS and isinstance(result.get("evidence"), dict):
        result["evidence"]["scope"] = {"whole_run": agent.state["focus"].get("pod_label") or focus}
    return result


def _code_by_process(agent, args, result):
    """Same function name in several processes: the question names one of
    them ("stratum_miner의 main.main") → that process's function."""
    env = result.get("evidence") if isinstance(result, dict) else None
    if not isinstance(env, dict) or type((env.get("digest") or {}).get("same_name")) is not int:
        return result
    question = (agent.state.get("question") or "").lower()
    rows = [r for r in env.get("data") or [] if isinstance(r, dict)]
    named = {(r.get("comm"), r.get("host_pid")) for r in rows
             if isinstance(r.get("comm"), str) and len(r["comm"]) >= 3 and r["comm"].lower() in question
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


def _asks_whole_run(agent, view=None, options=()) -> bool:
    if (getattr(agent, "targets", None) or {}).get("pod_named"):
        return False  # "api-gateway 세션 전체": the pod this question names
    question = (agent.state.get("question") or "").lower()
    cross_scope = view in ("secrets", "between") and bool({"cross_pod", "cross_node"}.intersection(options))
    return cross_scope or any(word in question for word in WHOLE_RUN_WORDS)


def run_screens(agent, screens, *, whole_run=False):
    """need=show with several screens: each one as it is, side by side, no CodeAct.

    One result with every envelope in screen order; the memo numbers their
    rows the same way. A screen that failed is listed, never dropped quietly."""
    results = []
    for screen in screens:
        decision = RouteDecision("query", view=screen["view"],
                                 filters={key: screen[key] for key in (*SELECTORS, "process_comm") if screen.get(key)})
        result = run(agent, decision, whole_run=whole_run)
        if result.get("status") == "clarification":
            return result  # e.g. which pod: one question, before any partial answer
        results.append((screen, result))
    shown = [(screen, result) for screen, result in results
             if result.get("status") == "ok" and isinstance(result.get("evidence"), dict)]
    if not shown:
        return results[0][1]
    combined = {"status": "ok", "evidence": [result["evidence"] for _, result in shown],
                "views": [screen["view"] for screen, _ in shown]}
    failed = [{"view": screen["view"], "status": result.get("status"),
               "error": safe_text(str(result.get("error") or ""))[:200]}
              for screen, result in results if (screen, result) not in shown]
    if failed:
        combined["failed"] = failed
    return combined

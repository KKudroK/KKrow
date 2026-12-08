"""The process a question is about: chosen by the model, checked against the run's rows.

The router's plan says where the process comes from (plan.target, 12-08):

- question: the question names it (a PID, a process name, or both);
- current:  the memo's [현재 조사 대상], the process the analyst is following;
- refs:     a numbered row of the previous screen (#n);
- none:     no particular process.

Code never reads this from the question's wording. It checks the model's
choice against the processes of this run, asks back with the real candidates
when the rows do not single out one process, and applies the one process to
every screen that can take it (PID and node, or the activity subject).

The confirmed process becomes the memo's current subject, so the next question
can say "얘" or "이거" and the model can point at it (12-08: "이거 뭐하는 애야?"
after a PID question read the whole pod, and "얘 관련된 함수" read every
function of the run).
"""
from __future__ import annotations

import re

from mcp_server.rrudrok_cli import GLOBAL_FILTERS

from .router import safe_text

_SUBJECT_INTENTS = ("provenance", "process_purpose", "process_memory")
_FIELDS = ["host_pid", "node_id", "process_key", "comm", "exe_path", "pod_uid", "pod_name", "pod_namespace"]
_IDENTITY = re.compile(r"[A-Za-z0-9_:.@-]{1,128}")
_LIMIT = 20


# ---- identity ---------------------------------------------------------------------
def from_row(run_id, row) -> dict | None:
    """A process identity from one row: node and PID, with its key, name and pod when known."""
    if not isinstance(row, dict) or not isinstance(run_id, str) or not run_id:
        return None
    process = row.get("process") if isinstance(row.get("process"), dict) else row
    node = process.get("node_id") or process.get("node_name") or process.get("node")
    pid = process.get("host_pid", process.get("pid"))
    if not isinstance(node, str) or not _IDENTITY.fullmatch(node) or type(pid) is not int or pid <= 0:
        return None
    subject = {"run_id": run_id, "node": node, "pid": pid}
    key = process.get("process_key") or process.get("key")
    if isinstance(key, str) and _IDENTITY.fullmatch(key):
        subject["process_key"] = key
    name = process.get("comm") or process.get("name") or process.get("process_name")
    if isinstance(name, str) and name.strip():
        subject["name"] = name.strip()[:64]
    namespace, pod = row.get("pod_namespace"), row.get("pod_name") or row.get("pod")
    if isinstance(pod, str) and pod:
        subject["pod"] = f"{namespace}/{pod}" if isinstance(namespace, str) and namespace and "/" not in pod else pod
    return subject


def describe(subject: dict) -> str:
    """프로세스 api-worker · PID 42 · 노드 n1 · 파드 lab/api"""
    parts = [f"프로세스 {safe_text(subject['name'])}" if subject.get("name") else "프로세스",
             f"PID {subject['pid']}", f"노드 {safe_text(subject['node'])}"]
    if subject.get("pod"):
        parts.append(f"파드 {safe_text(subject['pod'])}")
    return " · ".join(parts)


def _same(a, b) -> bool:
    return (a.get("node"), a.get("pid")) == (b.get("node"), b.get("pid")) and (
        not a.get("process_key") or not b.get("process_key") or a["process_key"] == b["process_key"])


# ---- the memo's current subject ---------------------------------------------------
def current(state) -> dict | None:
    subject = (state.get("memo") or {}).get("subject")
    if isinstance(subject, dict) and state.get("run_id") and subject.get("run_id") == state["run_id"]:
        return subject
    return None


def remember(state, subject) -> None:
    if isinstance(subject, dict) and subject.get("run_id") == state.get("run_id") and subject.get("pid"):
        state.setdefault("memo", {})["subject"] = dict(subject)


def from_turn(agent, result) -> dict | None:
    """The one process this turn confirmed, if any.

    In order: the process the plan's target resolved to; the one process a
    #ref pointed at; a process screen with exactly one row; the function shown
    (its owner); the process whose memory fragments were read. A turn that
    shows many processes, or none, leaves the current subject as it was."""
    run_id = agent.state.get("run_id")
    if not run_id or result.get("status") not in ("ok", "limited"):
        return None
    targets = getattr(agent, "targets", None) or {}
    if isinstance(targets.get("subject"), dict) and targets["subject"].get("run_id") == run_id:
        return targets["subject"]
    if found := _from_refs(agent, run_id):
        return found
    if isinstance(memory := result.get("process_memory_target"), dict):
        found = from_row(run_id, {"node_id": memory.get("node"), "host_pid": memory.get("pid"),
                                  "process_key": memory.get("process_key"), "comm": memory.get("process_name"),
                                  "pod_name": memory.get("pod")})
        if found:
            return found
    evidence = result.get("evidence")
    envelopes = [env for env in (evidence if isinstance(evidence, list) else [evidence])
                 if isinstance(env, dict) and env.get("run_id") == run_id]
    found = []
    for env in envelopes:
        data, digest = env.get("data"), env.get("digest") or {}
        if env.get("view") == "processes" and isinstance(data, list) and len(data) == 1 and digest.get("total") == 1:
            found.append(from_row(run_id, data[0]))
        elif env.get("view") == "code" and isinstance(data, dict) and isinstance(data.get("unit"), dict):
            found.append(from_row(run_id, data["unit"]))
    found = [item for item in found if item]
    if found and all(_same(found[0], item) for item in found):
        return found[0]
    return None


def _from_refs(agent, run_id) -> dict | None:
    """The one process the #refs of this question point at."""
    items = (getattr(agent, "targets", None) or {}).get("items") or ()
    found = []
    for item in items:
        target = (item.get("target") or {}) if isinstance(item, dict) else {}
        process = target.get("process")
        if isinstance(process, dict) and process.get("run_id", run_id) == run_id:
            found.append(from_row(run_id, {"node_id": process.get("node"), "host_pid": process.get("pid"),
                                           "process_key": process.get("key") or process.get("process_key"),
                                           "pod_name": target.get("pod")}))
        elif isinstance(target.get("code_unit"), str):
            found.append(from_row(run_id, {"node_id": target.get("node"), "host_pid": target.get("pid"),
                                           "pod_name": target.get("pod")}))
    found = [item for item in found if item]
    if found and len(found) == len(items) and all(_same(found[0], item) for item in found):
        return found[0]
    return None


# ---- checking the model's target against the rows -----------------------------------
def _processes(agent, run_id, *, pid=None, name=None):
    """(identities, complete): the distinct processes of this run with that PID or name."""
    from .cells.lookup import comm_prefix
    from .resolve import pod_scope

    args = {"run_id": run_id, "view": "processes", "fields": _FIELDS, "limit": _LIMIT}
    if pid is not None:
        args["pid"] = pid
    if name is not None:
        comm = comm_prefix(name)
        args.update(query=comm, where={"comm": comm})
    pod, _ = pod_scope(agent, "processes")
    if pod:
        args["pod"] = pod
    found = agent.call("find_rows", args)
    if found.get("status") not in ("ok", "limited"):
        return None, found
    rows = (found.get("evidence") or {}).get("data") or []
    identities = []
    for row in rows if isinstance(rows, list) else []:
        subject = from_row(run_id, row)
        if subject is None or (name is not None and not _named(row, name)):
            continue
        if not any(_same(subject, seen) for seen in identities):
            identities.append(subject)
    matched = found.get("matched")
    complete = (found.get("complete") is not False and found.get("status") == "ok"
                and (type(matched) is not int or matched <= len(rows)))
    return identities, {"complete": complete, "pod": bool(pod)}


def _named(row, name) -> bool:
    from .cells.lookup import comm_prefix
    wanted = name.casefold()
    comm = str(row.get("comm") or "").casefold()
    exe = str(row.get("exe_path") or "").replace("\\", "/").rsplit("/", 1)[-1].casefold()
    return comm in (wanted, comm_prefix(name).casefold()) or exe == wanted


def _candidates(identities) -> str:
    shown = [f"{safe_text(item.get('name') or '이름 미확인')}(PID {item['pid']}, {safe_text(item['node'])}"
             + (f", {safe_text(item['pod'])}" if item.get("pod") else "") + ")" for item in identities[:6]]
    return ", ".join(shown) + (f" 외 {len(identities) - 6}개" if len(identities) > 6 else "")


def _ask(message):
    return {"status": "clarification", "message": message}


def resolve(agent, plan) -> dict | None:
    """Check plan.target against the run and apply it. Returns a clarification, or None to go on."""
    run_id = agent.state.get("run_id")
    target = plan.get("target") or {}
    source = target.get("from")
    intent = plan.get("intent")
    early = _check_comm(agent, plan, run_id)
    if early is not None or not run_id or source in (None, "none") or plan.get("compare"):
        return early  # a comparison reads two captures, where one PID names different processes
    if source in ("refs", "current"):
        subject = _from_refs(agent, run_id) or (current(agent.state) if source == "current" else None)
        if subject is None:
            if source == "refs":
                return None  # rows that are not processes: the reads use the rows themselves
            return _ask("이어서 볼 조사 대상이 아직 없습니다. 프로세스 이름이나 PID를 알려 주세요.")
        _apply(agent, plan, subject)
        return None
    pid, name = target.get("pid"), target.get("name")
    if intent in _SUBJECT_INTENTS:
        return None  # the checked reads resolve a named process themselves (one owner or a named group)
    if pid is not None:
        identities, scope = _processes(agent, run_id, pid=pid)
        if identities is None:
            return scope if scope.get("status") == "clarification" else _ask(f"PID {pid} 프로세스를 확인하지 못했습니다.")
        where = "선택된 파드에서" if scope["pod"] else "이 run에서"
        if not identities:
            return _ask(f"{where} PID {pid} 프로세스를 찾지 못했습니다. PID를 확인하거나 프로세스 이름을 알려 주세요."
                        if scope["complete"] else f"{where} PID {pid} 프로세스를 확인하지 못했습니다. 파드를 지정해 주세요.")
        if len(identities) > 1 or not scope["complete"]:
            return _ask(f"PID {pid}인 프로세스가 여러 노드에 있습니다: {_candidates(identities)}. 노드나 파드를 지정해 주세요.")
        subject = identities[0]
        if name and not _named({"comm": subject.get("name")}, name):
            # The PID names one process; a name that disagrees with its row is not a second condition.
            plan.setdefault("adjusted", []).append(
                f"이름 {safe_text(name)}은 PID {pid}의 프로세스({safe_text(subject.get('name') or '이름 미확인')})와 달라 PID로 조회")
        _apply(agent, plan, subject)
        return None
    identities, scope = _processes(agent, run_id, name=name)
    if identities is None:
        return scope if scope.get("status") == "clarification" else _ask(f"{safe_text(name)} 프로세스를 확인하지 못했습니다.")
    where = "선택된 파드에서" if scope["pod"] else "이 run에서"
    if not identities:
        return _ask(f"{where} '{safe_text(name)}' 프로세스를 찾지 못했습니다. 이름을 확인하거나 PID를 알려 주세요."
                    if scope["complete"] else f"{where} '{safe_text(name)}' 프로세스를 다 확인하지 못했습니다. 파드나 PID를 지정해 주세요.")
    if len(identities) > 1 or not scope["complete"]:
        return _ask(f"'{safe_text(name)}' 프로세스가 여러 개입니다: {_candidates(identities)}. PID나 파드를 지정해 주세요.")
    _apply(agent, plan, identities[0])
    return None


def _check_comm(agent, plan, run_id) -> dict | None:
    """A comm filter (bindings) must name a process of this run, or it would turn into a false 0."""
    names = {screen["comm"] for screen in plan.get("screens", ()) if isinstance(screen.get("comm"), str)}
    if not names or not run_id:
        return None
    for name in sorted(names):
        identities, _ = _processes(agent, run_id, name=name)
        if identities == []:
            for screen in plan["screens"]:
                if screen.get("comm") == name:
                    screen.pop("comm")
            plan.setdefault("adjusted", []).append(f"이 run에 없는 프로세스 이름(comm={safe_text(name)})은 조건에서 빼고 조회")
    return None


def _apply(agent, plan, subject) -> None:
    """The one process: this turn's subject, and the scope of every screen that can take it."""
    targets = getattr(agent, "targets", None)
    if isinstance(targets, dict):
        targets["subject"] = subject
    pid, node, key = subject["pid"], subject["node"], subject.get("process_key")
    if plan.get("intent") in _SUBJECT_INTENTS:
        plan.update(process_pid=pid, process_node=node)
        if key:
            plan["process_key"] = key
        return
    if "code_request" in plan:
        plan["code_request"].setdefault("pid", pid)
    applied = False
    for screen in plan.get("screens", ()):
        view = screen["view"]
        filters = GLOBAL_FILTERS.get(view, ())
        if "pid" in filters:
            screen.pop("process_comm", None)
            screen["pid"] = pid
            if "node" in filters:
                screen["node"] = node
            if str(screen.get("query", "")).casefold() in {str(pid), str(subject.get("name", "")).casefold()}:
                screen.pop("query")  # the process itself is the scope, not a search word
            applied = True
        elif view == "activities" and key:
            screen["where"] = {"subject_kind": "process", "subject_id": key}
            screen["node"] = node
            applied = True
    if applied:
        plan.setdefault("adjusted", []).append(f"대상 {describe(subject)}로 범위를 좁혀 조회")

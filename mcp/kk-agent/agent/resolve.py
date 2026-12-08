"""검사·매칭: the code step between the router and the cells. No model call.

The router says what the analyst meant; this step decides what it refers to:
- scope off/general: fixed reply, no tool.
- refs (#n): the actual item from the previous screen (memo), never a guess.
- mentions: names exactly as typed, matched against the real lists from the
  server. No match or several matches: ask back with the real names.
The screen for a result question is chosen later, inside the query cell.
"""
from __future__ import annotations

import re

from . import memo
from .manual import POD_VIEWS, WHOLE_RUN_WORDS
from .router import _POD, check_selection

_SCOPE_REPLY = {
    "off": ("이 도구는 메모리 덤프 분석과 분석 서버 관리만 다룹니다. 덤프 목록, 분석 실행, 결과 조회, "
            "저장된 지표 평판 조회, 보고서 중에서 원하시는 것을 말씀해 주세요."),
    "general": ("일반 개념 설명은 지원하지 않습니다. 이번 덤프에서 확인하고 싶은 내용으로 물어봐 주세요. "
                "(예: 'memfd 흔적이 있어?', '이 파드가 누구랑 통신했어?')"),
}
_WHAT = {"case": ("덤프", "/case 이름"), "run": ("분석 결과(run)", "/use RUN_ID"), "pod": ("파드", "/pod namespace/name")}
_MIN_PARTIAL = 4  # shorter typed names must match exactly (no 'a' → everything)
_POD_REFERENCE = re.compile(r"(?<!\w)(?:(?:그|이|해당)\s*파드|(?:that|this)\s+pod\b)", re.I)
_NAMED_POD = re.compile(r"(?<![\w./-])`?([A-Za-z0-9][A-Za-z0-9./_-]*)`?(?:의)?\s+파드")
_PID_OWNER = re.compile(r"(?<![\w./-])`?([A-Za-z0-9][A-Za-z0-9./_-]*)`?의\s+(?:host\s+)?pid\s*[:=]?\s*[1-9][0-9]*", re.I)
_OWNER = re.compile(
    r"(?<![\w./-])([A-Za-z_][A-Za-z0-9_.-]{1,63})"
    r"(?:에\s*붙은|가\s*(?:열고\s*있는|연\s*파일)|의\s+(?:c?bpf|필터|(?:go\s+)?객체)|"
    r"\s+(?:go\s+객체|(?:프로세스\s+)?c?bpf))",
    re.I,
)
_POD_EXCLUSION = re.compile(r"파드(?:는|를|는\s*)?\s*(?:말고|빼고|제외)")
_ROSTER_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.-]*(?:/[a-zA-Z0-9][a-zA-Z0-9.-]*)?")


def _norm(text: str) -> str:
    return re.sub(r"[\s_\-.]+", "", text.casefold())


_CUT = re.compile(r"(?:…|\.\.\.)$")


def match(said: str, candidates: list[str]) -> tuple[str | None, list[str]]:
    """(unique hit or None, candidates that matched at the deciding step).

    A name pasted from a shortened screen line ("…" or "...") is matched by
    the part before the cut."""
    said = _CUT.sub("", said.strip()).strip()
    if not said or not candidates:
        return None, []
    if said in candidates:
        return said, [said]
    key = _norm(said)
    if not key:
        return None, []
    for test, partial in ((lambda c: _norm(c) == key, False),
                          (lambda c: _norm(c).startswith(key), True),
                          (lambda c: key in _norm(c), True)):
        found = [c for c in candidates if test(c)]
        if not found:
            continue
        if len(found) == 1 and (not partial or len(key) >= _MIN_PARTIAL):
            return found[0], found
        return None, found
    return None, []


def match_case(said: str, candidates: list[str]) -> tuple[str | None, list[str]]:
    """Resolve a numbered case family against the live dump list."""
    short = re.fullmatch(r"([a-z]+)([0-9]+)", said.strip(), re.I | re.ASCII)
    if short is None or any(_norm(name) == _norm(said) for name in candidates):
        return match(said, candidates)
    matches = []
    for candidate in candidates:
        family = re.match(r"^([a-z]+)([0-9]+)(?:[._-]|$)", candidate, re.I | re.ASCII)
        if (family and family[1].casefold().startswith(short[1].casefold())
                and int(family[2]) == int(short[2])):
            matches.append(candidate)
    return (matches[0] if len(matches) == 1 else None), matches


def _typed_cases(question: str, names: list[str]) -> list[str]:
    tokens = re.findall(r"[a-zA-Z0-9]+(?:[_.-][a-zA-Z0-9]+)*", question)
    return list(dict.fromkeys(token for token in tokens if token in names
                              or re.fullmatch(r"[a-zA-Z]+[0-9]+", token)))


def pod_rows(agent) -> list[dict]:
    """Every pod of the selected run: {uid, label, state, dumps, live}, most
    important first (pods with dumps, then live ones; the service orders them).

    Names repeat: a dead pod and the pod that replaced it share namespace/name
    (11-29 EC2: t1190-victim dead + target). Pods are therefore selected by UID."""
    run_id = agent.state.get("run_id")
    if not run_id:
        return []
    catalog = agent.state.setdefault("catalog", {"cases": None, "runs": None, "pods": {}})
    pods = catalog.setdefault("pods", {})
    if run_id not in pods:
        try:
            result = agent.service.call("list_pods", {"run_id": run_id})
        except Exception:
            result = {}
        rows = result.get("pods") if isinstance(result, dict) and isinstance(result.get("pods"), list) else []
        catalog.setdefault("pods_truncated", {})[run_id] = not isinstance(result, dict) or result.get("truncated") is not False
        pods[run_id] = [row for row in rows if isinstance(row, dict) and isinstance(row.get("uid"), str)
                        and _POD.fullmatch(row["uid"])]
    return pods[run_id]


def _pods(agent) -> list[str]:
    """Distinct pod names (namespace/name), most important first."""
    names = []
    for row in pod_rows(agent):
        label = row.get("label")
        if isinstance(label, str) and _POD.fullmatch(label) and label not in names:
            names.append(label)
    return names


def choose_pod(agent, said: str):
    """(uid or None, label, note): the pod a typed name or UID means.

    A name shared by several pods picks the one rrudrok itself would prefer
    (Pod dumps, then live processes) and says so in the note."""
    rows = pod_rows(agent)
    by_uid = [row for row in rows if row["uid"] == said]
    if by_uid:
        return by_uid[0]["uid"], by_uid[0].get("label") or said, None
    same = {}
    for row in rows:
        if row.get("label") == said:
            same.setdefault(row["uid"], row)
    if not same:
        # Match exact pod name (without namespace) or unique substring/prefix
        low = said.lower()
        for row in rows:
            label = str(row.get("label") or "")
            pod_name = label.split("/", 1)[-1]
            if pod_name == said or pod_name.lower() == low or label.lower() == low:
                same.setdefault(row["uid"], row)
    if not same:
        low = said.lower()
        for row in rows:
            label = str(row.get("label") or "").lower()
            pod_name = label.split("/", 1)[-1]
            if pod_name.startswith(low) or low in label:
                same.setdefault(row["uid"], row)
    if not same:
        note = "현재 분석 결과에서 일치하는 파드를 찾지 못했습니다" if rows else None
        return None, said, note
    best = next(iter(same.values()))
    note = None
    if len(same) > 1:
        states = ", ".join(str(row.get("state") or "?") for row in same.values())
        note = f"같은 이름 파드 {len(same)}개({states}) 중 {best.get('state') or '첫'} 파드를 봤습니다"
    return best["uid"], best.get("label") or said, note


def mention_scope(agent):
    """An untyped roster may still name a real Kubernetes resource explicitly."""
    names = {part.rstrip(".") for part in _ROSTER_NAME.findall(agent.state.get("question", ""))}
    if not names:
        return None, None
    candidates = set()
    for row in pod_rows(agent):
        node, label = row.get("node"), row.get("label")
        if node in names:
            candidates.add(("node", node))
        uid = row["uid"]
        if uid in names:
            candidates.add(("pod", uid))
        if not isinstance(label, str) or "/" not in label:
            continue
        namespace, pod_name = label.split("/", 1)
        if namespace in names:
            candidates.add(("namespace", namespace))
        if label in names:
            candidates.add(("pod", label))
        elif pod_name in names:
            candidates.add(("pod", pod_name))
    if len(candidates) > 1:
        return None, {"status": "clarification", "message": "파드 목록을 좁힐 노드, 네임스페이스 또는 파드를 하나 지정해 주세요."}
    if candidates:
        kind, value = candidates.pop()
        return {"kind": kind, "value": value}, None
    return None, None


def roster_selectors(agent, view, scope):
    """Translate a typed Kubernetes scope into native selectors for one read."""
    kind, value = scope["kind"], scope["value"]
    name = r"(?<![a-zA-Z0-9./-])" + re.escape(value) + r"(?![a-zA-Z0-9./-])"
    if not re.search(name, agent.state.get("question", "")):
        return {}, {"status": "clarification", "message": "이번 조회에 적용할 노드, 네임스페이스 또는 파드 이름을 알려 주세요."}
    if kind == "node":
        return {"node": value}, None  # exact node ID/name resolution in the reader
    if kind == "namespace":
        return {"query": value}, None
    if view == "pods" and "/" in value:
        return {"pod": value}, None  # namespace/name selects every observed UID

    rows = pod_rows(agent)
    exact = [row for row in rows if row["uid"] == value]
    if exact:
        return {"pod": value}, None
    labels = _pods(agent)
    if (view == "pods" and not any(label.rsplit("/", 1)[-1] == value for label in labels)
            and any(row.get("node") == value for row in rows)):
        return {"node": value, "k8s_scope": {"kind": "node", "value": value}}, None
    label, candidates = match(value, labels)
    if not label:
        return {}, _ask("pod", value, candidates, labels)
    run_id = agent.state["run_id"]
    truncated = (agent.state.get("catalog") or {}).get("pods_truncated", {}).get(run_id)
    if view == "pods" and not truncated:
        return {"pod": label}, None
    matching = {row["uid"]: row for row in rows if row.get("label") == label}
    if truncated or len(matching) != 1:
        choices = ", ".join(f"{uid} ({row.get('state') or '상태 미확인'})"
                            for uid, row in list(matching.items())[:6])
        message = f"{label}의 조회 범위를 확인할 수 없습니다. 파드 UID를 지정해 주세요."
        if choices:
            message += f" 확인된 UID {choices}"
        return {}, {"status": "clarification", "message": message}
    return {"pod": next(iter(matching))}, None


def said_in(said: str, question: str) -> bool:
    """A mention must be something the analyst actually typed in this question.

    The router is told to copy names from the question only; a name it took
    from the memo (the current run, a recent one) is not a new choice."""
    key = _norm(_CUT.sub("", said.strip()))
    return bool(key) and key in _norm(question)


def _candidates(agent, kind: str, refresh=False) -> list[str]:
    if kind == "pod":
        return _pods(agent)
    catalog = memo.load_catalog(agent, refresh=refresh)
    if kind == "case":
        return list(catalog.get("cases") or [])
    return [row["run_id"] for row in catalog.get("runs") or []]


def _ask(kind: str, said: str, found: list[str], known: list[str]) -> dict:
    from .korean import josa
    noun, command = _WHAT[kind]
    shown = memo.clean(said, 80)
    found = list(dict.fromkeys(found))
    if found:
        listed = ", ".join(found[:10])
        text = f"'{shown}'에 해당하는 {josa(noun, '이', '가')} 여러 개입니다: {listed}. 하나를 골라 다시 말씀해 주세요."
    elif known:
        listed = ", ".join(known[:10]) + (f" 외 {len(known) - 10}개" if len(known) > 10 else "")
        text = f"'{shown}' {josa(noun, '을', '를')} 찾지 못했습니다. 있는 {noun}: {listed}. 이름을 넣어 다시 말씀하거나 {command} 로 골라 주세요."
    else:
        text = f"'{shown}' {josa(noun, '을', '를')} 찾지 못했고, 지금 고를 수 있는 {josa(noun, '이', '가')} 없습니다."
        if kind == "case":
            text += " 서버의 dumps 폴더(config.toml [paths].dumps)나 [cases] 등록을 확인해 주세요."
    return {"status": "clarification", "message": text}


def _select(agent, kind: str, value: str) -> None:
    state = agent.state
    if kind == "case":
        if state["case_id"] != value:
            state["run_id"] = None
            state["focus"] = {}
            state["evidence"] = []
            memo.reset_screen(state)
        state["case_id"] = value
    elif kind == "run":
        if state["run_id"] != value:
            state["focus"] = {}
            state["evidence"] = []
            memo.reset_screen(state)
            runs = (state.get("catalog") or {}).get("runs") or []
            owner = next((row.get("case_id") for row in runs if row["run_id"] == value), None)
            if owner:
                state["case_id"] = owner
        state["run_id"] = value
    elif kind == "pod":
        select_pod(state, value)


def select_pod(state: dict, value: str, uid: str | None = None, label: str | None = None) -> None:
    """Pin a pod with /pod; natural-language targets use a turn binding."""
    state["focus"]["pod"] = uid or value
    shown = label or value
    if shown != state["focus"]["pod"]:
        state["focus"]["pod_label"] = shown
    else:
        state["focus"].pop("pod_label", None)
    if state.get("run_id"):
        memo.remember_pod(state, uid or value, shown)


def pod_scope(agent, view=None, *, run_id=None, options=(), whole_run=False):
    """Return (tool pod selector, evidence scope) without remote lookups."""
    state = agent.state
    current = state.get("run_id")
    focus = state.get("focus") or {}
    pin = focus.get("pod")
    pin_label = focus.get("pod_label") or pin
    target = (getattr(agent, "targets", None) or {}).get("pod") or {}
    if (run_id is not None and run_id != current) or whole_run:
        return None, {"whole_run": pin_label} if pin else {}
    cross_scope = view in ("secrets", "between") and bool({"cross_pod", "cross_node"}.intersection(options))
    if target.get("uid") and target.get("run_id") == current:
        pod, label, pinned = target["uid"], target["label"], False
    elif cross_scope or any(word in (state.get("question") or "").casefold() for word in WHOLE_RUN_WORDS):
        return None, {"whole_run": pin_label} if pin else {}
    elif pin:
        pod, label, pinned = pin, pin_label, True
    else:
        return None, {}
    if view is not None and view not in POD_VIEWS and view != "pod":
        return None, {"unscoped_pod": label}
    return pod, {"pod": label, "pinned": pinned}


def code_candidate_selection(state, question):
    """A short reply to an outstanding prompt can only pick a displayed function."""
    memo_state = state.get("memo") or {}
    asked = memo_state.get("asked") or {}
    if asked.get("kind") != "code_unit" or not state.get("run_id") or asked.get("run_id") != state["run_id"]:
        return None
    ref = re.fullmatch(r"#([1-9][0-9]?)(?:\s*(?:로|으로|요))?|([1-9][0-9]?)\s*번(?:\s*(?:으로|요))?", question)
    pid = re.fullmatch(r"(?:pid\s*)?([1-9][0-9]{0,9})(?:\s*(?:로|으로|요))?", question, re.I)
    if not ref and not pid:
        return None
    candidates = []
    for item in memo_state.get("items", []):
        target = item.get("target") or {}
        if (not isinstance(target.get("code_unit"), str) or not target["code_unit"]
                or not isinstance(target.get("node"), str) or not target["node"] or type(target.get("pid")) is not int):
            continue
        if (ref and item.get("ref") == "#" + (ref[1] or ref[2])) or (pid and target["pid"] == int(pid[1])):
            candidates.append(item["ref"])
    return candidates[0] if len(candidates) == 1 else ""


def resolve(agent, decision):
    """Return (decision, early_result). early_result ends the turn before any cell."""
    if decision.scope != "project":
        return decision, {"status": "ok", "message": _SCOPE_REPLY.get(decision.scope, _SCOPE_REPLY["off"])}
    targets = {"items": [], "iocs": [], "evidence_ids": [], "understood": decision.understood}
    pods = {}
    items = {item.get("ref"): item for item in (agent.state.get("memo") or {}).get("items", [])}
    for ref in decision.refs:
        item = items.get(ref)
        if item is None:
            return decision, {"status": "clarification",
                              "message": f"직전 화면에 {ref} 항목이 없습니다. 가리키는 항목을 다시 말씀해 주세요."}
        targets["items"].append(item)
        target = item.get("target") or {}
        if target.get("evidence_id"):
            targets["evidence_ids"].append(target["evidence_id"])
        if target.get("ioc"):
            targets["iocs"].append(target["ioc"])
        for kind in ("case", "run"):
            if target.get(kind):
                _select(agent, kind, check_selection(kind, target[kind]))
        if isinstance(target.get("code_unit"), str):
            targets["code_unit"] = {"unit": target["code_unit"], "pid": target.get("pid"),
                                    "node": target.get("node"), "evidence_id": target.get("evidence_id")}
        if target.get("pod_uid") or target.get("pod"):
            uid = target.get("pod_uid")
            label = target.get("pod")
            if not uid and label:
                uid, label, note = choose_pod(agent, label)
                if note:
                    targets.setdefault("matched", []).append(note)
            pods[check_selection("pod", uid or label)] = (label or uid, agent.state.get("run_id"))
    question = agent.state.get("question") or ""
    mentions = dict(decision.mentions)
    if decision.route == "analyze" and decision.action in ("start_analysis", "check_case"):
        # The model can identify the action and omit the label or expand it
        # to a catalogue name the analyst did not type. Bind the typed label.
        known_cases = (agent.state.get("catalog") or {}).get("cases") or []
        typed = _typed_cases(question, known_cases)
        if len(typed) > 1:
            return decision, {"status": "clarification", "message": "분석할 덤프를 하나 골라 주세요: " + ", ".join(typed)}
        if typed:
            mentions["case"] = typed[0]
    planned = (decision.plan or {}).get("screens", ())
    roster_views = {"pods", "pod"}
    roster_screens = [screen for screen in planned if isinstance(screen, dict)
                      and screen.get("view") in roster_views] if isinstance(planned, list) else []
    typed_scopes = [screen["k8s_scope"] for screen in roster_screens if isinstance(screen.get("k8s_scope"), dict)]
    other_names = {scope["value"] for scope in typed_scopes if scope.get("kind") in ("node", "namespace")
                   and isinstance(scope.get("value"), str)}
    namespace_inventory = (len(roster_screens) == 1 and len(planned) == 1
                           and roster_screens[0].get("group_by") == "namespace")
    if namespace_inventory or (roster_screens and len(roster_screens) == len(planned) and (
            typed_scopes or all(screen["view"] == "pods" for screen in roster_screens))):
        # One screen owns this roster scope. The legacy turn-wide Pod mention
        # matcher must not turn a node into a Pod or choose a single Pod UID.
        mentions.pop("pod", None)
    elif decision.route == "query":
        # A pod-like name within a quoted search phrase is not the scope of the lookup.
        scope_question = re.sub(r'"[^"\r\n]*"|\'[^\'\r\n]*\'|`[^`\r\n]*`',
                                lambda span: " " if "파드" in span[0] else span[0], question)
        if mentions.get("pod") in other_names:
            mentions.pop("pod", None)
        if _POD_EXCLUSION.search(scope_question):
            return decision, {"status": "clarification", "message": "조회할 파드나 run 전체 중 어느 범위를 볼지 지정해 주세요."}
        if (mentions.get("pod") and not said_in(mentions["pod"], scope_question)) or (
                _POD_REFERENCE.search(scope_question) and not _POD.fullmatch(mentions.get("pod", ""))):
            mentions.pop("pod", None)
        named = list(dict.fromkeys(name for name in _NAMED_POD.findall(scope_question) if name not in other_names))
        if len(named) > 1:
            return decision, {"status": "clarification", "message": "조회할 파드를 하나 지정해 주세요."}
        if named:
            mentions["pod"] = named[0]
        elif not mentions.get("pod") and (owner := _PID_OWNER.search(scope_question)):
            previous = (agent.state.get("memo") or {}).get("last_pod") or {}
            if previous.get("run_id") == agent.state.get("run_id") and previous.get("label"):
                hit, _ = match(owner[1], _pods(agent))
                if hit == previous["label"]:
                    # The possessive name is the confirmed pod from this run, not a guessed process name.
                    pods[previous["uid"]] = (hit, previous["run_id"])
    for kind in ("case", "run", "pod"):
        said = mentions.get(kind)
        if not said or not said_in(said, question):
            continue
        if kind == "pod" and not agent.state.get("run_id"):
            return decision, agent.need_run()
        known = _candidates(agent, kind)
        matcher = match_case if kind == "case" else match
        hit, found = matcher(said, known)
        if hit is None and not found and kind != "pod":
            known = _candidates(agent, kind, refresh=True)  # added outside this session?
            hit, found = matcher(said, known)
        if hit is None and kind == "pod" and not known and _POD.fullmatch(said):
            hit = said  # pod list unavailable: keep the old format-checked behaviour
        if hit is None and not found and kind == "pod" and not re.search(r"파드|\bpod\b", question, re.I):
            if said in _OWNER.findall(question):
                continue  # the selected view will resolve the process identity
        if hit is None:
            return decision, _ask(kind, said, found, known)
        if hit != said:
            # Not typed exactly: say which real name was used.
            targets.setdefault("matched", []).append(
                f"'{memo.clean(said, 80)}' → {hit} ({_WHAT[kind][0]})")
        if kind == "pod":
            uid, label, note = choose_pod(agent, hit)
            if note:
                targets.setdefault("matched", []).append(note)
            pods[check_selection("pod", uid or hit)] = (label, agent.state.get("run_id"))
            continue
        _select(agent, kind, check_selection(kind, hit))
    if decision.mentions.get("ioc") and said_in(decision.mentions["ioc"], question):
        targets["iocs"].append(decision.mentions["ioc"])
    run_id = agent.state.get("run_id")
    pods = {uid: label for uid, (label, owner) in pods.items() if owner == run_id}
    if len(pods) > 1:
        return decision, {"status": "clarification", "message": "조회할 파드를 하나 지정해 주세요."}
    if pods:
        uid, label = next(iter(pods.items()))
        targets["pod"] = {"uid": uid, "label": label, "run_id": run_id}
        memo.remember_pod(agent.state, uid, label)
    elif decision.route == "query" and _POD_REFERENCE.search(question):
        last = (agent.state.get("memo") or {}).get("last_pod")
        if not last or last.get("run_id") != run_id:
            return decision, {"status": "clarification", "message": "이 run에서 가리키는 파드의 이름을 알려 주세요."}
        targets["pod"] = last
    agent.targets = targets
    return decision, None

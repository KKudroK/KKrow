"""Context memo: what the router is told about the conversation.

Built by code only, never by a model. The router reads one short block of
text (at most MEMO_BUDGET bytes) instead of raw history:

[현재 선택]  case · run(status) · pod
[현재 조사 대상]  the one process the analyst is following (agent/subject.py)
[되물은 말]  the question we asked back last turn, and what we were about to do
[직전 질문] / [직전 처리]  previous question, where it went, how it ended
[직전 화면]  up to 10 items the analyst just saw, numbered #1..#10 in screen order
[직전 의사코드]  identity of the one displayed function, scoped to the current run
[등록 덤프] / [최근 run]  real names, from the server (catalog)
[이전 질문]  up to 4 older questions

Only identity fields of tool rows reach the memo (ids, process names, pods),
each cut to a short length with paths and secrets masked. Tool payloads and
model prose never do.

Next to the memo the router reads [앞 대화] (dialogue_text, 12-08): the last
DIALOGUE_TURNS turns whole, each with the question, the answer the analyst
read and what was looked up for it. The memo keeps what code resolves (#번호,
the current subject, the selection); the dialogue is what the model itself
said ("이미 완료됐다고?", "그중에 …"). Result rows stay out of it: an old row
must not pass for this turn's result.
"""
from __future__ import annotations

import re

from mcp_server.rrudrok_cli import COMMANDS, GLOBAL_FILTERS, OPTION_LIMIT, TYPED_QUERY_FILTERS, option_arguments, selector

MEMO_BUDGET = 1536
DIALOGUE_TURNS = 4
DIALOGUE_READS = 4
DIALOGUE_QUESTION_CHARS = 600
# One answer as the analyst read it. Answers are a few sentences; a longer one
# is cut here with a note rather than squeezing the turns before it.
DIALOGUE_ANSWER_CHARS = 4000
MAX_ITEMS = 10  # = screens.ROWS: every numbered screen row can be pointed at
# Case, run and pod names are written whole: the router may copy them, and a
# name cut to "…" matches nothing (2026-11-29: a 51-character run name cut at
# 40 was copied back as a mention and every question was asked back).
# They are format-checked names (no paths, no secrets), at most 128 characters.
NAME_LIMIT = 128
REFS = tuple(f"#{n}" for n in range(1, MAX_ITEMS + 1))

_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_POD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)?$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_EVIDENCE_ID = re.compile(r"E-[a-f0-9]{16}")
_READ_FILTERS = ("kind", "query", "option", *TYPED_QUERY_FILTERS, "node", "pid")
_READ_CONTROLS = frozenset({"run_id", "view", "limit", "offset", "fields", "detail", "budget", "destination_counts"})
_REPLAYED_FILTERS = frozenset({*_READ_FILTERS, "distinct", "target_only"})
_KINDS = {"drift": "변조 흔적", "sessions": "세션", "pods": "파드", "pod": "파드", "between": "통신",
          "secrets": "비밀정보", "timeline": "타임라인", "summary": "요약", "diff": "비교", "nodes": "노드",
          "processes": "프로세스", "code": "함수", "sockets": "소켓", "host-accesses": "호스트 접근",
          "indicators": "지표", "activities": "행위", "log": "커널 로그", "find": "검색 결과"}
_ID_KEYS = ("drift_id", "session_id", "relation_id", "secret_id", "activity_id", "indicator_id", "unit_id",
            "process_key", "node_name")
_EXTRA_KEYS = ("comm", "host_pid", "drift_kind", "protocol", "confidence", "wire")
_MODES = {"fixed": "고정", "evidence": "근거 설명", "codeact": "CodeAct"}
_STATUS = {"ok": "성공", "error": "오류", "clarification": "되물음", "approval_required": "승인 대기",
           "running": "진행 중", "started": "시작됨", "complete": "완료", "cancelled": "취소", "denied": "거절"}


def empty() -> dict:
    return {"last": None, "asked": None, "items": [], "history": []}


def clean(value, limit=60) -> str:
    """One short line: paths/secrets masked, control characters and Harmony markers removed."""
    from mcp_server.shaping import redact
    from .router import safe_text
    text = safe_text(redact(str(value)))
    text = _CTRL.sub(" ", text).replace("<|", "< |")
    text = " ".join(text.split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


# ---- items on the screen ----------------------------------------------------
def _pod(row):
    ns = row.get("pod_namespace") or row.get("namespace")
    name = row.get("pod_name") or row.get("pod")
    if isinstance(name, str) and "/" in name and _POD.fullmatch(name):
        return name
    if isinstance(ns, str) and isinstance(name, str) and _POD.fullmatch(f"{ns}/{name}"):
        return f"{ns}/{name}"
    return None


def _scalar(value):
    return isinstance(value, (str, int, float)) and not isinstance(value, bool) and str(value) != ""


def _row_item(row, kind, evidence_id):
    if not isinstance(row, dict):
        return None
    target = {"evidence_id": evidence_id} if evidence_id else {}
    pod = _pod(row)
    if pod:
        target["pod"] = pod
    if kind == "파드" and pod:
        return {"kind": kind, "label": clean(pod, NAME_LIMIT), "evidence_id": evidence_id, "target": target}
    parts = []
    for key in _ID_KEYS:
        if _scalar(row.get(key)):
            parts.append(clean(row[key], 40))
            break
    for key in _EXTRA_KEYS:
        if len(parts) >= 3:
            break
        if _scalar(row.get(key)):
            parts.append(f"{key}={clean(row[key], 30)}")
    if pod:
        parts.append(f"pod={clean(pod, NAME_LIMIT)}")
    if not parts:
        return None
    return {"kind": kind, "label": " ".join(parts), "evidence_id": evidence_id, "target": target}


def screen_items(result: dict, message: str = "", source: str | None = None) -> list:
    """Items the analyst just saw, in screen order, numbered #1..#10.

    Fixed screens list rows in data order (the renderer numbers them the same
    way). When the model wrote the answer, items it mentions come first, in
    the order they appear in its text."""
    from .presentation import _ioc_value
    # Same order, same count as the rendered lines (presentation.py numbers
    # them 1., 2., ...), including entries shown as "확인 불가".
    items = []

    def placeholder(kind, evidence_id=None):
        return {"kind": kind, "label": "(확인 불가)", "evidence_id": evidence_id,
                "target": {"evidence_id": evidence_id} if evidence_id else {}}

    envelopes = result.get("evidence")
    envelopes = envelopes if isinstance(envelopes, list) else [envelopes] if isinstance(envelopes, dict) else []
    for env in envelopes:
        if not isinstance(env, dict):
            continue
        eid = env.get("id") if isinstance(env.get("id"), str) else None
        kind = _KINDS.get(env.get("view"), "관측")
        if "digest" in env:
            # The numbered rows of the screen, in the same order (screens.py).
            from .screens import display_rows, line, row_target
            flat_rows = env.get("data")
            paths = {id(row): f"/{index}" for index, row in enumerate(flat_rows)} if isinstance(flat_rows, list) else {}
            for list_name, row in display_rows(env):
                target = {"evidence_id": eid} if eid else {}
                target.update(row_target(env.get("view"), list_name, row))
                run_id = env.get("run_id")
                if isinstance(run_id, str) and eid and id(row) in paths:
                    target.update(evidence_path=paths[id(row)], evidence_run=run_id)
                process = target.get("process")
                if isinstance(process, dict) and isinstance(run_id, str) and run_id:
                    target["process"] = {**process, "run_id": run_id}
                label = target.get("pod") if kind == "파드" and target.get("pod") else line(env.get("view"), row, list_name)
                items.append({"kind": kind, "label": clean(label, NAME_LIMIT if kind == "파드" else 80),
                              "evidence_id": eid, "target": target})
            continue
        if not isinstance(env.get("data"), list):
            continue
        items.extend(_row_item(row, kind, eid) or placeholder(kind, eid) for row in env["data"])
    if isinstance(result.get("rows"), list):
        for row in result["rows"]:
            eid = row.get("evidence_id") if isinstance(row, dict) and isinstance(row.get("evidence_id"), str) else None
            items.append(_row_item(row, "관측", eid) or placeholder("관측", eid))
    for row in result.get("runs")[:20] if isinstance(result.get("runs"), list) else []:
        if isinstance(row, dict) and isinstance(row.get("run_id"), str) and _NAME.fullmatch(row["run_id"]):
            status = _STATUS.get(row.get("status"), clean(row.get("status") or "?", 12))
            items.append({"kind": "run", "label": f"{clean(row['run_id'], NAME_LIMIT)}({status})",
                          "evidence_id": None, "target": {"run": row["run_id"]}})
        else:
            items.append(placeholder("run"))
    for row in result.get("cases")[:20] if isinstance(result.get("cases"), list) else []:
        if isinstance(row, dict) and isinstance(row.get("case_id"), str) and _NAME.fullmatch(row["case_id"]):
            usable = row.get("available") is True
            items.append({"kind": "덤프", "label": clean(row["case_id"], NAME_LIMIT) + ("" if usable else "(사용 불가)"),
                          "evidence_id": None, "target": {"case": row["case_id"]} if usable else {}})
        else:
            items.append(placeholder("덤프"))
    iocs = list(result.get("items")[:30]) if isinstance(result.get("items"), list) else []
    if isinstance(result.get("results"), list):
        iocs.extend(row.get("item") if isinstance(row, dict) else None for row in result["results"][:30])
    for item in iocs:
        value, label = _ioc_value(item)
        if value == "(값 확인 불가)":
            items.append(placeholder(label))
        else:
            items.append({"kind": label, "label": value, "evidence_id": None, "target": {"ioc": value}})
    for row in [r for r in result.get("reports")[:20] if isinstance(r, dict)] if isinstance(result.get("reports"), list) else []:
        items.append({"kind": "보고서", "label": clean(row.get("filename") or "(확인 불가)", 60), "evidence_id": None,
                      "target": {"report": row["report_id"]} if isinstance(row.get("report_id"), str) else {}})
    for row in result.get("values") if isinstance(result.get("values"), list) else []:
        if isinstance(row, dict) and isinstance(row.get("evidence_id"), str):
            items.append({"kind": "값", "label": f"{clean(row.get('path', ''), 30)}={clean(row.get('value', ''), 30)}",
                          "evidence_id": row["evidence_id"], "target": {"evidence_id": row["evidence_id"]}})
    if source == "model" and message:
        def position(item):
            token = item["label"].split(" ")[0].split("(")[0]
            found = message.find(token) if token else -1
            return found if found >= 0 else len(message) + 1
        items = sorted(items, key=position)
    items = items[:MAX_ITEMS]
    for ref, item in zip(REFS, items):
        item["ref"] = ref
    return items


# ---- update after each turn ---------------------------------------------------
def _plan_screens(screens) -> list:
    """The conditions the last plan used: code checks the next plan against
    them (a condition carried over from this question), never shown to the model."""
    kept = []
    for screen in screens or ():
        if not isinstance(screen, dict) or not isinstance(screen.get("view"), str):
            continue
        item = {"view": screen["view"]}
        for key in ("kind", "query", "scope", "destination_scope", "value_match"):
            if isinstance(screen.get(key), str):
                item[key] = screen[key][:200]
        options = [o for o in screen.get("option") or () if isinstance(o, str)]
        if options:
            item["option"] = options[:OPTION_LIMIT]
        kept.append(item)
    return kept[:3]


def update(state: dict, question: str, decision, result: dict, message: str, source: str | None,
           *, same_turn: bool = False, screens=None) -> None:
    """same_turn: the y/N answer to an approval finishes the turn that asked it."""
    memo = state.setdefault("memo", empty())
    previous = (memo.get("last") or {}).get("question")
    if previous and not same_turn:
        memo["history"] = (memo["history"] + [previous])[-4:]
    status = result.get("status")
    views = result.get("views")
    shown = ("+".join(v for v in views if isinstance(v, str)) if isinstance(views, list) and views
             else getattr(decision, "view", None))
    memo["last"] = {"question": clean(question, 120),
                    "route": getattr(decision, "route", None), "mode": getattr(decision, "mode", None),
                    "view": shown, "action": getattr(decision, "action", None),
                    "status": status if isinstance(status, str) else None,
                    "screens": _plan_screens(screens) if getattr(decision, "route", None) == "query" else []}
    from .grounded import remember
    remember(memo, state.get("run_id"), result)
    memory_target = result.get("process_memory_target")
    if isinstance(memory_target, dict) and status in ("ok", "limited"):
        memo["last_process_memory"] = {**memory_target, "run_id": state.get("run_id")}
    elif status not in ("clarification", "error", "approval_required"):
        memo.pop("last_process_memory", None)
    asked = result.get("asked_back") if isinstance(result.get("asked_back"), str) else message
    memo["asked"] = ({"question": clean(asked, 160), "route": decision.route, "action": decision.action}
                     if status == "clarification" and decision is not None and decision.route != "none" else None)
    if memo["asked"] and result.get("clarification_kind") == "code_unit":
        memo["asked"].update(kind="code_unit", run_id=state.get("run_id"))
    items = screen_items(result, message, source)
    # A question asked back, an error or an approval prompt keeps the last list.
    if items or status not in ("clarification", "error", "approval_required"):
        memo["items"] = items


def _said(value, limit: int, *, typed=False) -> str:
    """Text whole up to limit. An answer keeps paths and URLs (inside the dump
    they are the evidence, 12-01 RS04); only this server's folders and secrets
    are masked. What the analyst typed is masked as in [직전 질문] (typed)."""
    from .router import safe_evidence, safe_text
    mask = safe_text if typed else safe_evidence
    lines = mask(str(value or "")).replace("\r", "").replace("<|", "< |").split("\n")
    text = "\n".join(re.sub(r"[ \t]+", " ", _CTRL.sub(" ", line)).strip() for line in lines).strip()
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text if len(text) <= limit else text[:limit] + " …(이하 생략)"


def _read_selector(view, raw):
    """Keep only usable selector metadata, without a remembered pod or command options."""
    from .router import safe_evidence

    accepted = COMMANDS.get(view)
    if accepted is None or not isinstance(raw, dict):
        return None
    result = {}
    try:
        for key in ("kind", "query", *TYPED_QUERY_FILTERS):
            value = raw.get(key)
            if value is None:
                continue
            if (key not in accepted or len(selector(value, key)) > 200 or safe_evidence(value) != value
                    or _CTRL.search(value) or "<|" in value or value in {"[REDACTED]", "[LOCAL_PATH]", "[PATH]"}):
                return None
            result[key] = value
        options = raw.get("option")
        filters = {key: result[key] for key in TYPED_QUERY_FILTERS if key in result}
        filters.update({key: raw[key] for key in ("distinct", "target_only") if key in raw})
        option_arguments(view, options, **filters)
        options = list(dict.fromkeys([*(options or []), *(key for key in ("distinct", "target_only") if filters.get(key))]))
        if len(options) > OPTION_LIMIT:
            return None
        if options:
            result["option"] = options
        for key in ("node", "pid"):
            value = raw.get(key)
            if value is None:
                continue
            if key not in GLOBAL_FILTERS.get(view, ()):
                return None
            if key == "node" and (not isinstance(value, str) or not _NAME.fullmatch(value)):
                return None
            if key == "pid" and (type(value) is not int or not 1 <= value <= 2**31 - 1):
                return None
            result[key] = value
    except ValueError:
        return None
    return result


def _read_envelopes(result):
    evidence = result.get("evidence")
    return [evidence] if isinstance(evidence, dict) else evidence if isinstance(evidence, list) else []


def _executed_reads(state, result):
    run_id = state.get("run_id")
    if (not run_id or result.get("status") != "ok" or result.get("failed")
            or result.get("answer_state") not in (None, "complete")
            or result.get("answer_mode") in ("scoped_memory", "code_followup", "verified_facts", "source_excerpts")):
        return []
    records = []
    for env in _read_envelopes(result)[:DIALOGUE_READS]:
        records.append(None)  # Keep the same screen position even when a source cannot be reused.
        if (not isinstance(env, dict) or env.get("run_id") != run_id
                or not _EVIDENCE_ID.fullmatch(str(env.get("id") or "")) or not isinstance(env.get("data"), (dict, list))):
            continue
        digest = env.get("digest")
        scope = env.get("scope") or {}
        if (not isinstance(digest, dict) or not isinstance(scope, dict) or scope.get("unscoped_pod")
                or (env.get("truncated") or digest.get("partial")) and digest.get("known_total") is not True):
            continue
        total = digest.get("total")
        if (total is not None and (type(total) is not int or total < 0)) or (not env["data"] and total != 0):
            continue
        view = env.get("view")
        actual = env.get("selector")
        if not isinstance(view, str) or (chosen := _read_selector(view, actual)) is None:
            continue
        # A general reference may project only transferable fields, but using it to narrow
        # a prior result must not lose any restriction the first query actually used.
        same_scope = actual.get("run_id", run_id) == run_id and actual.get("view", view) == view
        refinable = same_scope and not (scope.get("pod") or scope.get("pinned")) and all(
            key in _READ_CONTROLS or key in _REPLAYED_FILTERS or value in (None, "", [], {})
            for key, value in actual.items()
        )
        refinable = refinable and all(key not in chosen or target in chosen for key, target in
                                      (("value_match", "query"), ("destination_match", "destination_ip")))
        records[-1] = {"run_id": run_id, "view": view, "selector": chosen, "refinable": refinable}
    return records if any(records) else []


def _dialogue_turns(state):
    return [turn for turn in ((state.get("memo") or {}).get("dialogue") or []) if isinstance(turn, dict)][-DIALOGUE_TURNS:]


def _archived_read(state, turn, screen, *, require_refinable=False):
    if type(turn) is not int or not 1 <= turn <= DIALOGUE_TURNS or type(screen) is not int or not 1 <= screen <= DIALOGUE_READS:
        return None
    turns = _dialogue_turns(state)
    records = turns[turn - 1].get("executed_reads") if turn <= len(turns) else None
    record = records[screen - 1] if isinstance(records, list) and screen <= len(records) else None
    run_id = state.get("run_id")
    if not isinstance(record, dict) or not run_id or record.get("run_id") != run_id:
        return None
    if require_refinable and record.get("refinable") is not True:
        return None
    view, raw = record.get("view"), record.get("selector")
    selected = _read_selector(view, raw) if isinstance(view, str) else None
    if selected is None or selected != raw:
        return None
    return {"run_id": run_id, "view": view, "selector": selected}


def executed_read(state, turn, screen):
    """Resolve a 1-based dialogue turn and screen to a current-run executed read."""
    return _archived_read(state, turn, screen)


def refinable_read(state, turn, read):
    """Resolve a current-run read whose complete original filter is safe to replay."""
    return _archived_read(state, turn, read, require_refinable=True)


def reads(result: dict, decision=None) -> str:
    """What one turn looked up: screen, conditions, rows found, how far it was read."""
    from .screens import TITLES
    parts = []
    for env in [env for env in _read_envelopes(result) if isinstance(env, dict) and env.get("view")][:DIALOGUE_READS]:
        selector = env.get("selector") if isinstance(env.get("selector"), dict) else {}
        digest = env.get("digest") if isinstance(env.get("digest"), dict) else {}
        conditions = [f"{key}={selector[key]}" for key in ("kind", "query", "section", "pid", "node", "pod",
                                                         *TYPED_QUERY_FILTERS)
                      if selector.get(key) not in (None, "", [], {})]
        if selector.get("option"):
            conditions.append("option=" + "+".join(str(o) for o in selector["option"]))
        if selector.get("where"):
            conditions.append("where=" + ",".join(f"{k}={v}" for k, v in selector["where"].items()))
        text = TITLES.get(env["view"], env["view"]) + (f"({', '.join(conditions)})" if conditions else "")
        if type(digest.get("total")) is int:
            text += f" → {digest['total']}건"
        if digest.get("partial") and not digest.get("known_total"):
            text += "(끝까지 읽지 못함)"
        parts.append(text)
    if not parts and decision is not None and getattr(decision, "action", None):
        parts.append(f"{decision.route}/{decision.action}")
    status = result.get("status")
    if status in ("error", "not_ready", "denied"):
        parts.append(_STATUS.get(status, status))
    return _said(" / ".join(parts), 400)


def note_turn(state: dict, question: str, result: dict, message: str, decision=None, *, same_turn=False) -> None:
    """Keep this turn whole for [앞 대화]; slash commands are not part of the conversation."""
    if result.get("command"):
        return
    memo = state.setdefault("memo", empty())
    turns = memo.setdefault("dialogue", [])
    lead = result.get("answer_lead")
    if isinstance(lead, str) and lead.strip():
        answer = lead
    elif result.get("status") in ("clarification", "error", "approval_required", "denied", "cancelled"):
        answer = message  # the app's own words (a question back, an error, an approval prompt)
    else:
        # No written answer: what the analyst saw was the result screen, and its
        # rows are tool output, which never goes into the router's prompt.
        answer = "(글로 쓴 답 없이 결과 화면만 보였습니다)"
    turn = {"question": _said(question, DIALOGUE_QUESTION_CHARS, typed=True),
            "answer": _said(answer, DIALOGUE_ANSWER_CHARS), "reads": reads(result, decision),
            "executed_reads": _executed_reads(state, result)}
    refs = [ref["evidence_id"] for ref in result.get("answer_refs") or () if ref.get("evidence_id")]
    if refs:
        turn["evidence_ids"] = list(dict.fromkeys(refs))[:6]
    if same_turn and turns:
        turns[-1] = {**turns[-1], **turn, "question": turns[-1]["question"],
                     "reads": turn["reads"] or turns[-1].get("reads", "")}
    else:
        turns.append(turn)
    del turns[:-DIALOGUE_TURNS]


def dialogue_text(state: dict) -> str:
    """[앞 대화]: oldest first, one block per turn."""
    blocks = []
    for index, turn in enumerate(_dialogue_turns(state), 1):
        block = f"분석가: {turn.get('question', '')}\n답: {turn.get('answer') or '(답 없음)'}"
        if turn.get("reads"):
            block += f"\n조회: {turn['reads']}"
        if turn.get("evidence_ids"):
            block += "\n근거: " + ", ".join(turn["evidence_ids"])
        candidates = []
        for screen in range(1, DIALOGUE_READS + 1):
            if read := executed_read(state, index, screen):
                conditions = ", ".join(f"{key}={read['selector'][key]}" for key in _READ_FILTERS if key in read["selector"])
                suffix = f"({conditions})" if conditions else ""
                availability = "좁혀 조회 가능" if refinable_read(state, index, screen) else "원래 조건 재사용 불가"
                candidates.append(f"조회 {screen}={read['view']}{suffix} · {availability}")
        if candidates:
            block += f"\n턴 {index}의 실제 조회: " + " / ".join(candidates)
        blocks.append(block)
    return "\n---\n".join(blocks)


def reset_screen(state: dict) -> None:
    """Selection changed: numbered items belong to the previous case or run."""
    memo = state.setdefault("memo", empty())
    memo["items"] = []
    memo.pop("last_pod", None)
    memo.pop("last_code", None)
    memo.pop("last_process_memory", None)
    memo.pop("last_receipt", None)
    memo.pop("subject", None)
    for turn in _dialogue_turns(state):
        turn.pop("executed_reads", None)


def last_code(state: dict) -> dict | None:
    code = (state.get("memo") or {}).get("last_code")
    if isinstance(code, dict) and state.get("run_id") and code.get("run_id") == state["run_id"]:
        return code
    return None


def last_process_memory(state: dict) -> dict | None:
    memory = (state.get("memo") or {}).get("last_process_memory")
    if isinstance(memory, dict) and state.get("run_id") and memory.get("run_id") == state["run_id"]:
        return memory
    return None


def remember_pod(state: dict, uid: str, label: str) -> None:
    state.setdefault("memo", empty())["last_pod"] = {"uid": uid, "label": label, "run_id": state.get("run_id")}


# ---- real names from the server -----------------------------------------------
def load_catalog(agent, refresh=False) -> dict:
    """Registered dumps and runs, read through the service (not the model).

    Loaded once, refreshed when a list result comes back, after a new run
    starts, or when a name fails to match."""
    catalog = agent.state.setdefault("catalog", {"cases": None, "runs": None, "pods": {}})
    if refresh or catalog.get("cases") is None:
        catalog["cases"] = _cases(_safe_call(agent, "list_dumps", {}))
    if refresh or catalog.get("runs") is None:
        catalog["runs"] = _runs(_safe_call(agent, "list_runs", {}))
    return catalog


def note_result(state: dict, result: dict) -> None:
    """Keep the catalog current from list results the analyst asked for anyway."""
    catalog = state.setdefault("catalog", {"cases": None, "runs": None, "pods": {}})
    if isinstance(result.get("cases"), list):
        catalog["cases"] = _cases(result)
    if isinstance(result.get("runs"), list):
        catalog["runs"] = _runs(result)
    run_id = result.get("run_id")
    if isinstance(run_id, str) and result.get("status") in ("started", "running") and isinstance(catalog.get("runs"), list):
        if all(row["run_id"] != run_id for row in catalog["runs"]):
            catalog["runs"].append({"run_id": run_id, "case_id": state.get("case_id"), "status": result["status"]})


def _safe_call(agent, name, args):
    try:
        result = agent.service.call(name, args)
    except Exception:  # the catalog is a convenience; matching falls back to asking
        return {}
    return result if isinstance(result, dict) else {}


def _cases(result):
    rows = result.get("cases") if isinstance(result.get("cases"), list) else []
    return [row["case_id"] for row in rows if isinstance(row, dict) and row.get("available") is True
            and isinstance(row.get("case_id"), str) and _NAME.fullmatch(row["case_id"])]


def _runs(result):
    rows = result.get("runs") if isinstance(result.get("runs"), list) else []
    return [{"run_id": row["run_id"], "case_id": row.get("case_id") if isinstance(row.get("case_id"), str) else None,
             "status": row.get("status") if isinstance(row.get("status"), str) else None}
            for row in rows if isinstance(row, dict) and isinstance(row.get("run_id"), str) and _NAME.fullmatch(row["run_id"])]


# ---- the text the router reads -------------------------------------------------
def build(state: dict) -> str:
    memo = state.get("memo") or empty()
    catalog = state.get("catalog") or {}
    runs = catalog.get("runs") if isinstance(catalog.get("runs"), list) else []
    run_id = state.get("run_id")
    run_status = next((row.get("status") for row in runs if row["run_id"] == run_id), None)
    focus = state.get("focus") or {}
    pod = focus.get("pod_label") or focus.get("pod")  # the name; rrudrok gets the UID
    lines = []  # (priority, text): higher priority numbers are dropped first

    def add(priority, text):
        lines.append((priority, text))

    add(0, "[현재 선택] case={} run={}{} pod={}".format(
        clean(state.get("case_id"), NAME_LIMIT) if state.get("case_id") else "없음",
        clean(run_id, NAME_LIMIT) if run_id else "없음",
        f"({_STATUS.get(run_status, clean(run_status, 12))})" if run_status else "",
        clean(pod, NAME_LIMIT) if pod else "없음"))
    from .subject import current, describe
    if subject := current(state):
        # Kept until another single process is confirmed: a list shown in
        # between does not change what "얘" points at (12-08).
        add(1, "[현재 조사 대상] " + clean(describe(subject), 160))
    if code := last_code(state):
        identity = [clean(code["name"], 100)]
        if code["pid"] is not None:
            identity.append(f"PID {code['pid']}")
        if code["node"]:
            identity.append(clean(code["node"], 100))
        add(1, f"[직전 의사코드] {' · '.join(identity)} [{code['evidence_id']}]")
    from .grounded import previous_receipt
    if receipt := previous_receipt(state):
        add(1, "[직전 확인 근거] " + " / ".join(
            clean(claim["label"], 95) + f" [{claim['evidence_id']}]" for claim in receipt[:3]))
    if memory := last_process_memory(state):
        subject = memory.get("process_name") or memory.get("name") or memory.get("comm") or memory.get("pid")
        if subject:
            add(1, "[직전 프로세스 통신 조회] " + clean(subject, 72))
    last_pod = memo.get("last_pod") or {}
    if last_pod.get("run_id") == run_id and last_pod.get("uid") != focus.get("pod") and last_pod.get("label"):
        add(2, "[직전 파드 참조] " + clean(last_pod["label"], NAME_LIMIT))
    cases = catalog.get("cases")
    if isinstance(cases, list):
        add(5, "[등록 덤프] " + (", ".join(clean(c, NAME_LIMIT) for c in cases[:10]) or "없음"))
    if runs:
        recent = [row for row in runs if not state.get("case_id") or row.get("case_id") in (None, state.get("case_id"))][-3:]
        if recent:
            add(5, "[최근 run] " + ", ".join(f"{clean(r['run_id'], NAME_LIMIT)}({_STATUS.get(r.get('status'), clean(r.get('status') or '?', 12))})" for r in recent))
    last = memo.get("last")
    if last:
        add(2, "[직전 질문] " + clean(last.get("question") or "", 120))
        what = [last.get("route") or ("명령" if (last.get("question") or "").startswith("/") else "?")]
        if last.get("route") == "query":
            what.append(_MODES.get(last.get("mode"), last.get("mode") or "?"))
            if last.get("view") and last.get("view") != "none":
                what.append("+".join(_KINDS.get(v, v) for v in str(last["view"]).split("+")))
        elif last.get("action"):
            what.append(last["action"])
        add(2, "[직전 처리] " + " · ".join(clean(w, 30) for w in what) + " → " + _STATUS.get(last.get("status"), clean(last.get("status") or "?", 20)))
    asked = memo.get("asked")
    if asked:
        doing = (asked.get("route") or "?") + ("/" + asked["action"] if asked.get("action") else "")
        add(1, f"[되물은 말] {clean(asked.get('question') or '', 160)} (하려던 일: {clean(doing, 40)})")
    elif last:
        add(1, "[되물은 말] 없음")
    items = memo.get("items") or []
    if items:
        add(3, "[직전 화면]")
        for index, item in enumerate(items[:MAX_ITEMS]):
            ref = item.get("ref") or REFS[index]
            evidence = f" [{item['evidence_id']}]" if item.get("evidence_id") else ""
            limit = NAME_LIMIT + 16 if item.get("kind") in ("run", "덤프", "파드") else 80
            add(3 + (index + 1) / 100, f"{ref} {clean(item.get('kind') or '', 12)} {clean(item.get('label') or '', limit)}{evidence}")
    history = memo.get("history") or []
    if history:
        add(6, "[이전 질문] " + " / ".join(clean(q, 80) for q in history[-4:]))
    while lines and len("\n".join(t for _, t in lines).encode("utf-8")) > MEMO_BUDGET:
        worst = max(range(len(lines)), key=lambda i: (lines[i][0], i))
        if lines[worst][0] == 0:
            break
        lines.pop(worst)
    return "\n".join(text for _, text in lines)

"""Apply only the filters a query explicitly inherits from recorded views."""

import json

from mcp_server.rrudrok_cli import option_arguments

from . import memo


FIELDS = ("kind", "query", "value_match", "scope", "destination_scope", "option")
SCOPE_FIELDS = ("scope", "destination_scope")
INHERIT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["turn", "read", "fields"],
    "properties": {
        "turn": {"type": "integer", "minimum": 1, "maximum": memo.DIALOGUE_TURNS},
        "read": {"type": "integer", "minimum": 1, "maximum": 4},
        "fields": {"type": "array", "minItems": 1, "maxItems": len(FIELDS), "items": {"enum": list(FIELDS)}},
    },
}


def parse_inheritance(value):
    if not isinstance(value, dict) or set(value) != {"turn", "read", "fields"}:
        raise ValueError("Invalid inherited lookup")
    for name, maximum in (("turn", memo.DIALOGUE_TURNS), ("read", 4)):
        if type(value[name]) is not int or not 1 <= value[name] <= maximum:
            raise ValueError("Invalid inherited lookup index")
    fields = value["fields"]
    if (not isinstance(fields, list) or not 1 <= len(fields) <= len(FIELDS)
            or any(not isinstance(field, str) or field not in FIELDS for field in fields)
            or len(set(fields)) != len(fields)):
        raise ValueError("Invalid inherited filter")
    return {"turn": value["turn"], "read": value["read"], "fields": list(fields)}


def _normalized(text):
    return " ".join(text.casefold().split())


def repair_scopes(agent, screens, question):
    """Repair all stale scope quotes with one choice over executed reads."""
    pending = {}
    for index, screen in enumerate(screens):
        quote = screen.get("scope_text")
        if quote is None or _normalized(quote) in _normalized(question):
            continue
        field = next((field for field in SCOPE_FIELDS if field in screen), None)
        if field is None:
            continue
        candidates = {}
        for turn in range(1, memo.DIALOGUE_TURNS + 1):
            for read in range(1, memo.DIALOGUE_READS + 1):
                source = memo.executed_read(agent.state, turn, read)
                if source and source["view"] == screen["view"] and source["selector"].get(field) == screen[field]:
                    candidates[f"{turn}.{read}"] = {"turn": turn, "read": read, "fields": [field]}
        if candidates:
            pending[str(index)] = (field, candidates)
    if not pending:
        return screens
    choices = {key: {"enum": ["new", *sources]} for key, (_, sources) in pending.items()}
    schema = {"type": "object", "properties": choices, "required": list(choices), "additionalProperties": False}
    prompt = (
        "현재 질문에서 조회 범위를 정하세요. '그중에서'처럼 이전 목록의 일부를 요구하면 "
        "그 목록의 번호를 고릅니다. 이전 목록을 가리키지 않고 새 조건만 말하면 new입니다. "
        "앞 질문에 범위가 있었다는 이유만으로 가져오지 않습니다."
    )
    options = {key: {"view": screens[int(key)]["view"], "choices": list(spec["enum"])}
               for key, spec in choices.items()}
    previous_questions = {
        index: turn["question"] for index, turn in enumerate(memo._dialogue_turns(agent.state), 1)
        if isinstance(turn.get("question"), str)
    }
    if callable(step := getattr(agent, "step", None)):
        step("이전 조회 범위 참조 확인 중 (모델)")
    raw = agent.model.chat([{"role": "system", "content": prompt}, {"role": "user", "content": json.dumps(
        {"question": question, "earlier_questions": previous_questions, "lookups": options}, ensure_ascii=False)}],
        schema, thinking_limit=768)
    decision = json.loads(raw)
    if not isinstance(decision, dict) or set(decision) != set(choices):
        raise ValueError("Unresolved address scope")
    updated = list(screens)
    for index, (field, candidates) in pending.items():
        selected = decision[index]
        if not isinstance(selected, str) or selected not in choices[index]["enum"]:
            raise ValueError("Unresolved address scope")
        screen = {key: value for key, value in updated[int(index)].items() if key not in ("scope_text", field)}
        if selected != "new":
            previous = screen.get("inherit")
            ref = candidates[selected]
            if previous and (previous["turn"], previous["read"]) != (ref["turn"], ref["read"]):
                raise ValueError("Conflicting inherited reads")
            keys = list(dict.fromkeys([*(previous or {}).get("fields", ()), field]))
            screen["inherit"] = {**ref, "fields": keys}
        updated[int(index)] = screen
    return updated


def bind(state, screen, question):
    """Explicit fields win; an old scope requires a same-view, same-run reference."""
    screen = dict(screen)
    quote = screen.pop("scope_text", None)
    if "public" in screen.get("option", ()):
        options = [option for option in screen["option"] if option != "public"]
        screen.pop("option")
        if options:
            screen["option"] = options
        screen.setdefault("scope", "public")
    if quote is None:
        for field in SCOPE_FIELDS:
            screen.pop(field, None)
    elif not _normalized(quote) or _normalized(quote) not in _normalized(question):
        raise ValueError("The address scope was not stated in the current question")
    if quote is not None and screen.get("query") == "*" and "*" not in question:
        # Some model outputs encode an unrestricted list with a wildcard.
        # Only the current request can supply that literal as a search value.
        screen.pop("query")
        screen.pop("value_match", None)

    ref = screen.pop("inherit", None)
    inherited = set()
    if ref:
        read = memo.executed_read(state, ref["turn"], ref["read"])
        if not read or read["view"] != screen["view"]:
            raise ValueError("The referenced lookup does not match this view")
        before = read["selector"]
        for name in ref["fields"]:
            if name not in before:
                raise ValueError("The referenced lookup did not apply that filter")
            if name not in screen:
                screen[name] = before[name]
                inherited.add(name)

    if screen.get("value_match") and not screen.get("query"):
        raise ValueError("A value match requires a query")
    option_arguments(screen["view"], screen.get("option"), **{
        name: screen[name] for name in (*SCOPE_FIELDS, "value_match") if name in screen
    })
    return screen, inherited

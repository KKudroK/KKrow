"""Apply only the filters a query explicitly inherits from recorded views."""

import json
from ipaddress import ip_address
import re

from mcp_server.rrudrok_cli import VALUE_MATCHES, option_arguments

from . import memo


FIELDS = ("kind", "query", "value_match", "scope", "destination_scope", "option", "exec_layer")
SCOPE_FIELDS = ("scope", "destination_scope")
REFINEMENT_FILTERS = {("conntrack", "orig_dst_ip"): ("destination_ip", "destination_match")}
_ADDRESS_FRAGMENT = re.compile(r"[0-9a-fA-F.:]{1,80}")
_PUBLIC_SCOPE = re.compile(r"공인|전역\s*라우팅|공개\s*(?:ip|주소)|\bpublic\b|globally\s+routable", re.I)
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
REFINEMENT_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["turn", "read", "filter"],
    "properties": {
        key: INHERIT_SCHEMA["properties"][key] for key in ("turn", "read")
    } | {
        "filter": {
            "type": "object", "additionalProperties": False, "required": ["field", "match", "value"],
            "properties": {
                "field": {"enum": sorted({field for _, field in REFINEMENT_FILTERS})},
                "match": {"enum": list(VALUE_MATCHES)},
                "value": {"type": "string", "minLength": 1, "maxLength": 80},
            },
        },
    },
}


class RefinementError(ValueError):
    """A previous result or a restriction could not safely be replayed."""


def parse_refinement(value):
    if not isinstance(value, dict) or set(value) != {"turn", "read", "filter"}:
        raise ValueError("Invalid refinement")
    for key in ("turn", "read"):
        maximum = REFINEMENT_SCHEMA["properties"][key]["maximum"]
        if type(value[key]) is not int or not 1 <= value[key] <= maximum:
            raise ValueError("Invalid refinement source")
    condition = value["filter"]
    if not isinstance(condition, dict) or set(condition) != {"field", "match", "value"}:
        raise ValueError("Invalid refinement filter")
    field, match, operand = (condition[key] for key in ("field", "match", "value"))
    if (field not in REFINEMENT_SCHEMA["properties"]["filter"]["properties"]["field"]["enum"]
            or match not in VALUE_MATCHES or not isinstance(operand, str) or not _ADDRESS_FRAGMENT.fullmatch(operand)):
        raise ValueError("Invalid address filter")
    if match == "eq":
        ip_address(operand)
    return value


def _keeps_previous_address_filter(value, match, previous, previous_match):
    """Can the new predicate replace the previous one without adding any rows?"""
    value, previous = value.lower(), previous.lower()
    if previous_match == "eq":
        return match == "eq" and value == previous
    if previous_match == "prefix":
        return match in ("eq", "prefix") and value.startswith(previous)
    return previous in value


def refine(state, request, question):
    """Derive the view and every retained selector from an executed read."""
    read = memo.refinable_read(state, request["turn"], request["read"])
    if not read:
        raise RefinementError("가리킨 조회의 범위를 확인할 수 없습니다. 먼저 좁혀 볼 목록을 다시 열어 주세요.")
    view = read["view"]
    condition = request["filter"]
    flags = REFINEMENT_FILTERS.get((view, condition["field"]))
    if not flags:
        raise RefinementError("그 화면에서 좁혀 볼 주소 필드를 확인할 수 없습니다. 목적지 연결 목록을 먼저 열어 주세요.")
    value, match = condition["value"], condition["match"]
    operands = (value, value.removesuffix(".")) if match == "prefix" else (value,)
    if not any(operand and re.search(rf"(?<![a-z0-9.:]){re.escape(operand)}(?![a-z0-9.:])", question, re.I)
               for operand in operands):
        raise RefinementError("좁힐 주소나 접두사를 질문에 적어 주세요.")
    value_key, match_key = flags
    selected = read["selector"]
    if (previous := selected.get(value_key)) and not _keeps_previous_address_filter(
            value, match, previous, selected.get(match_key, "eq")):
        raise RefinementError("이전 주소 조건과 새 조건을 함께 적용할 수 없습니다. 넓은 목록을 다시 열어 좁혀 주세요.")
    return {"view": view, **selected, value_key: value, match_key: match, "destination_counts": True}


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
    elif screen.get("destination_scope") == "public" and not _PUBLIC_SCOPE.search(quote):
        # A literal quote can still describe an ambiguous network boundary.
        # Let the existing network-scope handler ask which boundary to use.
        screen.pop("destination_scope")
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
        name: screen[name] for name in (*SCOPE_FIELDS, "value_match", "exec_layer") if name in screen
    })
    return screen, inherited

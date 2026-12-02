"""Explain one function from the previous, grounded memory reconstruction."""
from __future__ import annotations

from dataclasses import dataclass
import re

from .memo import clean
from .screens import code_text


_SUBJECT = re.compile(r"^(?:(?:이|그|직전|방금(?:본)?)(?:함수|의사코드|코드)|의사코드)(?:은|는|이|가|의)?")
_EXPLAIN = re.compile(
    r"무슨(?:뜻|의미)(?:이야|이죠|이니|인가요|인지(?:설명해줘|알려줘))?"
    r"|(?:무슨|어떤)(?:일|역할|동작)(?:을)?(?:해|하니|하나요|하는지(?:설명해줘|알려줘)?)"
    r"|(?:뭐해|뭘해|뭐하는(?:코드야|거야)|(?:뭐|뭘)하는지(?:설명해줘|알려줘)?|어떻게동작해|설명(?:해줘|해봐|해주세요|해)?)"
    r"|(?:제어)?흐름(?:이|은|을)?(?:어떻게돼|어떤지알려줘|보여줘|설명해줘|설명해주세요)"
)
_EVIDENCE_ID = re.compile(r"E-[a-f0-9]{16}")
_LINE = re.compile(r"^(?:이(?:함수|코드|의사코드)|의사코드)?(?:l0*(?P<label>[1-9][0-9]{0,2})|(?P<num>[1-9][0-9]{0,2})(?:번)?(?:째)?줄)(?:은|는|이|가|의|을|를|에서)?(?P<request>.*)$", re.I)
_LINE_EXPLAIN = re.compile(r"(?:무슨일(?:을)?해|어떤동작(?:을)?해|무슨(?:뜻|의미)(?:이야|인가요)?|뭐야|뭐해|뭘해|뭐하는거야|어디에대입(?:해|하니|하나요)|(?:동작|뜻|내용)?(?:설명해줘|설명해|설명해주세요|알려줘|보여줘))")
_VARIABLE = r"[A-Za-z_$][\w$]*(?:(?:\.[A-Za-z_$][\w$]*)|(?:\[[^\[\]{};]+\]))*"
_ASSIGN = re.compile(rf"^(?:(?:let(?:\s+mut)?\s+)|(?:[A-Za-z_][\w:<>]*\s+){{0,3}})(?P<dest>\*?\s*{_VARIABLE}(?:\s*,\s*{_VARIABLE})*)(?:\s*:\s*[A-Za-z0-9_&*<>, :]+)?\s*(?::=|=(?!=))\s*(?P<rhs>.+)$")
_INLINE_IF = re.compile(r"^if\s+(?P<cond>.+?)\s+(?P<brace>\{\s*)?goto\s+(?P<target>loc_[0-9a-fA-F]+)(?:\s*;)?\s*(?P<close>\})?$")
_JUMP = re.compile(r"^goto\s+(?P<target>loc_[0-9a-fA-F]+|\*.+)$")
_CONTROL_HEADER = re.compile(r"^(?P<kind>if|while|for)\s+(?P<cond>.+)\s*\{$")
_RETURN = re.compile(r"^return(?:\s+(?P<value>.+))?$")
_MAX_SOURCE_LINES = 120
_MAX_SOURCE_BYTES = 6500
_MAX_LINE_BYTES = 240
_MAX_GROUPS = 3
_MAX_GROUP_LINES = 3
_NO_SOURCE = "직전 화면에서 의사코드가 있는 함수 하나를 확인해야 합니다. 함수 후보가 여러 개면 번호를 골라 의사코드를 먼저 열어 주세요."
_LIMIT = "메모리에서 복원된 의사코드의 해석입니다. 실제 실행·성공 여부는 행위나 세션 근거로 확인해야 합니다."


@dataclass(frozen=True)
class _Source:
    run_id: str
    evidence_id: str
    unit_id: str
    name: str
    process: str
    node: str
    pid: int | None
    partial: bool
    lines: tuple[tuple[int, str], ...]
    operations: tuple[_Operation, ...]


@dataclass(frozen=True)
class _Operation:
    line: int
    kind: str
    description: str

    @property
    def key(self) -> str:
        return f"L{self.line:03d}"


def _excerpt(rows):
    lines = []
    size = 0
    clipped = len(rows) > _MAX_SOURCE_LINES
    for number, raw in enumerate(rows[:_MAX_SOURCE_LINES], 1):
        line = code_text(raw).replace("<|", "< |") if isinstance(raw, str) else ""
        encoded = line.encode("utf-8")
        if len(encoded) > _MAX_LINE_BYTES:
            line = encoded[:_MAX_LINE_BYTES - 3].decode("utf-8", errors="ignore") + "…"
            clipped = True
        width = len(line.encode("utf-8")) + 1
        if size + width > _MAX_SOURCE_BYTES:
            return tuple(lines), True
        lines.append((number, line))
        size += width
    return tuple(lines), clipped


def _surface(text):
    """Remove inline comments outside string literals, preserving the original operators."""
    quote = ""
    escaped = False
    for index, char in enumerate(text):
        if quote:
            if char == quote and not escaped:
                quote = ""
            escaped = char == "\\" and not escaped and quote != "`"
        elif char in "\"'`":
            quote = char
        elif text.startswith(("//", "/*"), index):
            return text[:index].strip().removesuffix(";").rstrip()
    return text.strip().removesuffix(";").rstrip()


def _complete(expr):
    """Recognize a closed expression without interpreting its types or values."""
    pending = []
    quote = ""
    escaped = False
    for char in expr:
        if quote:
            if char == quote and not escaped:
                quote = ""
            escaped = char == "\\" and not escaped and quote != "`"
        elif char in "\"'`":
            quote = char
        elif char in "([{":
            pending.append({"(": ")", "[": "]", "{": "}"}[char])
        elif char in ")]}":
            if not pending or pending.pop() != char:
                return False
        elif char == ";" and not pending:
            return False
    return bool(expr.strip()) and not pending and not quote


def _is_call(value, callee):
    if not callee or not value.startswith(callee + "(") or not value.endswith(")"):
        return False
    arguments = value[len(callee) + 1:-1]
    return not arguments.strip() or _complete(arguments)


def _backtick(text):
    return "`" + text.replace("`", "ˋ") + "`"


def _operation(number, line, site):
    if "…" in line or "[REDACTED" in line:
        return None
    text = _surface(line)
    callee = site.get("callee")
    quoted_call = _backtick(callee) if isinstance(callee, str) and callee else ""
    if match := _INLINE_IF.fullmatch(text):
        cond, target = match["cond"].strip(), match["target"]
        if bool(match["brace"]) == bool(match["close"]) and _complete(cond):
            return _Operation(number, "conditional", f"{_backtick(cond)}이면 {_backtick(target)}으로 분기합니다.")
    if match := _CONTROL_HEADER.fullmatch(text):
        if site.get("conditional") is True and _complete(match["cond"]):
            kind = "조건 분기" if match["kind"] == "if" else "반복문의 조건 검사"
            return _Operation(number, "conditional", f"{_backtick(match['cond'].strip())}에 대한 {kind}입니다.")
    if match := _JUMP.fullmatch(text):
        target = match["target"]
        if target.startswith("loc_"):
            return _Operation(number, "jump", f"{_backtick(target)}으로 분기합니다.")
        if _complete(target[1:]):
            return _Operation(number, "indirect", f"{_backtick(target[1:])}을 대상으로 간접 분기합니다.")
    if match := _RETURN.fullmatch(text):
        value = match["value"]
        if value is None:
            return _Operation(number, "return", "함수에서 반환합니다.")
        if quoted_call and _is_call(value, callee):
            return _Operation(number, "return", f"{quoted_call} 호출의 결과를 반환합니다.")
        if _complete(value):
            return _Operation(number, "return", f"반환값은 {_backtick(value)}입니다.")
    if text.startswith(("if ", "while ", "goto ", "return ", "func ", "fn ", "for ", "switch ", "case ")):
        return None
    if quoted_call and _is_call(text, callee):
        return _Operation(number, "call", f"{quoted_call} 호출이 있습니다.")
    if match := _ASSIGN.fullmatch(text):
        dest, rhs = match["dest"].strip(), match["rhs"]
        if not _complete(rhs):
            return None
        if quoted_call and _is_call(rhs, callee):
            return _Operation(number, "call", f"{_backtick(dest)}에 {quoted_call} 호출의 반환값을 대입합니다.")
        return _Operation(number, "assignment", f"{_backtick(dest)}에 {_backtick(rhs)}의 값을 대입합니다.")
    return None


def _operations(lines, data):
    if data.get("mode") == "machine_listing":
        return ()
    values = data.get("code_sites")
    sites = {row["line"]: row for row in (values if isinstance(values, list) else [])
             if isinstance(row, dict) and type(row.get("line")) is int}
    return tuple(op for number, line in lines if (op := _operation(number, line, sites.get(number, {}))) is not None)


def capture(agent, result: dict) -> None:
    """Replace the previous referent on every turn, including run changes."""
    run_id = agent.state.get("run_id")
    previous = getattr(agent, "_code_followup", None)
    if (previous and previous.run_id == run_id and result.get("answer_mode") == "code_followup"
            and result.get("evidence_ids") == [previous.evidence_id]):
        return
    agent._code_followup = None
    if not run_id or result.get("status") != "ok":
        return
    evidence = result.get("evidence")
    envelopes = evidence if isinstance(evidence, list) else [evidence]
    code = [env for env in envelopes if isinstance(env, dict) and env.get("view") == "code"]
    if len(code) != 1:
        return
    env = code[0]
    eid, data = env.get("id"), env.get("data")
    if env.get("run_id") != run_id or not isinstance(eid, str) or not _EVIDENCE_ID.fullmatch(eid):
        return
    if not isinstance(data, dict) or not isinstance(data.get("unit"), dict):
        return
    unit, rows = data["unit"], data.get("pseudocode")
    if not isinstance(rows, list) or not isinstance(unit.get("unit_id"), str) or not unit["unit_id"].strip():
        return
    lines, clipped = _excerpt(rows)
    if not any(line.strip() for _, line in lines):
        return
    total = data.get("pseudocode_lines")
    partial = clipped or bool(env.get("truncated")) or (type(total) is int and total > len(rows))
    partial |= data.get("status") not in (None, "complete")
    pid = unit.get("host_pid")
    agent._code_followup = _Source(
        run_id=run_id, evidence_id=eid, unit_id=clean(unit["unit_id"], 200),
        name=clean(unit.get("name") or unit["unit_id"], 100), process=clean(unit.get("comm") or "", 64),
        node=clean(unit.get("node_id") or "", 100), pid=pid if type(pid) is int and pid > 0 else None,
        partial=partial, lines=lines, operations=_operations(lines, data),
    )


def _groups(operations, *, flow):
    """Select a few distinct recovered operations, with bounded same-operation citations."""
    by_description = {}
    for op in operations:
        group = by_description.setdefault((op.kind, op.description), [])
        if len(group) < _MAX_GROUP_LINES:
            group.append(op)
    candidates = list(by_description.values())
    if not flow:
        priority = ("call", "return", "conditional", "jump", "indirect", "assignment")
        chosen = sorted(candidates, key=lambda group: priority.index(group[0].kind))[:_MAX_GROUPS]
    else:
        # Include a branch first when one is available. Describe surrounding calls
        # and returns as distinct observations, not as a reconstructed execution.
        chosen = []
        for preference in (
            ("conditional", "jump", "indirect", "call", "return"),
            ("call", "return", "conditional", "jump", "indirect"),
            ("return", "conditional", "jump", "indirect", "call"),
        ):
            ranks = (*preference, "assignment")
            if candidates:
                best = min(candidates, key=lambda group: ranks.index(group[0].kind))
                candidates.remove(best)
                chosen.append(best)
    return sorted(chosen, key=lambda group: group[0].line)


def answer(agent, question: str) -> dict | None:
    """Handle explicit immediate references without invoking rrudrok or CodeAct."""
    q = re.sub(r"\s+", "", question.strip().rstrip("?!.？。"))
    selected_line = None
    if (line_match := _LINE.fullmatch(q)) and _LINE_EXPLAIN.fullmatch(line_match["request"]):
        selected_line = int(line_match["label"] or line_match["num"])
    else:
        subject = _SUBJECT.match(q)
        if not subject or not _EXPLAIN.fullmatch(q[subject.end():]):
            return None
    source = getattr(agent, "_code_followup", None)
    if source is None or source.run_id != agent.state.get("run_id"):
        return {"status": "clarification", "message": _NO_SOURCE}

    if selected_line is not None:
        by_line = dict(source.lines)
        if selected_line not in by_line:
            return {"status": "clarification", "message": f"표시한 의사코드 범위에 {selected_line}번 줄이 없습니다."}
        groups = [[op] for op in source.operations if op.line == selected_line]
        excerpts = [(selected_line, by_line[selected_line])]
    else:
        groups = _groups(source.operations, flow="흐름" in q)
        excerpts = [(n, line) for n, line in source.lines if line.strip()][:3]
    location = " · ".join(part for part in (source.process, f"PID {source.pid}" if source.pid else "", source.node) if part)
    heading = f"{source.name} [{source.evidence_id}]" + (f" · {location}" if location else "")
    rendered = [heading]
    if groups:
        rendered.extend(f"- {group[0].description} [{', '.join(op.key for op in group)}]" for group in groups)
        numbers = [op.line for group in groups for op in group]
    else:
        rendered.append("선택한 줄에서 설명할 동작을 구분하기 어렵습니다. 복원 화면의 해당 줄입니다.")
        rendered.extend(f"- L{number:03d} {_backtick(line.lstrip())}" for number, line in excerpts)
        numbers = [number for number, _ in excerpts]
    if source.partial:
        rendered.append("복원하거나 표시한 일부 줄을 기준으로 했습니다.")
    rendered.append(_LIMIT)
    return {"status": "ok", "answer_node": "fixed", "answer_mode": "code_followup",
            "unit_id": source.unit_id, "evidence_ids": [source.evidence_id],
            "facts": [{"evidence_id": source.evidence_id, "path": f"/pseudocode/{n - 1}"} for n in numbers],
            "message": "\n".join(rendered)}

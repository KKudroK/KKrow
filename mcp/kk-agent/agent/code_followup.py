"""Explain one function from the previous, grounded memory reconstruction."""
from __future__ import annotations

from dataclasses import dataclass
import re

from .memo import clean, empty
from .screens import code_text


_SUBJECT = re.compile(r"^(?:(?:이|그|직전|방금(?:본)?)(?:함수|의사코드|코드)|의사코드|이거|그거|이건|그건)(?:은|는|이|가|의)?")
# "이거 무슨 함수야?": what the function is for, not line by line (12-04, analyst).
_PURPOSE = re.compile(r"(?:무슨|어떤|뭐하는|뭘하는|무엇을하는)(?:함수|코드|프로그램)|(?:무슨|어떤)(?:역할|기능|용도|목적)"
                      r"|용도|목적|정체|역할(?:이|을|은)?(?:뭐|무엇)|^(?:뭐야|뭐예요|뭐에요|뭔가요|뭐지)$")
_EXPLAIN = re.compile(
    r"무슨(?:뜻|의미)(?:이야|이죠|이니|인가요|인지(?:설명해줘|알려줘))?"
    r"|(?:무슨|어떤)(?:일|역할|동작)(?:을)?(?:해|하니|하나요|하는지(?:설명해줘|알려줘)?)"
    r"|(?:뭐해|뭘해|뭐하는(?:코드야|거야)|(?:뭐|뭘)하는지(?:설명해줘|알려줘)?|어떻게동작해|설명(?:해줘|해봐|해주세요|해)?)"
    r"|(?:제어|분기)?흐름(?:이|은|을)?(?:어떻게돼|어떤지알려줘|보여줘|설명해줘|설명해주세요)"
)
_EVIDENCE_ID = re.compile(r"E-[a-f0-9]{16}")
_LINE = re.compile(r"^(?:이(?:함수|코드|의사코드)|의사코드)?(?:l0*(?P<label>[1-9][0-9]{0,4})|(?P<num>[1-9][0-9]{0,4})(?:번)?(?:째)?줄)(?:은|는|이|가|의|을|를|에서)?(?P<request>.*)$", re.I)
_LINE_EXPLAIN = re.compile(r"(?:무슨일(?:을)?해|어떤동작(?:을)?해|무슨(?:뜻|의미)(?:이야|인가요)?|뭐야|뭐해|뭘해|뭐하는거야|어디에대입(?:해|하니|하나요)|(?:동작|뜻|내용)?(?:설명해줘|설명해|설명해주세요|알려줘|보여줘))")
_BRANCH_REQUEST = re.compile(r"(?:(?:참[·/과와]?거짓|양쪽|두)(?:분기)?(?:경로|흐름)|(?:조건)?분기(?:경로|흐름)?)(?:을|를)?(?:보여줘|설명해줘|설명해주세요|알려줘|어떻게돼)")
_ADDRESS = re.compile(r"0x[0-9a-fA-F]{1,16}")
_VARIABLE = r"[A-Za-z_$][\w$]*(?:(?:\.[A-Za-z_$][\w$]*)|(?:\[[^\[\]{};]+\]))*"
_ASSIGN = re.compile(rf"^(?:(?:let(?:\s+mut)?\s+)|(?:[A-Za-z_][\w:<>]*\s+){{0,3}})(?P<dest>\*?\s*{_VARIABLE}(?:\s*,\s*{_VARIABLE})*)(?:\s*:\s*[A-Za-z0-9_&*<>, :]+)?\s*(?::=|=(?!=))\s*(?P<rhs>.+)$")
_INLINE_IF = re.compile(r"^if\s+(?P<cond>.+?)\s+(?P<brace>\{\s*)?goto\s+(?P<target>loc_[0-9a-fA-F]+)(?:\s*;)?\s*(?P<close>\})?$")
_JUMP = re.compile(r"^goto\s+(?P<target>loc_[0-9a-fA-F]+|\*.+)$")
_CONTROL_HEADER = re.compile(r"^(?P<kind>if|while|for)\s+(?P<cond>.+)\s*\{$")
_RETURN = re.compile(r"^return(?:\s+(?P<value>.+))?$")
_DEREFERENCE = re.compile(r"\*\s*(?:\((?P<address>.+)\)|(?P<name>[A-Za-z_$][\w$]*))")
CODE_REQUEST_KINDS = ("operations", "purpose", "flow", "branch", "excerpt")
CODE_FACETS = {"read": "읽는 값", "assignment": "대입", "call": "함수 호출"}
_MAX_SOURCE_LINES = 120
_MAX_SOURCE_BYTES = 6500
_MAX_LINE_BYTES = 240
_MAX_GROUPS = 3
_MAX_GROUP_LINES = 3
_MAX_PATH_BLOCKS = 4
_MAX_ARM_LINES = 4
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
    flow: dict | None
    calls: tuple[str, ...] = ()
    literals: tuple[str, ...] = ()
    callers: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Operation:
    line: int
    kind: str
    description: str
    read: str | None = None
    assignment: bool = False
    call: bool = False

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
            return _Operation(number, "return", f"{quoted_call} 호출의 결과를 반환합니다.", call=True)
        if _complete(value):
            return _Operation(number, "return", f"반환값은 {_backtick(value)}입니다.")
    if text.startswith(("if ", "while ", "goto ", "return ", "func ", "fn ", "for ", "switch ", "case ")):
        return None
    if quoted_call and _is_call(text, callee):
        return _Operation(number, "call", f"{quoted_call} 호출이 있습니다.", call=True)
    if match := _ASSIGN.fullmatch(text):
        dest, rhs = match["dest"].strip(), match["rhs"]
        if not _complete(rhs):
            return None
        if quoted_call and _is_call(rhs, callee):
            return _Operation(number, "call", f"{_backtick(dest)}에 {quoted_call} 호출의 반환값을 대입합니다.",
                              assignment=True, call=True)
        dereference = _DEREFERENCE.fullmatch(rhs)
        read = rhs if dereference and (dereference["name"] or _complete(dereference["address"])) else None
        return _Operation(number, "assignment", f"{_backtick(dest)}에 {_backtick(rhs)}의 값을 대입합니다.",
                          read=read, assignment=True)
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
    accepted = result.get("status") == "ok" and result.get("answer_state") != "mismatch"
    if previous and previous.run_id == run_id:
        if (accepted and result.get("answer_mode") == "code_followup"
                and result.get("evidence_ids") == [previous.evidence_id]):
            return
        if result.get("status") == "clarification" and result.get("clarification_kind") == "code_followup":
            return
    agent._code_followup = None
    memo = agent.state.setdefault("memo", empty())
    memo.pop("last_code", None)
    if not run_id or not accepted:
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
    if (not isinstance(rows, list) or any(not isinstance(line, str) for line in rows)
            or not isinstance(unit.get("unit_id"), str) or not unit["unit_id"].strip()):
        return
    lines, clipped = _excerpt(rows)
    if not any(line.strip() for _, line in lines):
        return
    total = data.get("pseudocode_lines")
    partial = clipped or bool(env.get("truncated")) or (type(total) is int and total > len(rows))
    partial |= data.get("status") not in (None, "complete")
    pid = unit.get("host_pid")
    source = _Source(
        run_id=run_id, evidence_id=eid, unit_id=clean(unit["unit_id"], 200),
        name=clean(unit.get("name") or unit["unit_id"], 100), process=clean(unit.get("comm") or "", 64),
        node=clean(unit.get("node_id") or "", 100), pid=pid if type(pid) is int and pid > 0 else None,
        partial=partial, lines=lines, operations=_operations(lines, data),
        flow=data["code_flow"] if isinstance(data.get("code_flow"), dict) and data.get("mode") != "machine_listing" else None,
        calls=_calls(data), literals=_texts(data.get("literals"), 30, 90), callers=_texts(data.get("callers"), 10, 80),
    )
    agent._code_followup = source
    memo["last_code"] = {"run_id": run_id, "name": source.name, "pid": source.pid, "node": source.node,
                         "evidence_id": source.evidence_id}


_RUNTIME = ("runtime.", "internal/", "sync.", "sync/", "type:", "go:", "reflect.", "unicode/", "strconv.", "errors.")


def _calls(data) -> tuple[str, ...]:
    """Called functions, the program's own and library calls before Go runtime helpers."""
    from .screens import v
    calls = []
    for call in data.get("calls") or []:
        name = v(call.get("name"), 90) if isinstance(call, dict) else None
        if name:
            count = call.get("count") if type(call.get("count")) is int else 1
            calls.append((name.startswith(_RUNTIME), -count, name + (f" ×{count}" if count > 1 else "")))
    return tuple(text for _, _, text in sorted(calls)[:40])


def _texts(values, limit, width) -> tuple[str, ...]:
    from .screens import v
    return tuple(text for value in (values or []) if isinstance(value, str) and (text := v(value, width)))[:limit]


def _purpose(source) -> dict:
    """What the function is for: the model reads its calls, strings and first lines.

    No line-by-line assignments: the analyst asks what kind of function this is."""
    body, paths = ["이 함수의 역할을 판단할 근거입니다."], []
    if source.calls:
        body.append("호출하는 함수: " + ", ".join(source.calls))
        paths.append("/calls")
    if source.literals:
        body.append("문자열: " + " · ".join(f'"{text}"' for text in source.literals))
        paths.append("/literals")
    if source.callers:
        body.append("이 함수를 부르는 곳: " + ", ".join(source.callers))
        paths.append("/callers")
    first = [(number, line) for number, line in source.lines if line.strip()][:15]
    if first:
        body.append("의사코드 앞부분:")
        body.extend(f"  L{number:03d} {_backtick(line.strip())}" for number, line in first)
        paths.extend(f"/pseudocode/{number - 1}" for number, _ in first)
    return dict(_response(source, body, paths), code_question="purpose")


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


def _address(value):
    return hex(int(value, 16)) if isinstance(value, str) and _ADDRESS.fullmatch(value) else None


def _records(data, key):
    rows = data.get(key)
    return ((index, row) for index, row in enumerate(rows) if isinstance(row, dict)) if isinstance(rows, list) else ()


def _flow_text(value):
    if not isinstance(value, str):
        return ""
    shown = code_text(value).replace("<|", "< |").strip()
    encoded = shown.encode("utf-8")
    if len(encoded) > _MAX_LINE_BYTES:
        return encoded[:_MAX_LINE_BYTES - 3].decode("utf-8", errors="ignore") + "…"
    return shown


def _trace(blocks, next_branches, branch_source, edge, edge_path):
    """Follow verified, same-unit single hops in the retained projection."""
    steps = []
    visited = {branch_source}
    while len(steps) < _MAX_PATH_BLOCKS:
        address = _address(edge.get("target"))
        if edge.get("status") != "resolved" or address is None:
            # The edge status, not a syntactically valid address, authorizes a hop.
            stop = {"external": "이 함수 밖 대상이라 따라가지 않았습니다.",
                    "ambiguous": "다음 블록을 하나로 확정할 수 없습니다."}.get(edge.get("status"),
                    "다음 블록의 연결을 확인할 수 없습니다.")
            if address is not None:
                stop = f"기록된 대상 {_backtick(address)}. " + stop
            field = "status" if "status" in edge else "target" if "target" in edge else None
            return steps, stop, edge_path + "/" + field if field else None
        if address in visited:
            return steps, f"{_backtick(address)} 블록으로 되돌아가는 경로입니다. 순환 지점에서 멈췄습니다.", edge_path + "/target"
        visited.add(address)
        if not blocks.get(address):
            return steps, f"{_backtick(address)}의 블록 본문은 보관한 근거에 없습니다.", edge_path + "/target"
        index, block = blocks[address]
        prefix = f"/code_flow/blocks/{index}"
        steps.append((address, prefix, block, edge_path, edge.get("kind")))
        terminator = block.get("terminator")
        if terminator == "conditional_jump":
            next_branch = next_branches.get(address)
            if next_branch:
                index, row = next_branch
                return steps, f"다음 조건 분기 L{row['line']:03d}에서 멈췄습니다.", f"/code_flow/branches/{index}/line"
            return steps, "다음 조건 분기에서 멈췄습니다.", prefix + "/terminator"
        if terminator == "return":
            return steps, "반환으로 끝나는 블록에서 멈췄습니다.", prefix + "/terminator"
        edge = block.get("next")
        if not isinstance(edge, dict) or edge.get("kind") not in ("jump", "fallthrough"):
            stop = {"tail_call": "함수 밖으로 이어지는 꼬리 호출에서 멈췄습니다.",
                    "indirect_jump": "간접 분기의 다음 블록을 확정할 수 없습니다.",
                    "trap": "트랩으로 끝나는 블록에서 멈췄습니다."}.get(terminator, "검증된 후속 블록이 없습니다.")
            return steps, stop, prefix + "/terminator" if isinstance(terminator, str) else prefix + "/start"
        edge_path = prefix + "/next"
    return steps, "표시할 블록 수에 도달했습니다.", None


def _walk_arm(name, trace, join):
    steps, stop, stop_path = trace
    rendered, paths = [], []
    remaining = _MAX_ARM_LINES
    for address, prefix, block, edge_path, kind in steps:
        entry = edge_path + "/target"
        paths.append(entry)
        if address == join:
            stop, stop_path = f"두 경로가 닿는 {_backtick(address)}에서 멈췄습니다.", entry
            break
        via = f" · CFG {_backtick(kind)}" if kind in ("jump", "fallthrough") else ""
        if via:
            paths.append(edge_path + "/kind")
        rendered.append(f"  - 블록 {_backtick(address)}{via}")
        for index, row in _records(block, "lines"):
            text, line = _flow_text(row.get("text")), row.get("line")
            if remaining == 0:
                break
            if not text or type(line) is not int or line < 1:
                continue
            op = _operation(line, text, row)
            rendered.append(f"    - L{line:03d} {op.description if op else _backtick(text)}")
            paths.append(f"{prefix}/lines/{index}/text")
            remaining -= 1
    rendered.append(f"  - {stop}")
    if stop_path:
        paths.append(stop_path)
    return [f"- {name}일 때", *rendered], paths


def _branch_answer(source, selected_line):
    flow = source.flow or {}
    branches = [(index, row) for index, row in _records(flow, "branches")
                if type(row.get("line")) is int and row["line"] > 0 and _address(row.get("source"))
                and _flow_text(row.get("condition")) and isinstance(row.get("true"), dict) and isinstance(row.get("false"), dict)]
    if selected_line is not None:
        branches = [(index, row) for index, row in branches if row["line"] == selected_line]
    if not branches:
        return None
    if selected_line is not None and len(branches) != 1:
        return None  # Multiple native branches cannot be identified by this line alone.
    index, branch = min(branches, key=lambda pair: pair[1]["line"])
    blocks = {}
    for block_index, row in _records(flow, "blocks"):
        address = _address(row.get("start"))
        if address:
            blocks[address] = (block_index, row) if address not in blocks else None
    next_branches = {_address(row["source"]): (i, row) for i, row in _records(flow, "branches")
                     if _address(row.get("source")) and type(row.get("line")) is int and row["line"] > 0}
    prefix = f"/code_flow/branches/{index}"
    paths = [prefix + "/line", prefix + "/condition"]
    traces = []
    for arm in ("true", "false"):
        edge, edge_path = branch[arm], f"{prefix}/{arm}"
        if _address(edge.get("target")):
            paths.append(edge_path + "/target")
        traces.append(_trace(blocks, next_branches, _address(branch["source"]), edge, edge_path))
    reached = [{step[0]: pos for pos, step in enumerate(trace[0])} for trace in traces]
    common = reached[0].keys() & reached[1].keys()
    join = min(common, key=lambda address: (max(r[address] for r in reached), sum(r[address] for r in reached), address)) if common else None
    rendered = [f"L{branch['line']:03d} 조건 {_backtick(_flow_text(branch['condition']))}의 복원된 정적 경로입니다."]
    for name, trace in zip(("참", "거짓"), traces):
        lines, refs = _walk_arm(name, trace, join)
        rendered.extend(lines)
        paths.extend(refs)
    if flow.get("truncated") is True:
        rendered.append("보관한 분기 자료는 일부 블록이나 구문으로 제한됩니다.")
        paths.append("/code_flow/truncated")
    return rendered, paths


def _response(source, body, paths):
    location = " · ".join(part for part in (source.process, f"PID {source.pid}" if source.pid else "", source.node) if part)
    heading = f"{source.name} [{source.evidence_id}]" + (f" · {location}" if location else "")
    rendered = [heading, *body]
    if source.partial:
        rendered.append("복원하거나 표시한 일부 줄을 기준으로 했습니다.")
    rendered.append(_LIMIT)
    return {"status": "ok", "answer_node": "fixed", "answer_mode": "code_followup",
            "unit_id": source.unit_id, "evidence_ids": [source.evidence_id],
            "facts": [{"evidence_id": source.evidence_id, "path": path} for path in dict.fromkeys(paths)],
            "message": "\n".join(rendered)}


def answer_routed(agent, request: dict, *, target=None) -> dict:
    """Read selected evidence from the same unit shown to the analyst."""
    source = getattr(agent, "_code_followup", None)
    if source is None or source.run_id != agent.state.get("run_id"):
        return {"status": "clarification", "message": _NO_SOURCE}
    actual = {"unit": source.unit_id, "name": source.name, "process": source.process, "pid": source.pid, "node": source.node,
              "evidence_id": source.evidence_id}
    if target and any(target.get(key) is not None and target[key] != value for key, value in actual.items()):
        return {"status": "clarification", "message": "지정한 함수와 직전 의사코드가 서로 다릅니다. 설명할 함수의 의사코드를 먼저 열어 주세요."}
    selected_line = request.get("line")
    lines = dict(source.lines)
    if selected_line is not None and selected_line not in lines:
        return {"status": "clarification", "message": f"표시한 의사코드 범위에 {selected_line}번 줄이 없습니다."}
    kind = request["kind"]
    facets = [(CODE_FACETS[field], field) for field in request.get("facets", ())]
    wants_paths = kind in ("branch", "flow")
    if kind == "purpose":
        result = _purpose(source)
    elif kind == "excerpt":
        result = _response(source, [f"- L{selected_line:03d} {_backtick(lines[selected_line])}"],
                           [f"/pseudocode/{selected_line - 1}"])
    elif facets:
        result = _describe_facets(source, facets, selected_line=selected_line, wants_paths=wants_paths)
    else:
        result = _describe(source, selected_line=selected_line, wants_paths=wants_paths, flow=kind == "flow")
    # The routed result still passes through the existing answer node.
    result.pop("answer_node", None)
    return result


def _describe_facets(source, facets, *, selected_line, wants_paths):
    operations = [op for op in source.operations if selected_line is None or op.line == selected_line]
    body, paths = [], []
    if wants_paths:
        if branch := _branch_answer(source, selected_line):
            body, paths = branch
        else:
            body.append("보관한 근거로는 참·거짓 분기 경로를 확인할 수 없습니다.")
    for facet, field in facets:
        relevant = [op for op in operations if getattr(op, field)]
        if field == "assignment":
            groups = _groups([op for op in relevant if op.kind == "assignment"], flow=False)
            groups.extend(_groups([op for op in relevant if op.kind == "call"], flow=False)[:_MAX_GROUPS - len(groups)])
        else:
            groups = _groups(relevant, flow=False)
        if not groups:
            body.append(f"- {facet} · 표시 범위에서 확인할 수 없습니다.")
            continue
        for group in groups:
            first = group[0]
            text = f"{_backtick(first.read)}의 값을 읽습니다." if field == "read" else first.description
            body.append(f"- {facet} · {text} [{', '.join(op.key for op in group)}]")
            paths.extend(f"/pseudocode/{op.line - 1}" for op in group)
    return _response(source, body, paths)


def answer(agent, question: str) -> dict | None:
    """Recognize explicit follow-up phrases when running without a model."""
    q = re.sub(r"\s+", "", question.strip().rstrip("?!.？。"))
    selected_line = None
    wants_paths = False
    if line_match := _LINE.fullmatch(q):
        request = line_match["request"]
        wants_paths = bool(_BRANCH_REQUEST.fullmatch(request))
        if wants_paths or _LINE_EXPLAIN.fullmatch(request):
            selected_line = int(line_match["label"] or line_match["num"])
    purpose = False
    if selected_line is None:
        subject = _SUBJECT.match(q)
        rest = q[subject.end():] if subject else ""
        purpose = bool(subject) and "흐름" not in q and _PURPOSE.search(rest) is not None
        if not subject or not (purpose or _EXPLAIN.fullmatch(rest)):
            return None
        wants_paths = "흐름" in q
    source = getattr(agent, "_code_followup", None)
    if source is None or source.run_id != agent.state.get("run_id"):
        return {"status": "clarification", "message": _NO_SOURCE}
    if purpose:
        return _purpose(source)
    return _describe(source, selected_line=selected_line, wants_paths=wants_paths, flow="흐름" in q, trace_line=True)


def _describe(source, *, selected_line, wants_paths, flow, trace_line=False):
    if (wants_paths or (trace_line and selected_line is not None)) and (branch := _branch_answer(source, selected_line)):
        return _response(source, *branch)

    if selected_line is not None:
        by_line = dict(source.lines)
        if selected_line not in by_line:
            return {"status": "clarification", "message": f"표시한 의사코드 범위에 {selected_line}번 줄이 없습니다."}
        groups = [[op] for op in source.operations if op.line == selected_line]
        excerpts = [(selected_line, by_line[selected_line])]
    else:
        groups = _groups(source.operations, flow=flow)
        excerpts = [(n, line) for n, line in source.lines if line.strip()][:3]
    rendered = ["보관한 근거로는 참·거짓 분기 경로를 확인할 수 없습니다."] if wants_paths else []
    if groups:
        rendered.extend(f"- {group[0].description} [{', '.join(op.key for op in group)}]" for group in groups)
        numbers = [op.line for group in groups for op in group]
    else:
        rendered.append("선택한 줄에서 설명할 동작을 구분하기 어렵습니다. 복원 화면의 해당 줄입니다.")
        rendered.extend(f"- L{number:03d} {_backtick(line.lstrip())}" for number, line in excerpts)
        numbers = [number for number, _ in excerpts]
    return _response(source, rendered, [f"/pseudocode/{n - 1}" for n in numbers])

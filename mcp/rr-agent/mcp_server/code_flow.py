"""Project bounded, same-function CFG evidence from a stored code-unit detail."""
from bisect import bisect_right
import json
import re


_ADDRESS = re.compile(r"0x[0-9a-fA-F]{1,16}")
_IF_GOTO = re.compile(
    r"^if\s+(?P<condition>.+?)\s+(?P<open>\{\s*)?goto\s+loc_(?P<target>[0-9a-fA-F]{1,16})"
    r"\s*;?\s*(?P<close>\})?$"
)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HOPS = frozenset({"jump", "fallthrough", "indirect_jump", "tail_call"})
_MAX_BRANCHES = 6
_MAX_BLOCKS = 10
_MAX_LINES = 5
_MAX_LINE_BYTES = 200
_MAX_BYTES = 3000


def _address(value):
    return int(value, 16) if isinstance(value, str) and _ADDRESS.fullmatch(value) else None


def _hex(value):
    return f"{value:#x}" if value is not None else None


def _rows(flow, key):
    rows = flow.get(key)
    return (row for row in rows if isinstance(row, dict)) if isinstance(rows, list) else ()


def _line_pcs(flow, line_count):
    index = {}
    for row in _rows(flow, "pseudocode_line_map"):
        number = row.get("line")
        if type(number) is not int or not 1 <= number <= line_count:
            continue
        raw = row.get("pcs")
        raw = raw if isinstance(raw, list) else [row.get("pc")]
        if raw:
            index.setdefault(number, set()).update(_address(x) for x in raw)
    return {n: pcs for n, pcs in index.items() if None not in pcs}


def _call_sites(flow):
    calls = {}
    for row in _rows(flow, "calls"):
        pc, name = _address(row.get("pc")), row.get("target_name")
        status = row.get("target_status")
        if status == "resolved_address" and (target := _address(row.get("target"))) is not None:
            name = f"fn_{target:x}"
        elif status not in ("resolved_name", "resolved_slot_name"):
            continue
        if pc is not None and isinstance(name, str) and 0 < len(name) <= 100 and not _CONTROL.search(name):
            calls.setdefault(pc, set()).add(name)
    return calls


def _blocks(flow):
    by_start = {}
    for row in _rows(flow, "blocks"):
        start, end = _address(row.get("start")), _address(row.get("end"))
        term = row.get("terminator")
        if start is None or end is None or end <= start or not isinstance(term, str):
            continue
        pc = _address(row.get("terminator_pc"))
        record = (end, term, pc if pc is not None and start <= pc < end else None)
        if start in by_start and by_start[start] != record:
            return {}
        by_start[start] = record
    starts = sorted(by_start)
    if any(by_start[left][0] > right for left, right in zip(starts, starts[1:])):
        return {}
    return by_start


def _edges(flow):
    index = {}
    for row in _rows(flow, "edges"):
        source, target = _address(row.get("source")), _address(row.get("target"))
        kind, status = row.get("kind"), row.get("status")
        if source is not None and isinstance(kind, str) and isinstance(status, str):
            index.setdefault((source, kind), set()).add((target, status))
    return index


def _arm(source, kind, edges, blocks):
    matches = edges.get((source, kind), ())
    if len(matches) != 1:
        return {"target": None, "status": "ambiguous" if matches else "missing"}
    target, status = next(iter(matches))
    if kind == "tail_call" or status == "external":
        status = "external"
    elif status != "resolved" or target is None or kind == "indirect_jump":
        status = "unresolved"
    elif target not in blocks:
        status = "missing"
    elif kind in ("branch_false", "fallthrough") and target != blocks[source][0]:
        # In a gapped decode the 'next decoded block' is not necessarily the
        # machine instruction's actual fallthrough address.
        status = "unresolved"
    return {"target": _hex(target), "status": status}


def _literal_branches(lines, visible, line_pcs, blocks, edges):
    starts = sorted(blocks)
    for number, pcs in sorted(line_pcs.items()):
        if number > visible:
            break
        literal = lines[number - 1].strip()
        match = _IF_GOTO.fullmatch(literal) if len(literal.encode("utf-8")) <= _MAX_LINE_BYTES else None
        if not match or bool(match["open"]) != bool(match["close"]) or _CONTROL.search(literal):
            continue
        target = int(match["target"], 16)
        owners = {_owner(pc, starts, blocks) for pc in pcs}
        if len(owners) != 1 or (source := owners.pop()) is None:
            continue
        _, term, term_pc = blocks[source]
        if term != "conditional_jump" or term_pc is None:
            continue
        # Some reconstructed if/goto statements cite the condition-generating
        # instructions in the same block, rather than the terminal Jcc itself.
        pc = term_pc if term_pc in pcs else max(pcs)
        yes = _arm(source, "branch_true", edges, blocks)
        if yes["target"] != _hex(target):
            continue
        yield {"line": number, "condition": match["condition"].strip(), "source": _hex(source), "pc": _hex(pc),
               "terminator_pc": _hex(term_pc), "true": yes, "false": _arm(source, "branch_false", edges, blocks)}


def _owner(pc, starts, blocks):
    position = bisect_right(starts, pc) - 1
    if position >= 0 and pc < blocks[starts[position]][0]:
        return starts[position]


def _body(lines, line_pcs, blocks, calls, selected):
    starts = sorted(blocks)
    found = {start: [] for start in selected}
    clipped = set()
    for number, pcs in sorted(line_pcs.items()):
        owners = {_owner(pc, starts, blocks) for pc in pcs}
        if len(owners) != 1 or (start := owners.pop()) not in found:
            continue
        text = lines[number - 1].strip()
        if not text or text in {"{", "}"} or text.startswith(("//", "/*", "func ", "fn ")) or text.endswith(":"):
            continue
        if len(text.encode("utf-8")) > _MAX_LINE_BYTES or _CONTROL.search(text):
            clipped.add(start)
            continue
        record = {"line": number, "text": text}
        names = {name for pc in pcs for name in calls.get(pc, ())}
        if len(names) == 1:
            record["callee"] = names.pop()
        rows = found[start]
        if len(rows) < _MAX_LINES:
            rows.append(record)
        else:
            clipped.add(start)
            if "callee" in record:
                # Preserve the first mapped statement of the block when
                # retaining a later resolved call within the fixed limit.
                replace = next((i for i in range(len(rows) - 1, 0, -1) if "callee" not in rows[i]), None)
                if replace is not None:
                    rows[replace] = record
    return found, clipped


def _size(value):
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def project_code_flow(flow, lines, *, visible):
    """Preserve direct literal branches and a bounded number of their local successors."""
    blocks, edges = _blocks(flow), _edges(flow)
    if not blocks or not edges or flow.get("pseudocode_mode") == "machine_listing":
        return None
    line_pcs = _line_pcs(flow, len(lines))
    branches = list(_literal_branches(lines, visible, line_pcs, blocks, edges))
    if not branches:
        return None

    result = {"branches": [], "blocks": [], "truncated": len(branches) > _MAX_BRANCHES}
    for branch in branches[:_MAX_BRANCHES]:
        result["branches"].append(branch)
        if _size(result) > _MAX_BYTES:
            result["branches"].pop()
            result["truncated"] = True
            break
    successors = dict.fromkeys(_address(arm["target"]) for branch in result["branches"]
                               for arm in (branch["true"], branch["false"]) if arm["status"] == "resolved")
    records = {}

    def add_block(start):
        if start in records:
            return
        end, term, _ = blocks[start]
        hop = {"kind": term, **_arm(start, term, edges, blocks)} if term in _HOPS else None
        record = {"start": _hex(start), "end": _hex(end), "terminator": term, "next": hop, "lines": [], "truncated": False}
        result["blocks"].append(record)
        if len(records) >= _MAX_BLOCKS or _size(result) > _MAX_BYTES:
            result["blocks"].pop()
            result["truncated"] = True
        else:
            records[start] = record

    for start in successors:
        add_block(start)
    immediate = list(records)

    calls = _call_sites(flow)

    def add_lines(starts):
        if not starts:
            return
        found, clipped = _body(lines, line_pcs, blocks, calls, starts)
        for excerpts in found.values():
            excerpts[1:] = sorted(excerpts[1:], key=lambda line: ("callee" not in line, line["line"]))
        # Give every block its first statement before allocating room for
        # named calls and additional statements.
        for i in range(_MAX_LINES):
            for start in starts:
                record = records[start]
                if i < len(found[start]):
                    record["lines"].append(found[start][i])
                    if _size(result) > _MAX_BYTES:
                        record["lines"].pop()
                        clipped.add(start)
        for start in starts:
            records[start]["lines"].sort(key=lambda line: line["line"])
            records[start]["truncated"] = start in clipped
        result["truncated"] |= bool(clipped)

    add_lines(immediate)
    for start in immediate:
        hop = records[start]["next"]
        if hop and hop["status"] == "resolved":
            add_block(_address(hop["target"]))
    add_lines(list(records)[len(immediate):])
    return result

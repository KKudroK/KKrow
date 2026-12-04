import unittest
from unittest.mock import patch

from mcp_server.code_flow import project_code_flow
from mcp_server.service import Service
from mcp_server.shaping import canonical, shape


def block(start, end, terminator, pc=None):
    return {"start": hex(start), "end": hex(end), "terminator": terminator,
            "terminator_pc": hex(pc) if pc is not None else None}


def edge(source, target, kind, status="resolved"):
    return {"source": hex(source), "target": hex(target) if target is not None else None, "kind": kind, "status": status}


def fixture():
    # Recovered line numbers, rather than Python indices. The first two taken
    # targets sit beyond the original 120-line display.
    annotated = {
        6: (0x108, "if count <= limit { goto loc_400 }"),
        7: (0x110, "rax = flag.(*FlagSet).String()"),
        8: (0x111, "current = rax"),
        9: (0x112, "rax = flag.(*FlagSet).String()"),
        10: (0x113, "previous = rax"),
        11: (0x114, "rax = flag.(*FlagSet).String()"),
        13: (0x11f, "if current < 1 { goto loc_3f0 }"),
        14: (0x120, "local_1 = rax"),
        15: (0x121, "local_2 = rcx"),
        16: (0x122, "rax = flag.(*FlagSet).Parse()"),
        17: (0x126, "rax = os.hostname()"),
        61: (0x202, "if rcx == 0 { goto loc_250 }"),
        62: (0x210, "local_190 := rdi"),
        84: (0x250, "loc_250:"),
        85: (0x250, "local_180 := rbx"),
        86: (0x251, "local_220 := rax"),
        139: (0x3f0, "runtime.panicBounds()"),
        141: (0x401, "runtime.morestack_noctxt()"),
        142: (0x40b, "goto loc_100"),
    }
    lines = [""] * 145
    for n, (_, text) in annotated.items():
        lines[n - 1] = text
    names = {7: "flag.(*FlagSet).String", 9: "flag.(*FlagSet).String", 11: "flag.(*FlagSet).String",
             16: "flag.(*FlagSet).Parse", 17: "os.hostname", 139: "runtime.panicBounds", 141: "runtime.morestack_noctxt"}
    return {
        "pseudocode_text": "\n".join(lines), "pseudocode_mode": "structured", "status": "complete",
        "pseudocode_line_map": [{"line": n, "pcs": [hex(pc)]} for n, (pc, _) in annotated.items()],
        "blocks": [block(0x100, 0x110, "conditional_jump", 0x108),
                   block(0x110, 0x120, "conditional_jump", 0x11f),
                   block(0x120, 0x180, "return", 0x179),
                   block(0x200, 0x210, "conditional_jump", 0x20f),
                   block(0x210, 0x230, "return", 0x221), block(0x250, 0x280, "return", 0x27c),
                   block(0x3f0, 0x400, "fallthrough", 0x3f0), block(0x400, 0x410, "jump", 0x40b)],
        "edges": [edge(0x100, 0x400, "branch_true"), edge(0x100, 0x110, "branch_false"),
                  edge(0x110, 0x3f0, "branch_true"), edge(0x110, 0x120, "branch_false"),
                  edge(0x200, 0x250, "branch_true"), edge(0x200, 0x210, "branch_false"),
                  edge(0x3f0, 0x400, "fallthrough"), edge(0x400, 0x100, "jump")],
        "calls": [{"pc": hex(annotated[n][0]), "target_name": name, "target_status": "resolved_name",
                   "arguments": [{"captured_text": "do not project arguments"}]} for n, name in names.items()],
    }


class CodeFlowProjectionTests(unittest.TestCase):
    def test_projects_both_literal_arms_offscreen_and_one_native_hop(self):
        raw = {"flow": fixture(), "unit": {"unit_id": "unit-a", "name": "worker"}}
        data = Service.code_detail(raw)
        self.assertEqual(len(data["pseudocode"]), 120)
        projection = data["code_flow"]
        self.assertLessEqual(len(canonical(projection)), 3000)
        branches = {row["line"]: row for row in projection["branches"]}
        self.assertEqual(list(branches), [6, 13, 61])
        self.assertEqual(branches[6]["true"], {"target": "0x400", "status": "resolved"})
        self.assertEqual(branches[6]["false"], {"target": "0x110", "status": "resolved"})
        self.assertEqual(branches[61]["source"], "0x200")
        self.assertEqual(branches[61]["pc"], "0x202")
        self.assertEqual(branches[61]["terminator_pc"], "0x20f")
        blocks = {row["start"]: row for row in projection["blocks"]}
        self.assertEqual([row["line"] for row in blocks["0x400"]["lines"]], [141, 142])
        self.assertEqual(blocks["0x400"]["next"], {"kind": "jump", "target": "0x100", "status": "resolved"})
        self.assertEqual(blocks["0x3f0"]["next"], {"kind": "fallthrough", "target": "0x400", "status": "resolved"})
        self.assertEqual([row["line"] for row in blocks["0x120"]["lines"]], [14, 15, 16, 17])
        self.assertEqual(blocks["0x120"]["lines"][2]["callee"], "flag.(*FlagSet).Parse")
        self.assertEqual([row["line"] for row in blocks["0x250"]["lines"]], [85, 86])
        self.assertNotIn("do not project arguments", repr(projection))

    def test_does_not_label_noncontiguous_fallthrough_or_stream_across_functions(self):
        raw = fixture()
        raw["edges"][1] = edge(0x100, 0x120, "branch_false")
        raw["edges"][2] = edge(0x110, 0x3f0, "branch_true", "external")
        raw["edges"][4] = edge(0x200, 0x250, "branch_true", "unresolved")
        data = project_code_flow(raw, raw["pseudocode_text"].splitlines(), visible=120)
        by_line = {row["line"]: row for row in data["branches"]}
        self.assertEqual(by_line[6]["false"], {"target": "0x120", "status": "unresolved"})
        self.assertEqual(by_line[13]["true"], {"target": "0x3f0", "status": "external"})
        self.assertEqual(by_line[61]["true"], {"target": "0x250", "status": "unresolved"})
        starts = {row["start"] for row in data["blocks"]}
        self.assertNotIn("0x3f0", starts)
        self.assertNotIn("0x250", starts)

    def test_requires_one_owning_block_and_raw_taken_target_match(self):
        raw = fixture()
        raw["pseudocode_line_map"][0]["pcs"] += ["0x111"]
        raw["edges"].append(edge(0x110, 0x400, "branch_true"))
        lines = raw["pseudocode_text"].splitlines()
        lines[60] = "if rcx != 0 { goto loc_210 }"
        self.assertIsNone(project_code_flow(raw, lines, visible=120))

    def test_shaping_preserves_projection_atomically_or_omits_it(self):
        raw = {"flow": fixture(), "unit": {"unit_id": "unit-a", "name": "worker"}}
        data = Service.code_detail(raw)
        expected = data["code_flow"]
        data["pseudocode"] = [f"r_{n} = " + "0x" + "a" * 59 for n in range(100)]
        squeezed = shape("run-a", "code", data, 4500, raw=raw)
        self.assertTrue(squeezed["truncated"])
        self.assertEqual(squeezed["data"]["code_flow"], expected)
        self.assertLessEqual(len(canonical(squeezed["data"])), 4500)
        narrow = shape("run-a", "code", data, 400, raw=raw)
        self.assertNotIn("code_flow", narrow["data"])
        self.assertEqual(narrow["id"], squeezed["id"])

    def test_empty_and_sparse_line_map_never_invents_target_body(self):
        raw = fixture()
        lines = raw["pseudocode_text"].splitlines()
        source = raw["pseudocode_line_map"][0]
        raw["pseudocode_line_map"] = []
        self.assertIsNone(project_code_flow(raw, lines, visible=120))
        raw["pseudocode_line_map"] = [{**source, "pcs": []}, {"line": 9, "pcs": ["bad"]}]
        self.assertIsNone(project_code_flow(raw, lines, visible=120))
        raw["pseudocode_line_map"] = [source, {"line": len(lines) + 1, "pcs": ["0x401"]}]
        sparse = project_code_flow(raw, lines, visible=120)
        target = next(row for row in sparse["blocks"] if row["start"] == "0x400")
        self.assertEqual(target["lines"], [])

    def test_late_verified_call_survives_per_block_bound(self):
        raw = fixture()
        lines = raw["pseudocode_text"].splitlines()
        for n in range(130, 138):
            lines[n - 1] = f"r{n} = rbx"
            raw["pseudocode_line_map"].append({"line": n, "pcs": ["0x400"]})
        data = project_code_flow(raw, lines, visible=120)
        self.assertLessEqual(len(canonical(data)), 3000)
        target = next(row for row in data["blocks"] if row["start"] == "0x400")
        self.assertTrue(target["truncated"])
        self.assertLessEqual(len(target["lines"]), 5)
        self.assertIn({"line": 141, "text": "runtime.morestack_noctxt()", "callee": "runtime.morestack_noctxt"},
                      target["lines"])

    def test_bounded_projection_preserves_block_entry_before_later_call(self):
        raw = fixture()
        lines = raw["pseudocode_text"].splitlines()
        lines[62] = "rax = runtime.some_call()"
        raw["pseudocode_line_map"].append({"line": 63, "pcs": ["0x214"]})
        raw["calls"].append({"pc": "0x214", "target_name": "runtime.some_call", "target_status": "resolved_name"})
        with patch("mcp_server.code_flow._MAX_BYTES", 1800):
            data = project_code_flow(raw, lines, visible=120)
        target = next(row for row in data["blocks"] if row["start"] == "0x210")
        self.assertEqual(target["lines"], [{"line": 62, "text": "local_190 := rdi"}])
        self.assertTrue(target["truncated"])

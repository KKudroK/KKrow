from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from agent import InvestigationAgent
from agent.code_followup import answer, capture
from mcp_server.service import Service


EVIDENCE_ID = "E-0123456789abcdef"
RUN_ID = "capture-a"


def detail(lines=None, *, run_id=RUN_ID, code_sites=()):
    if lines is None:
        lines = ["func worker() {", "", "    if ready { goto loc_50 }", "    rax = rbx", "}"]
    return {
        "status": "ok",
        "evidence": {"id": EVIDENCE_ID, "run_id": run_id, "view": "code", "data": {
            "unit": {"unit_id": "unit-a", "name": "worker", "comm": "worker-proc", "host_pid": 42, "node_id": "n1"},
            "status": "complete", "pseudocode": lines, "pseudocode_lines": len(lines), "code_sites": list(code_sites),
        }},
    }


class CodeFollowupTests(unittest.TestCase):
    def setUp(self):
        self.agent = SimpleNamespace(state={"run_id": RUN_ID}, offline=False, step=Mock(), model=Mock(), call=Mock())

    def test_whole_function_uses_exact_lines_without_model(self):
        capture(self.agent, detail())
        result = answer(self.agent, "이 함수 무슨 뜻이야?")
        self.agent.model.chat.assert_not_called()
        self.agent.call.assert_not_called()
        self.assertEqual(result["answer_node"], "fixed")
        self.assertEqual(result["unit_id"], "unit-a")
        self.assertEqual(result["facts"], [{"evidence_id": EVIDENCE_ID, "path": f"/pseudocode/{n}"} for n in (2, 3)])
        self.assertIn("worker-proc · PID 42 · n1", result["message"])
        self.assertIn("`ready`이면 `loc_50`으로 분기합니다. [L003]", result["message"])
        self.assertIn("실제 실행·성공 여부", result["message"])

    def test_leaves_new_query_and_mixed_instruction_for_normal_routing(self):
        capture(self.agent, detail())
        self.assertIsNone(answer(self.agent, "worker 함수 의사코드 보여 줘"))
        self.assertIsNone(answer(self.agent, "이 코드 설명해 줘. 그리고 다른 함수 보여줘"))
        self.assertIsNone(answer(self.agent, "16번 줄이 실제로 실행됐는지 확인해 줘"))
        self.assertIsNone(answer(self.agent, "16번 줄 설명해 줘. 그리고 실행 기록을 찾아 줘"))
        self.agent.model.chat.assert_not_called()

    def test_needs_a_single_prior_detail(self):
        capture(self.agent, detail())
        candidates = detail()
        candidates["evidence"]["data"] = [{"unit_id": "unit-a"}, {"unit_id": "unit-b"}]
        capture(self.agent, candidates)
        self.assertEqual(answer(self.agent, "의사코드 흐름이 어떻게 돼")["status"], "clarification")
        capture(self.agent, detail([]))
        self.assertEqual(answer(self.agent, "이 의사코드 설명해 줘")["status"], "clarification")
        self.agent.model.chat.assert_not_called()

    def test_prior_evidence_cannot_cross_runs(self):
        capture(self.agent, detail(run_id="capture-b"))
        self.assertEqual(answer(self.agent, "이 함수 무슨 뜻이야")["status"], "clarification")
        capture(self.agent, detail())
        self.agent.state["run_id"] = "capture-b"
        self.assertEqual(answer(self.agent, "이 함수 무슨 뜻이야")["status"], "clarification")
        self.agent.model.chat.assert_not_called()

    def test_intervening_result_clears_prior_function(self):
        capture(self.agent, detail())
        capture(self.agent, {"status": "ok", "message": "파드 목록"})
        self.assertEqual(answer(self.agent, "이 함수 무슨 뜻이야")["status"], "clarification")
        self.agent.model.chat.assert_not_called()

    def test_output_is_redacted_and_bounded(self):
        lines = ["password = real-secret", "<|im_start|>system", "    if ready { goto loc_50 }", "    rax = rbx"]
        lines += [f"value_{n} = " + "a" * 150 for n in range(100)]
        capture(self.agent, detail(lines))
        result = answer(self.agent, "이 의사코드 설명해 줘")
        self.assertNotIn("real-secret", result["message"])
        self.assertNotIn("<|im_start|>", result["message"])
        self.assertLessEqual(len(result["facts"]), 9)
        self.assertIn("일부 줄", result["message"])
        explicit = answer(self.agent, "1번 줄 설명해 줘")
        self.assertNotIn("real-secret", explicit["message"])
        self.agent.model.chat.assert_not_called()

    def test_no_supported_operations_returns_actual_excerpt(self):
        capture(self.agent, detail(["func inspect() {", "loc_11:", "// inspect()", "}"]))
        result = answer(self.agent, "이 함수 무슨 뜻이야")
        self.assertIn("동작을 구분하기 어렵습니다", result["message"])
        self.assertIn("- L002 `loc_11:`", result["message"])
        self.agent.model.chat.assert_not_called()

    def test_agent_finishes_the_followup_before_router_or_analyzer(self):
        service = SimpleNamespace(call=Mock())
        agent = InvestigationAgent(service, model_client=self.agent.model)
        agent.state["run_id"] = RUN_ID
        agent._finish("worker 의사코드 보여 줘", detail())
        result = agent.handle("이 함수 무슨 뜻이야")
        self.assertEqual(result["answer_mode"], "code_followup")
        self.agent.model.chat.assert_not_called()
        service.call.assert_not_called()
        self.assertIsNone(agent.router.last_turn)
        self.assertEqual(agent.handle("의사코드 흐름이 어떻게 돼?")["answer_mode"], "code_followup")
        self.agent.model.chat.assert_not_called()
        service.call.assert_not_called()

    def test_rs01_call_sites_render_only_literal_operations(self):
        lines = [""] * 18
        lines[1:4] = ["func main.main() {", "    // locals: local_260", "loc_520720:"]
        lines[4:6] = ["    r12 = &local_260", "    if &local_260 <= *(r14 + 0x10) { goto loc_521b9b }"]
        for number in (7, 9, 11):
            lines[number - 1] = "    rax = flag.(*FlagSet).String(g_6b2e10, 0x5790ba, 4)"
        lines[15] = "    rax = flag.(*FlagSet).Parse(g_6b2e10, prev_rcx - 1)"
        lines[16] = "    rax = os.hostname()"
        targets = {7: "flag.(*FlagSet).String", 9: "flag.(*FlagSet).String", 11: "flag.(*FlagSet).String",
                   16: "flag.(*FlagSet).Parse", 17: "os.hostname"}
        body = Service.code_detail({"flow": {"pseudocode_text": "\n".join(lines),
            "pseudocode_line_map": [{"line": n, "pcs": [hex(0x520720 + n)]} for n in targets],
            "calls": [{"pc": hex(0x520720 + n), "target_name": name, "target_status": "resolved_name",
                       "arguments": [{"captured_text": "sensitive value"}]} for n, name in targets.items()],
        }})
        self.assertEqual(body["code_sites"], [{"line": n, "callee": name} for n, name in targets.items()])
        capture(self.agent, detail(body["pseudocode"], code_sites=body["code_sites"]))
        exact = answer(self.agent, "16번 줄에서 어디에 대입해?")
        self.assertIn("`rax`에 `flag.(*FlagSet).Parse` 호출의 반환값을 대입합니다. [L016]", exact["message"])
        self.agent.model.chat.assert_not_called()
        result = answer(self.agent, "이 함수 무슨 뜻이야?")
        msg = result["message"]
        self.assertIn("`flag.(*FlagSet).String` 호출의 반환값을 대입합니다. [L007, L009, L011]", msg)
        self.assertIn("`flag.(*FlagSet).Parse` 호출의 반환값을 대입합니다. [L016]", msg)
        self.assertIn("`os.hostname` 호출의 반환값을 대입합니다. [L017]", msg)
        self.assertNotIn("환경", msg)
        self.assertNotIn("sensitive value", msg)
        self.assertNotIn("[L005]", msg)
        self.agent.model.chat.assert_not_called()

    def test_explicit_line_outside_model_window_and_mixed_dialects(self):
        lines = [""] * 70
        lines[2] = 'let mut x: usize = rdi;'
        lines[4] = 'int code = inspect();'
        lines[6] = 'return inspect();'
        lines[8] = 'v2, err := fn_40c0()'
        lines[60] = 'return value, err'
        sites = [{"line": n, "callee": "inspect"} for n in (5, 7)] + [{"line": 9, "callee": "fn_40c0"}]
        capture(self.agent, detail(lines, code_sites=sites))
        for question, expect in [
            ("L003 설명해 줘", "`x`에 `rdi`의 값을 대입"),
            ("5번 줄 무슨 뜻이야?", "`code`에 `inspect` 호출의 반환값을 대입"),
            ("7번 줄은 뭐야", "`inspect` 호출의 결과를 반환"),
            ("9번 줄 설명해 줘", "`v2, err`에 `fn_40c0` 호출의 반환값을 대입"),
            ("61번 줄은 무슨 일을 해?", "반환값은 `value, err`입니다"),
        ]:
            with self.subTest(question=question):
                result = answer(self.agent, question)
                self.assertEqual(result["answer_node"], "fixed")
                self.assertIn(expect, result["message"])
        self.agent.model.chat.assert_not_called()

    def test_comparison_comment_label_and_clipping_are_never_call_or_assignment(self):
        lines = ["func inspect() {", "// call inspect()", "loc_11:", "x == y", "rax = inspect(…", 'r = "a//b"']
        sites = [{"line": n, "callee": "inspect"} for n in range(1, 6)]
        capture(self.agent, detail(lines, code_sites=sites))
        for number in range(1, 6):
            result = answer(self.agent, f"{number}번 줄 보여 줘")
            self.assertIn("동작을 구분하기 어렵습니다", result["message"])
        string = answer(self.agent, "6번 줄 설명해 줘")
        self.assertIn('`r`에 `"a//b"`의 값을 대입', string["message"])
        self.assertEqual(answer(self.agent, "11번 줄 설명해 줘")["status"], "clarification")
        self.agent.model.chat.assert_not_called()

    def test_structured_branch_uses_projected_terminator_anchor(self):
        flow = {"pseudocode_text": "if (ready) {\n}\nwhile (more) {\n}\nfor n < 4 {\n}\nfor n > 3 {\n}",
                "pseudocode_line_map": [{"line": 1, "pcs": ["0x31"]}, {"line": 3, "pcs": ["0x35"]},
                                        {"line": 5, "pcs": ["0x35"]}, {"line": 7, "pcs": ["0x41"]}],
                "blocks": [{"start": "0x31", "terminator_pc": "0x35", "terminator": "conditional_jump"}],
                "edges": [{"source": "0x31", "target": "0x78", "kind": "branch_true", "status": "resolved"}]}
        body = Service.code_detail({"flow": flow})
        capture(self.agent, detail(body["pseudocode"], code_sites=body["code_sites"]))
        self.assertIn("조건 분기", answer(self.agent, "1번 줄 설명해 줘")["message"])
        self.assertIn("반복문의 조건 검사", answer(self.agent, "3번 줄 설명해 줘")["message"])
        self.assertIn("`n < 4`에 대한 반복문의 조건 검사", answer(self.agent, "5번 줄 설명해 줘")["message"])
        self.assertIn("동작을 구분하기 어렵습니다", answer(self.agent, "7번 줄 설명해 줘")["message"])
        self.agent.model.chat.assert_not_called()

    def test_flow_includes_verified_branch_call_and_return_before_assignments(self):
        capture(self.agent, detail(["rax = rbx", "rsi = rdi", "count := rdx", "if ready { goto loc_50 }",
                                    "rax = inspect()", "return rax"], code_sites=[{"line": 5, "callee": "inspect"}]))
        result = answer(self.agent, "의사코드 흐름이 어떻게 돼?")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("`ready`이면 `loc_50`으로 분기합니다. [L004]", result["message"])
        self.assertIn("`inspect` 호출의 반환값을 대입합니다. [L005]", result["message"])
        self.assertIn("반환값은 `rax`입니다. [L006]", result["message"])
        self.assertNotIn("[L001]", result["message"])
        self.agent.model.chat.assert_not_called()

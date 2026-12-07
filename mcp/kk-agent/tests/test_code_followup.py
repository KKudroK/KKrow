import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from agent import InvestigationAgent
from agent.code_followup import answer, answer_routed, capture
from agent.memo import build
from mcp_server.service import Service


EVIDENCE_ID = "E-0123456789abcdef"
RUN_ID = "capture-a"
EXPLAIN_ROUTE = json.dumps({"route": "query", "action": "explain_code"})


def code_plan(request, *, name=None, need="show"):
    screen = {"view": "code"} if name is None else {"view": "code", "query": name}
    return {"need": need, "screens": [screen], **({"code_request": request} if request is not None else {})}


def code_route(plan):
    return json.dumps({"route": "query", "action": "explain_code", "plan": plan})


def detail(lines=None, *, run_id=RUN_ID, code_sites=(), code_flow=None):
    if lines is None:
        lines = ["func worker() {", "", "    if ready { goto loc_50 }", "    rax = rbx", "}"]
    return {
        "status": "ok",
        "evidence": {"id": EVIDENCE_ID, "run_id": run_id, "view": "code", "data": {
            "unit": {"unit_id": "unit-a", "name": "worker", "comm": "worker-proc", "host_pid": 42, "node_id": "n1"},
            "status": "complete", "pseudocode": lines, "pseudocode_lines": len(lines), "code_sites": list(code_sites),
            **({"code_flow": code_flow} if code_flow is not None else {}),
        }},
    }


class CodeFollowupTests(unittest.TestCase):
    def setUp(self):
        self.agent = SimpleNamespace(state={"run_id": RUN_ID}, offline=False, step=Mock(), model=Mock(), call=Mock())

    def online_agent(self, evidence):
        config = SimpleNamespace(model=SimpleNamespace(confidence_threshold=0.6, model_answer=False))
        service = SimpleNamespace(call=Mock(), config=config)
        agent = InvestigationAgent(service, model_client=self.agent.model)
        agent.state.update(run_id=RUN_ID, catalog={"cases": [], "runs": [], "pods": {}})
        agent._finish("worker 의사코드 보여 줘", evidence)
        return agent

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

    def test_what_kind_of_function_hands_the_model_calls_and_strings(self):
        data = detail(["func main() {", "    flag.Parse()", "    conn = net.DialTimeout(addr)", "}"])
        data["evidence"]["data"].update(
            calls=[{"name": "runtime.mapassign_faststr", "count": 20}, {"name": "net.DialTimeout", "count": 1},
                   {"name": "flag.(*FlagSet).String", "count": 3}],
            literals=["198.51.100.77:3333", "JSON-RPC pool address"], callers=["runtime.main"])
        capture(self.agent, data)
        result = answer(self.agent, "이거 무슨 함수야?")
        self.assertEqual(result["code_question"], "purpose")
        self.assertIn("호출하는 함수: flag.(*FlagSet).String ×3, net.DialTimeout, runtime.mapassign_faststr ×20",
                      result["message"])
        self.assertIn('문자열: "198.51.100.77:3333" · "JSON-RPC pool address"', result["message"])
        self.assertIn("이 함수를 부르는 곳: runtime.main", result["message"])
        self.assertIn("L003 `conn = net.DialTimeout(addr)`", result["message"])
        self.assertNotIn("대입합니다", result["message"])
        self.agent.model.chat.assert_not_called()
        for question in ("이 함수 뭐 하는 함수야?", "이거 뭐야", "이 함수 역할이 뭐야?", "그 함수 용도 알려 줘"):
            self.assertEqual(answer(self.agent, question).get("code_question"), "purpose", question)
        self.assertEqual(answer_routed(self.agent, {"kind": "purpose"})["code_question"], "purpose")
        for request in ({"kind": "operations", "facets": ["call"]}, {"kind": "operations", "line": 3},
                        {"kind": "operations"}):
            self.assertIsNone(answer_routed(self.agent, request).get("code_question"), request)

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

    def test_router_uses_displayed_function_for_compound_explanation(self):
        agent = self.online_agent(detail(["p = &local", "v = *(local + 8)", "result = inspect(v)"],
                                         code_sites=[{"line": 3, "callee": "inspect"}]))
        question = "방금 보여 준 함수는 어떤 값을 읽고, 어떤 변수에 넣고, 어떤 함수를 호출해? 확인한 코드 줄도 알려 줘."
        self.assertIsNone(answer(agent, question))
        self.agent.model.chat.side_effect = [EXPLAIN_ROUTE, json.dumps(code_plan(
            {"kind": "operations", "facets": ["read", "assignment", "call"]}, need="explain"))]
        with patch("agent.query_answer.respond", side_effect=lambda agent, plan, result: result) as respond:
            result = agent.handle(question)
        respond.assert_called_once()
        self.assertEqual(result["answer_mode"], "code_followup")
        self.assertEqual(agent.state["memo"]["last"]["action"], "explain_code")
        router_call, picker_call = [call.args[0] for call in self.agent.model.chat.call_args_list]
        prompt = router_call[-1]["content"]
        self.assertIn(f"[직전 의사코드] worker · PID 42 · n1 [{EVIDENCE_ID}]", prompt)
        self.assertNotIn("v = *(local + 8)", prompt)
        self.assertEqual(picker_call[:-1], [*router_call, {"role": "assistant", "content": EXPLAIN_ROUTE}])
        self.assertTrue(picker_call[-1]["content"].startswith("[도구 고르기]"))

        self.assertIn("읽는 값 · `*(local + 8)`의 값을 읽습니다. [L002]", result["message"])
        self.assertIn("대입 · `v`에 `*(local + 8)`의 값을 대입합니다. [L002]", result["message"])
        self.assertIn("함수 호출 · `result`에 `inspect` 호출의 반환값을 대입합니다. [L003]", result["message"])
        self.assertNotIn("읽는 값 · `&local`", result["message"])
        self.assertEqual({x["path"] for x in result["facts"]}, {"/pseudocode/0", "/pseudocode/1", "/pseudocode/2"})
        self.assertEqual(self.agent.model.chat.call_count, 2)
        agent.service.call.assert_not_called()
        self.assertIn("[직전 의사코드] worker", build(agent.state))

    def test_routed_explanation_checks_line_target_and_run(self):
        capture(self.agent, detail(["ptr = &local", "mul = rax * (rbx)"]))
        result = answer_routed(self.agent, {"kind": "operations", "line": 2, "facets": ["read"]})
        self.assertIn("읽는 값 · 표시 범위에서 확인할 수 없습니다.", result["message"])
        self.assertEqual(answer_routed(self.agent, {"kind": "operations", "line": 3})["status"], "clarification")
        self.assertEqual(answer_routed(self.agent, {"kind": "operations"}, target={"pid": 43})["status"], "clarification")
        self.assertEqual(answer_routed(self.agent, {"kind": "operations"}, target={"name": "other"})["status"], "clarification")
        self.agent.state["run_id"] = "capture-b"
        self.assertNotIn("[직전 의사코드]", build(self.agent.state))
        self.assertEqual(answer_routed(self.agent, {"kind": "operations"})["status"], "clarification")
        self.agent.model.chat.assert_not_called()
        self.agent.call.assert_not_called()

    def test_mismatched_result_cannot_become_a_code_anchor(self):
        capture(self.agent, detail())
        self.assertIn("[직전 의사코드]", build(self.agent.state))
        capture(self.agent, {**detail(), "answer_state": "mismatch"})
        self.assertNotIn("[직전 의사코드]", build(self.agent.state))
        self.assertEqual(answer_routed(self.agent, {"kind": "operations"})["status"], "clarification")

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

    def test_agent_resolves_explicit_followups_after_two_model_calls_without_analyzer(self):
        agent = self.online_agent(detail())
        for question, kind in (("이 함수 무슨 뜻이야", "operations"), ("의사코드 흐름이 어떻게 돼?", "flow")):
            with self.subTest(question=question):
                self.agent.model.chat.reset_mock()
                self.agent.model.chat.side_effect = [EXPLAIN_ROUTE, json.dumps(code_plan({"kind": kind}))]
                self.assertEqual(agent.handle(question)["answer_mode"], "code_followup")
                self.assertEqual(self.agent.model.chat.call_count, 2)
                self.assertEqual(agent.router.last_turn["question"], question)
        agent.service.call.assert_not_called()

    def test_direct_router_plan_limits_explanation_and_excerpt_to_the_selected_line(self):
        agent = self.online_agent(detail(["first_value = start", "selected_value = middle", "third_value = end"]))
        for question, request in (
            ("이 함수의 2번 줄", {"kind": "operations", "line": 2, "facets": ["assignment"]}),
            ("맨 앞 초기화 다음 행에 쓰인 내용을 그대로 옮겨 줄래?", {"kind": "excerpt", "line": 2}),
        ):
            with self.subTest(question=question):
                self.assertIsNone(answer(agent, question))
                self.agent.model.chat.reset_mock()
                self.agent.model.chat.side_effect = [code_route(code_plan(request, name="worker"))]
                with patch("agent.query_answer.respond", side_effect=lambda agent, plan, result: result) as respond:
                    result = agent.handle(question)
                respond.assert_called_once()
                self.assertEqual(respond.call_args.args[1]["code_request"]["line"], 2)
                self.assertEqual(result["status"], "ok")
                self.assertEqual(result["answer_mode"], "code_followup")
                self.assertEqual(result["facts"], [{"evidence_id": EVIDENCE_ID, "path": "/pseudocode/1"}])
                self.assertIn("L002", result["message"])
                self.assertIn("selected_value", result["message"])
                self.assertNotIn("first_value", result["message"])
                self.assertNotIn("third_value", result["message"])
                self.agent.model.chat.assert_called_once()
                self.assertIn('"code_request"', json.dumps(self.agent.model.chat.call_args.args[1]))
                agent.service.call.assert_not_called()

    def test_missing_invalid_or_out_of_range_router_requests_do_not_explain_the_whole_function(self):
        for request in (None, {}, {"kind": "operations", "line": "2"}, {"kind": "operations", "line": 0},
                        {"kind": "excerpt"}, {"kind": "purpose", "line": 2}, {"kind": "operations", "facets": ["execute"]},
                        {"kind": "operations", "line": 99}):
            with self.subTest(request=request):
                agent = self.online_agent(detail(["first_value = start", "selected_value = middle", "third_value = end"]))
                self.agent.model.chat.reset_mock()
                self.agent.model.chat.side_effect = [code_route(code_plan(request))]
                result = agent.handle("이 함수의 2번 줄")
                self.assertEqual(result["status"], "clarification")
                self.assertFalse(result.get("facts"))
                self.assertNotIn("first_value", result["message"])
                self.assertNotIn("selected_value", result["message"])
                self.assertNotIn("third_value", result["message"])
                self.assertIn("[직전 의사코드] worker", build(agent.state))
                self.agent.model.chat.assert_called_once()
                agent.service.call.assert_not_called()

    def test_router_clarification_keeps_the_function_for_the_next_question(self):
        agent = self.online_agent(detail(["first_value = start", "selected_value = middle"]))
        self.agent.model.chat.side_effect = [
            json.dumps({"route": "query", "action": "explain_code", "ask_back": "의사코드의 어느 줄인가요?"}),
            code_route(code_plan({"kind": "operations", "line": 2})),
        ]
        with patch("agent.query_answer.respond", side_effect=lambda agent, plan, result: result):
            self.assertEqual(agent.handle("그 줄을 설명해 줘")["status"], "clarification")
            self.assertIn("[직전 의사코드] worker", build(agent.state))
            result = agent.handle("두 번째 줄")
        self.assertEqual(result["facts"], [{"evidence_id": EVIDENCE_ID, "path": "/pseudocode/1"}])
        self.assertEqual(self.agent.model.chat.call_count, 2)
        agent.service.call.assert_not_called()

    def test_named_function_and_pid_from_router_cannot_be_explained_from_another_capture(self):
        for name, pid in (("other", 42), ("worker", 43)):
            with self.subTest(name=name, pid=pid):
                agent = self.online_agent(detail(["first_value = start", "selected_value = middle"]))
                self.agent.model.chat.reset_mock()
                self.agent.model.chat.side_effect = [code_route(code_plan({"kind": "operations", "line": 2, "pid": pid},
                                                                          name=name))]
                result = agent.handle("지정한 함수의 둘째 행은 어떻게 동작하는지 알려 줘")
                self.assertEqual(result["status"], "clarification")
                self.assertFalse(result.get("facts"))
                self.assertNotIn("selected_value", result["message"])
                self.agent.model.chat.assert_called_once()
                agent.service.call.assert_not_called()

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

    @staticmethod
    def branch(line, source, true, false, condition="ready"):
        return {"line": line, "condition": condition, "source": source, "pc": source,
                "true": {"target": true, "status": "resolved"}, "false": {"target": false, "status": "resolved"}}

    @staticmethod
    def block(start, terminator, lines=(), next_block=None):
        return {"start": start, "end": hex(int(start, 16) + 1), "terminator": terminator, "lines": list(lines),
                "next": {"kind": terminator, "target": next_block, "status": "resolved"} if next_block else None}

    def test_explicit_and_generic_flow_walk_both_arms_and_stop_at_a_loop_or_next_branch(self):
        flow = {"branches": [self.branch(6, "0x10", "0x20", "0x30"), self.branch(13, "0x30", "0x40", "0x50")],
                "blocks": [self.block("0x20", "jump", [{"line": 681, "text": "runtime.morestack_noctxt()",
                                                          "callee": "runtime.morestack_noctxt"}], "0x10"),
                           self.block("0x30", "conditional_jump", [{"line": 7, "text": "rax = flag.(*FlagSet).String()",
                                                                     "callee": "flag.(*FlagSet).String"}])]}
        result = detail(code_flow=flow)
        capture(self.agent, result)
        for question in ("L006 참·거짓 경로 보여 줘", "6번 줄 분기 흐름 알려 줘", "의사코드 흐름이 어떻게 돼?"):
            with self.subTest(question=question):
                value = answer(self.agent, question)
                message = value["message"]
                for phrase in ("- 참일 때", "- 거짓일 때", "L681 `runtime.morestack_noctxt` 호출", "`0x10` 블록으로 되돌아",
                               "L007 `rax`에 `flag.(*FlagSet).String`", "다음 조건 분기 L013"):
                    self.assertIn(phrase, message)
                data = result["evidence"]["data"]
                paths = [fact["path"] for fact in value["facts"]]
                for fact in value["facts"]:
                    self.assertEqual(fact["evidence_id"], EVIDENCE_ID)
                    cited = data
                    for part in fact["path"].split("/")[1:]:
                        cited = cited[int(part)] if isinstance(cited, list) else cited[part]
                self.assertIn("/code_flow/branches/0/true/target", paths)
                self.assertIn("/code_flow/branches/0/false/target", paths)
                self.assertIn("/code_flow/blocks/0/lines/0/text", paths)
                self.assertIn("/code_flow/blocks/0/next/target", paths)
        self.agent.model.chat.assert_not_called()
        self.agent.call.assert_not_called()

    def test_flow_separates_native_fallthrough_from_call_and_stops_at_verified_join(self):
        flow = {"branches": [self.branch(13, "0x10", "0x20", "0x30")],
                "blocks": [self.block("0x20", "fallthrough", [{"line": 679, "text": "runtime.panicBounds()",
                                                                 "callee": "runtime.panicBounds"}], "0x21"),
                           self.block("0x21", "jump", [{"line": 681, "text": "saved = rax"}], "0x40"),
                           self.block("0x30", "jump", [{"line": 16, "text": "rax = flag.(*FlagSet).Parse()",
                                                          "callee": "flag.(*FlagSet).Parse"}], "0x40"),
                           self.block("0x40", "return", [{"line": 25, "text": "return secret_state"}])]}
        capture(self.agent, detail(code_flow=flow))
        value = answer(self.agent, "L013 참·거짓 경로 보여 줘")
        text = value["message"]
        self.assertIn("L679 `runtime.panicBounds` 호출", text)
        self.assertIn("CFG `fallthrough`", text)
        self.assertEqual(text.count("두 경로가 닿는 `0x40`"), 2)
        self.assertNotIn("L025", text)
        self.assertNotIn("secret_state", text)
        self.assertIn("/code_flow/blocks/0/next/kind", [fact["path"] for fact in value["facts"]])
        self.agent.call.assert_not_called()

    def test_flow_shows_unavailable_body_and_does_not_guess_the_other_arm(self):
        branch = self.branch(61, "0x10", "0x20", "0x30")
        branch["false"]["status"] = "unresolved"
        capture(self.agent, detail(code_flow={"branches": [branch], "blocks": [], "truncated": True}))
        value = answer(self.agent, "L061 참·거짓 경로 보여 줘")
        self.assertIn("`0x20`의 블록 본문은 보관한 근거에 없습니다", value["message"])
        self.assertIn("기록된 대상 `0x30`", value["message"])
        self.assertIn("연결을 확인할 수 없습니다", value["message"])
        self.assertIn("일부 블록이나 구문", value["message"])
        self.assertNotIn("반환으로 끝나는", value["message"])
        self.agent.model.chat.assert_not_called()
        self.agent.call.assert_not_called()

import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from agent import InvestigationAgent
from agent.code_followup import answer, capture
from agent.router import ModelError


EVIDENCE_ID = "E-0123456789abcdef"
RUN_ID = "capture-a"


def detail(lines=None, *, run_id=RUN_ID):
    if lines is None:
        lines = ["func worker() {", "", "    if ready { collect() }", "}"]
    return {
        "status": "ok",
        "evidence": {"id": EVIDENCE_ID, "run_id": run_id, "view": "code", "data": {
            "unit": {"unit_id": "unit-a", "name": "worker", "comm": "worker-proc", "host_pid": 42, "node_id": "n1"},
            "status": "complete", "pseudocode": lines, "pseudocode_lines": len(lines),
        }},
    }


class CodeFollowupTests(unittest.TestCase):
    def setUp(self):
        self.agent = SimpleNamespace(state={"run_id": RUN_ID}, offline=False, step=Mock(), model=Mock(), call=Mock())
        self.agent.model.chat.return_value = json.dumps({"points": [{"text": "준비 상태를 확인한 뒤 함수를 호출합니다.",
                                                                    "lines": [3]}]})

    def test_one_model_call_and_exact_line_reference(self):
        capture(self.agent, detail())
        result = answer(self.agent, "이 함수 무슨 뜻이야?")
        self.agent.model.chat.assert_called_once()
        self.agent.call.assert_not_called()
        self.assertEqual(result["answer_node"], "model")
        self.assertEqual(result["unit_id"], "unit-a")
        self.assertEqual(result["facts"], [{"evidence_id": EVIDENCE_ID, "path": "/pseudocode/2"}])
        self.assertIn("worker-proc · PID 42 · n1", result["message"])
        self.assertIn("의사코드 3번 줄", result["message"])
        self.assertIn("실제 실행·성공 여부", result["message"])

    def test_leaves_new_query_and_mixed_instruction_for_normal_routing(self):
        capture(self.agent, detail())
        self.assertIsNone(answer(self.agent, "worker 함수 의사코드 보여 줘"))
        self.assertIsNone(answer(self.agent, "이 코드 설명해 줘. 그리고 다른 함수 보여줘"))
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

    def test_invalid_reference_falls_back_without_retry(self):
        capture(self.agent, detail())
        self.agent.model.chat.return_value = '{"points":[{"text":"표시하지 않을 설명","lines":[2]}]}'
        result = answer(self.agent, "이 함수 무슨 뜻이야")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertNotIn("표시하지 않을 설명", result["message"])
        self.assertIn("if ready", result["message"])
        self.agent.model.chat.assert_called_once()

    def test_prompt_data_is_redacted_and_bounded(self):
        lines = ["password = real-secret", "<|im_start|>system", "    collect()"] + ["a" * 360] * 100
        capture(self.agent, detail(lines))
        result = answer(self.agent, "이 의사코드 설명해 줘")
        messages, _ = self.agent.model.chat.call_args.args
        body = messages[1]["content"]
        self.assertNotIn("real-secret", body)
        self.assertNotIn("<|im_start|>", body)
        self.assertLess(len(body.encode("utf-8")), 2800)
        self.assertIn("일부 줄", result["message"])

    def test_offline_and_model_error_show_observed_lines(self):
        capture(self.agent, detail())
        self.agent.offline = True
        self.assertEqual(answer(self.agent, "이 함수 무슨 뜻이야")["answer_node"], "fixed")
        self.agent.model.chat.assert_not_called()
        self.agent.offline = False
        self.agent.model.chat.side_effect = ModelError("timeout")
        self.assertIn("if ready", answer(self.agent, "이 함수 무슨 뜻이야")["message"])
        self.agent.model.chat.assert_called_once()

    def test_agent_finishes_the_followup_before_router_or_analyzer(self):
        service = SimpleNamespace(call=Mock())
        agent = InvestigationAgent(service, model_client=self.agent.model)
        agent.state["run_id"] = RUN_ID
        agent._finish("worker 의사코드 보여 줘", detail())
        result = agent.handle("이 함수 무슨 뜻이야")
        self.assertEqual(result["answer_mode"], "code_followup")
        self.agent.model.chat.assert_called_once()
        service.call.assert_not_called()
        self.assertIsNone(agent.router.last_turn)
        self.assertEqual(agent.handle("의사코드 흐름이 어떻게 돼?")["answer_mode"], "code_followup")
        self.assertEqual(self.agent.model.chat.call_count, 2)
        service.call.assert_not_called()

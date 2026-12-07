import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from agent.answer import AnswerNode
from agent.query_answer import respond_checked


EVIDENCE_ID = "E-0123456789abcdef"


class GroundedExplanationTests(unittest.TestCase):
    def setUp(self):
        self.agent = SimpleNamespace(
            model=Mock(), step=Mock(),
            state={"run_id": "run-a", "question": "이 연결에서 뭐가 확인됐어?", "evidence": [{"id": EVIDENCE_ID}]},
        )
        self.agent.answer = AnswerNode(self.agent)
        self.result = {
            "status": "ok",
            "evidence": {
                "id": EVIDENCE_ID, "run_id": "run-a", "view": "sessions",
                "selector": {"limit": 10}, "digest": {"total": 200, "partial": True, "known_total": True},
                "data": [{"remote_endpoint": "10.24.3.21:8080", "protocol": "http",
                          "endpoint_scopes": {"remote_endpoint": "private"}, "direction": "outbound"}],
            },
        }

    def test_model_explanation_is_published_after_exact_sources_are_checked(self):
        sentence = "복원된 요청은 사설 주소를 향한 HTTP 기록으로 관측됐습니다."
        self.agent.model.chat.side_effect = [
            json.dumps({"claims": ["C1"], "explanation": sentence}), '{"supported":true}',
        ]
        checked = respond_checked(self.agent, {"intent": "incident_assessment"}, self.result)
        self.assertIn(sentence + f" [{EVIDENCE_ID}]", checked["checked_lead"])
        second = self.agent.model.chat.call_args_list[1].args[0]
        review = json.loads(second[-1]["content"])
        self.assertEqual(review["proposed"], sentence)
        self.assertTrue(review["coverage"][0]["sampled"])
        self.assertFalse(review["coverage"][0]["conditional"])
        self.assertIn("사설 IP", review["selected"][0]["observation"])

    def test_narrative_that_misclassifies_the_endpoint_is_replaced_by_observations(self):
        sentence = "이 요청은 외부 API로의 통신을 보여 줍니다."
        self.agent.model.chat.side_effect = [
            json.dumps({"claims": ["C1"], "explanation": sentence}), '{"supported":false}',
        ]
        checked = respond_checked(self.agent, {"intent": "incident_assessment"}, self.result)
        self.assertNotIn(sentence, checked["checked_lead"])
        self.assertIn("사설 IP", checked["checked_lead"])
        self.assertEqual(self.agent.model.chat.call_count, 2)

    def test_process_identity_alone_never_triggers_free_text_role_explanation(self):
        self.result["evidence"].update(view="processes", data=[{"comm": "telemetry", "host_pid": 41}])
        sentence = "telemetry가 서버의 성능을 모니터링합니다."
        self.agent.model.chat.side_effect = [json.dumps({"claims": ["C1"], "explanation": sentence})]
        checked = respond_checked(self.agent, {"intent": "process_purpose"}, self.result)
        self.assertNotIn(sentence, checked["checked_lead"])
        self.assertIn("어떤 작업을 수행했는지는 판단할 수 없습니다", checked["checked_lead"])
        self.agent.model.chat.assert_called_once()


if __name__ == "__main__":
    unittest.main()

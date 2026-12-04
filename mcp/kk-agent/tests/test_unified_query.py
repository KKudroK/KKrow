import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent import InvestigationAgent
from agent.cells.query import _read_follow_up
from tests.test_memory_lookup import observed


class UnifiedQueryTests(unittest.TestCase):
    def setUp(self):
        model_config = SimpleNamespace(confidence_threshold=0.6, name="test")
        self.service = SimpleNamespace(config=SimpleNamespace(model=model_config), call=Mock())
        self.model = Mock()
        self.agent = InvestigationAgent(self.service, model_client=self.model)
        self.agent.handle("/use collection-east")
        self.agent.state["catalog"].update(cases=[], runs=[])
        self.service.call.reset_mock()
        self.service.call.side_effect = lambda name, args: observed(args, [])

    @staticmethod
    def routing(plan):
        return json.dumps({"understood": "", "scope": "project", "route": "query", "action": None,
                           "refs": [], "mentions": {}, "ask_back": None, "plan": plan})

    def test_display_reads_first_plan_without_picker_or_answer_model(self):
        self.model.chat.side_effect = [self.routing({"need": "show", "screens": [{"view": "pods"}]})]

        result = self.agent.handle("파드 목록 보여 줘")

        self.assertEqual(result["status"], "ok")
        self.model.chat.assert_called_once()
        self.service.call.assert_called_once_with("get_result", {"run_id": "collection-east", "view": "pods",
                                                               "limit": 10, "offset": 0})

    def test_deferred_plan_uses_scope_aware_picker(self):
        self.model.chat.side_effect = [self.routing(None),
                                       json.dumps({"need": "show", "screens": [{"view": "drift"}]})]

        result = self.agent.handle("변조 흔적 보여 줘")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.model.chat.call_count, 2)
        self.assertIn("[현재 선택] run=collection-east", self.model.chat.call_args.args[0][-1]["content"])

    def test_deleted_file_intent_adds_required_unlinked_option(self):
        self.model.chat.side_effect = [self.routing({"need": "show", "screens": [{"view": "files"}],
                                                     "intent": "deleted_files"})]

        result = self.agent.handle("이미 지운 파일을 보여 줘")

        self.assertEqual(result["status"], "ok")
        self.model.chat.assert_called_once()
        args = self.service.call.call_args.args[1]
        self.assertEqual((args["view"], args["option"]), ("files", ["unlinked"]))

    def test_planned_transfer_reads_connection_http_and_send_separately(self):
        # 12-03: the router's intent decides; no sentence rule upgrades a sessions-only plan.
        self.model.chat.side_effect = [self.routing({"need": "explain", "screens": [{"view": "sessions"}],
                                                     "intent": "network_delivery"})]

        with patch("agent.query_answer.respond", side_effect=lambda agent, plan, result, **kw: result) as respond:
            result = self.agent.handle("192.0.2.71로 전송한 기록 보여 줘")

        self.assertEqual(result["status"], "ok")
        # 12-04 EC2: the claim-by-claim explanation of the four checks took 140 s and was
        # dropped; the app's findings answer, so the model explanation is not called.
        respond.assert_not_called()
        reads = [call.args[1]["view"] for call in self.service.call.call_args_list if call.args[0] == "find_rows"]
        self.assertEqual(reads, ["sockets", "conntrack", "sessions", "activities"])

    def test_follow_up_uses_same_run_and_exact_scoped_process(self):
        self.agent.state["focus"]["pod"] = "uid-api"
        request = {"view": "sessions", "where": {"host_pid": 781, "node_id": "worker-east"}}

        result = _read_follow_up(self.agent, "collection-east", request)

        self.assertEqual(result["status"], "ok")
        self.service.call.assert_called_once_with(
            "find_rows", {"run_id": "collection-east", "view": "sessions", "limit": 10,
                          "pod": "uid-api", "where": {"host_pid": 781, "node_id": {"op": "eq", "value": "worker-east"}}})

    def test_follow_up_rejects_changed_run_and_view_that_drops_pod_scope(self):
        self.agent.state["focus"]["pod"] = "uid-api"
        request = {"view": "nodes", "where": {"node_id": "worker-east"}}

        self.assertEqual(_read_follow_up(self.agent, "collection-west", request)["status"], "unverified")
        self.assertEqual(_read_follow_up(self.agent, "collection-east", request)["status"], "unverified")
        self.service.call.assert_not_called()

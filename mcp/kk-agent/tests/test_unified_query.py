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

    def test_inventory_does_not_resolve_a_process_for_a_pod_roster(self):
        self.model.chat.return_value = self.routing(
            {"need": "show", "target": {"from": "current"}, "screens": [{"view": "pods"}]})

        result = self.agent.handle("전체 파드 목록 보여 줘")

        self.assertEqual(result["status"], "ok")
        self.service.call.assert_called_once_with("get_result", {"run_id": "collection-east", "view": "pods",
                                                               "limit": 10, "offset": 0})

    def test_typed_roster_passes_only_the_selected_scope(self):
        for kind, name, selectors in (
            ("node", "worker-east", {"node": "worker-east"}),
            ("namespace", "staging", {"query": "staging"}),
            ("pod", "staging/api-v2", {"pod": "staging/api-v2"}),
        ):
            with self.subTest(kind=kind):
                decision = json.loads(self.routing({"need": "show", "screens": [
                    {"view": "pods", "k8s_scope": {"kind": kind, "value": name}},
                ]}))
                decision["mentions"]["pod"] = name  # must not trigger the legacy Pod choice
                self.model.chat.return_value = json.dumps(decision)
                self.service.call.reset_mock()

                self.assertEqual(self.agent.handle(f"{name} 파드 목록 보여 줘")["status"], "ok")

                self.service.call.assert_called_once_with("get_result", {
                    "run_id": "collection-east", "view": "pods", "limit": 10, "offset": 0, **selectors,
                })

    def test_kubernetes_namespace_group_uses_the_pod_catalog(self):
        self.agent.state["focus"]["pod"] = "unrelated-pod"
        self.model.chat.return_value = self.routing(
            {"need": "show", "screens": [{"view": "pods", "group_by": "namespace", "query": "/"}]})

        self.assertEqual(self.agent.handle("네임스페이스 뭐 있는데?")["status"], "ok")

        self.model.chat.assert_called_once()
        self.service.call.assert_called_once_with("get_result", {
            "run_id": "collection-east", "view": "pods", "limit": 10, "offset": 0, "option": ["group_namespace"],
        })

    def test_node_scope_from_another_question_does_not_broaden(self):
        self.model.chat.return_value = self.routing({"need": "show", "screens": [
            {"view": "pods", "k8s_scope": {"kind": "node", "value": "worker-east"}},
        ]})

        self.assertEqual(self.agent.handle("worker-west 파드 목록 보여 줘")["status"], "clarification")
        self.service.call.assert_not_called()

    def test_exact_roster_node_beats_partial_pod_names(self):
        self.model.chat.return_value = self.routing({"need": "show", "screens": [
            {"view": "pods", "k8s_scope": {"kind": "pod", "value": "worker-east"}},
        ]})

        def read(name, args):
            if name == "list_pods":
                return {"truncated": False, "pods": [
                    {"uid": "pod-a", "label": "system/monitor-worker-east", "node": "worker-east"},
                    {"uid": "pod-b", "label": "system/scheduler-worker-east", "node": "worker-east"},
                ]}
            return observed(args, [])

        self.service.call.side_effect = read

        self.assertEqual(self.agent.handle("worker-east 쪽 파드 목록 보여 줘")["status"], "ok")

        self.assertEqual([call.args[0] for call in self.service.call.call_args_list], ["list_pods", "get_result"])
        self.assertEqual(self.service.call.call_args.args[1]["node"], "worker-east")
        self.assertNotIn("pod", self.service.call.call_args.args[1])

    def test_inventory_status_checks_the_same_run_without_answer_model(self):
        self.model.chat.return_value = self.routing(
            {"need": "show", "screens": [], "intent": "indicator_status"})
        self.service.call.side_effect = lambda name, args: observed(
            args, [], matched=0 if args.get("option") else 8)

        result = self.agent.handle("지표 조회는 됐어?")

        self.assertEqual(result["indicator_status"], {"observed": 8, "with_reputation": 0, "distinct": False})
        self.model.chat.assert_called_once()
        observed_args, reputation_args = [call.args[1] for call in self.service.call.call_args_list]
        self.assertEqual(reputation_args, {**observed_args, "option": ["with_reputation"]})

    def test_incomplete_inventory_plan_can_be_selected_once_again(self):
        self.model.chat.side_effect = [
            self.routing({"need": "explain", "screens": []}),
            json.dumps({"need": "show", "target": {"from": "none"}, "screens": [], "intent": "indicator_status"}),
        ]

        result = self.agent.handle("지표 조회는 됐어?")

        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.model.chat.call_count, 2)
        self.assertEqual([call.args[1]["view"] for call in self.service.call.call_args_list],
                         ["indicators", "indicators"])

    def test_run_indicator_count_includes_saved_reputation_coverage(self):
        self.model.chat.return_value = self.routing(
            {"need": "show", "ask": "count", "screens": [{"view": "indicators"}]})
        self.service.call.side_effect = lambda name, args: observed(
            args, [], matched=3 if args.get("option") else 8)

        result = self.agent.handle("지표는 몇 건이야?")

        self.assertEqual(result["indicator_status"], {"observed": 8, "with_reputation": 3, "distinct": False})
        self.model.chat.assert_called_once()

    def test_reputation_list_ranks_values_and_reports_unranked_coverage(self):
        self.model.chat.return_value = self.routing({"need": "show", "screens": [{
            "view": "indicators", "kind": "ip", "scope": "public", "scope_text": "공인 IP",
            "option": ["with_reputation"],
        }]})
        self.service.call.side_effect = lambda name, args: observed(
            args, [], matched=0 if "with_reputation" in args.get("option", ()) else 4)

        result = self.agent.handle("공인 IP 위험도 높은 순서대로 보여줘")

        ranked, observations = [call.args[1] for call in self.service.call.call_args_list]
        self.assertEqual(ranked, {**observations, "option": ["with_reputation", "distinct"]})
        self.assertIn("공인 IP 지표 4개", result["answer_lead"])
        self.assertTrue(result["message"].startswith(result["answer_lead"]))
        self.model.chat.assert_called_once()

    def test_unknown_pod_option_cannot_display_unfiltered_pods(self):
        self.model.chat.side_effect = [
            self.routing({"need": "show", "screens": [{"view": "pods", "option": ["filters"]}]}),
            json.dumps({"need": "show", "target": {"from": "none"}, "intent": "none",
                        "screens": [{"view": "pods", "group_by": "namespace"}]}),
        ]

        self.assertEqual(self.agent.handle("네임스페이스 목록 보여 줘")["status"], "ok")

        self.assertEqual(self.model.chat.call_count, 2)
        self.service.call.assert_called_once_with("get_result", {
            "run_id": "collection-east", "view": "pods", "limit": 10, "offset": 0, "option": ["group_namespace"],
        })

    def test_roster_resolves_real_name_when_model_supplies_a_process_target(self):
        rows = [{"uid": "pod-current", "label": "system/control-plane", "node": "worker-east"},
                {"uid": "pod-earlier", "label": "system/control-plane", "node": "worker-east"}]
        self.service.call.side_effect = lambda name, args: (
            {"pods": rows, "truncated": False} if name == "list_pods" else observed(args, []))
        for name, selector, target in (
            ("worker-east", "node", {"from": "question", "pid": 42}),
            ("system/control-plane", "pod", {"from": "question", "name": "system/control-plane"}),
        ):
            with self.subTest(name=name):
                self.model.chat.return_value = self.routing(
                    {"need": "show", "target": target, "screens": [{"view": "pods"}]})
                self.service.call.reset_mock()

                self.assertEqual(self.agent.handle(f"{name} 이거 파드 목록 보여 줘")["status"], "ok")

                self.assertEqual(self.service.call.call_args.args[1][selector], name)
                self.assertNotIn("pid", self.service.call.call_args.args[1])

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

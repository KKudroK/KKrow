import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from agent import InvestigationAgent, memo
from agent.cells.lookup import clarify_code_candidates, network_delivery
from tests.test_memory_lookup import observed


class NetworkDeliveryLookupTests(unittest.TestCase):
    def setUp(self):
        self.agent = SimpleNamespace(state={"run_id": "capture-1", "focus": {}, "memo": {}},
                                     targets={}, call=Mock())
        self.agent.call.side_effect = lambda name, args: observed(args, [])

    def lookup(self, question):
        self.agent.state["question"] = question
        return network_delivery(self.agent, question, screens=[{"view": "activities"}])

    def test_short_delivery_question_uses_one_destination_for_four_checks(self):
        result = self.lookup("192.0.2.71로 보낸 흔적 있어?")
        calls = [call.args for call in self.agent.call.call_args_list]
        self.assertEqual([method for method, _ in calls], ["find_rows"] * 4)
        filters = {args["view"]: args for _, args in calls}
        self.assertEqual(filters["sockets"]["where"]["dst_ip"], "192.0.2.71")
        self.assertEqual(filters["conntrack"]["where"]["orig_dst_ip"], "192.0.2.71")
        self.assertEqual(filters["sessions"]["where"]["remote_ip"], "192.0.2.71")
        self.assertEqual(filters["activities"]["where"]["object_label"], {"op": "endpoint_ip", "value": "192.0.2.71"})
        self.assertEqual([check["count"] for check in result["answer_checks"]], [0] * 4)
        self.assertEqual([check["role"] for check in result["answer_checks"]],
                         ["tcp_socket", "tcp_conntrack", "http_request", "send_activity"])

    def test_source_pod_read_retains_node_and_scope_and_distinguishes_failure(self):
        self.agent.state["catalog"] = {"pods": {"capture-1": [
            {"uid": "worker-uid", "label": "shop/worker", "node": "node-b", "pod_ip": "10.2.0.15"},
        ]}, "pods_truncated": {"capture-1": False}}

        def response(name, args):
            if args["view"] == "activities":
                return {"status": "error"}
            return observed(args, [])

        self.agent.call.side_effect = response
        result = self.lookup("[2001:db8::21]로 worker에서 외부에 보낸 적 있어?")
        args = {call.args[1]["view"]: call.args[1] for call in self.agent.call.call_args_list}
        self.assertTrue(all(item.get("node") == "node-b" for item in args.values()))
        self.assertEqual(args["conntrack"]["where"]["orig_src_ip"], "10.2.0.15")
        self.assertEqual(args["sessions"]["pod"], "worker-uid")
        self.assertEqual(result["status"], "limited")
        self.assertEqual([check["count"] for check in result["answer_checks"]], [0, 0, 0, None])
        self.assertEqual(result["answer_checks"][-1]["status"], "error")

    def test_grounded_reference_has_to_be_on_current_screen(self):
        item = {"ref": "#1", "target": {"ioc": "198.51.100.72"}}
        self.agent.targets = {"items": [item], "iocs": ["198.51.100.72"]}
        self.assertEqual(self.lookup("#1로 데이터가 나갔어?")["status"], "clarification")
        self.agent.call.assert_not_called()
        self.agent.state["memo"]["items"] = [item]
        result = self.lookup("#1로 데이터가 나갔어?")
        self.assertEqual(result["status"], "ok")
        args = self.agent.call.call_args_list[0].args[1]
        self.assertEqual(args["where"]["dst_ip"], "198.51.100.72")

    def test_source_only_multiple_addresses_and_narrower_port_do_not_expand_scope(self):
        for question in ("192.0.2.71에서 전송한 기록 있어?", "Any data sent from 192.0.2.71?",
                         "Any data sent to 192.0.2.71 from a specific process?",
                         "192.0.2.71과 192.0.2.72로 보낸 기록 있어?", "192.0.2.71로 8443 포트 전송 흔적 보여 줘"):
            with self.subTest(question=question):
                self.assertEqual(self.lookup(question)["status"], "clarification")
                self.agent.call.assert_not_called()


class CodeCandidateLookupTests(unittest.TestCase):
    def test_named_pseudocode_candidates_preserve_actual_numbered_units(self):
        query = {"run_id": "capture-1", "view": "code", "process_comm": "worker", "query": "main.main"}
        result = observed(query, [
            {"unit_id": "worker:a", "host_pid": 41, "node_id": "node-a", "name": "main.main", "comm": "worker"},
            {"unit_id": "worker:b", "host_pid": 41, "node_id": "node-b", "name": "main.main", "comm": "worker"},
        ])
        result["evidence"]["digest"]["same_name"] = 2
        selected = clarify_code_candidates(result, "worker의 main.main 의사코드 보여 줘")
        self.assertEqual(selected["status"], "clarification")
        self.assertIn("1번 node-a · 2번 node-b", selected["message"])
        self.assertNotIn("프로세스 이름을 넣어", selected["message"])
        items = memo.screen_items(selected)
        self.assertEqual([(item["ref"], item["target"]["code_unit"]) for item in items],
                         [("#1", "worker:a"), ("#2", "worker:b")])
        self.assertIs(clarify_code_candidates(result, "main.main 목록 보여 줘"), result)


class CodeCandidateTurnTests(unittest.TestCase):
    def run_choice(self, followup, pids):
        question = "worker의 main.main 의사코드 보여 줘"
        rows = [
            {"unit_id": "worker:a", "host_pid": pids[0], "node_id": "node-a", "name": "main.main", "comm": "worker"},
            {"unit_id": "worker:b", "host_pid": pids[1], "node_id": "node-b", "name": "main.main", "comm": "worker"},
        ]

        def response(name, args):
            self.assertEqual(name, "get_result")
            if not args.get("unit"):
                result = observed(args, rows)
                result["evidence"]["digest"]["same_name"] = len(rows)
                return result
            row = next(item for item in rows if item["unit_id"] == args["unit"])
            return observed(args, {"unit": row, "pseudocode": ["return 1"], "pseudocode_lines": 1})

        plan = {"screens": [{"view": "code", "query": "main.main"}], "need": "show"}
        decisions = [json.dumps({"understood": item, "scope": "project", "route": "query", "action": None,
                                "refs": [], "mentions": {}, "ask_back": None, "plan": plan})
                     for item in (question, followup)]
        service = SimpleNamespace(config=SimpleNamespace(model=SimpleNamespace(confidence_threshold=0.6, name="test")),
                                  call=Mock(side_effect=response))
        model = Mock()
        model.chat.side_effect = decisions
        agent = InvestigationAgent(service, model_client=model)
        agent.handle("/use capture-1")
        agent.state["catalog"].update(cases=[], runs=[])

        first = agent.handle(question)
        self.assertEqual(first["status"], "clarification")
        self.assertEqual(first["clarification_kind"], "code_unit")
        self.assertEqual(model.chat.call_count, 1)
        result = agent.handle(followup)
        self.assertEqual(model.chat.call_count, 2)
        return result, service.call.call_args_list

    def test_bare_pid_resolves_one_displayed_unit_after_router(self):
        result, calls = self.run_choice("42", (41, 42))
        self.assertEqual(result["status"], "ok")
        self.assertIn("return 1", result["message"])
        self.assertEqual(calls[-1].args[1]["unit"], "worker:b")

    def test_numbered_reference_resolves_even_when_pids_repeat_across_nodes(self):
        result, calls = self.run_choice("#2", (41, 41))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(calls[-1].args[1]["unit"], "worker:b")
        self.assertEqual(calls[-1].args[1]["node"], "node-b")

    def test_ambiguous_bare_pid_does_not_pick_a_node(self):
        result, calls = self.run_choice("41", (41, 41))
        self.assertEqual(result["status"], "clarification")
        # No function was opened: PID 41 exists on two nodes.
        self.assertTrue(all("unit" not in call.args[1] for call in calls))

import hashlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent import InvestigationAgent
from agent.cells.lookup import network_delivery, plan
from agent.cells.query import ground
from agent.cells.query_fixed import checked_rows, expected_check, run_screens
from agent.router import user_message
from mcp_server.rrudrok_cli import RrudrokCLI
from mcp_server.server import create_server
from tests.test_mcp import FakeFastMCP


def observed(args, rows, *, matched=None, status="ok", partial=False):
    count = len(rows) if matched is None else matched
    identity = hashlib.sha256(json.dumps([args, rows, count], sort_keys=True).encode()).hexdigest()[:16]
    return {"status": status, "matched": count, "complete": not partial,
            "evidence": {"id": f"E-{identity}", "view": args["view"], "run_id": args["run_id"],
                         "data": rows, "selector": args, "digest": {"total": count, "partial": partial}}}


class MemoryLookupTests(unittest.TestCase):
    def setUp(self):
        config = SimpleNamespace(model=SimpleNamespace(confidence_threshold=0.6, name="test"))
        self.service = SimpleNamespace(config=config, call=Mock())
        self.model = Mock()
        self.agent = InvestigationAgent(self.service, model_client=self.model)
        self.agent.handle("/use collection-east-s2")
        self.model.chat.assert_not_called()
        self.agent.state["catalog"].update(cases=[], runs=[])

    def ask_query(self, question, *screens, need="show"):
        self.model.chat.reset_mock()
        routing = json.dumps({"understood": question, "scope": "project", "route": "query",
                              "action": None, "refs": [], "mentions": {}, "ask_back": None}, ensure_ascii=False)
        self.model.chat.side_effect = [routing, json.dumps({"screens": screens, "need": need})]
        result = self.agent.handle(question)
        self.assertEqual(self.model.chat.call_count, 2)
        router, picker = [call.args[0] for call in self.model.chat.call_args_list]
        self.assertTrue(router[-1]["content"].endswith(user_message(question)))
        self.assertIn("[메모]", router[-1]["content"])
        self.assertEqual(picker[:-1], [*router, {"role": "assistant", "content": routing}])
        self.assertIn("[도구 고르기]", picker[-1]["content"])
        return result

    def test_path_is_data_and_registered_commands_still_work(self):
        self.service.call.side_effect = lambda name, args: observed(args, [{"path": "/opt/app/worker"}])
        result = self.ask_query("/opt/app 변조 흔적 보여 주세요", {"view": "drift"})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.service.call.call_args.args[1]["query"], "/opt/app")
        self.model.chat.reset_mock()
        self.assertEqual(self.agent.handle("/typo")["status"], "clarification")
        self.model.chat.assert_not_called()

    def test_routed_process_lifecycle_and_name_requests_keep_typed_conditions(self):
        cases = (
            ("종료된 프로세스 보여 줘", {"kind": "exited_slab"}),
            ("끝난 프로세스 있어?", {"kind": "exited_slab"}),
            ("종료된 curl 프로세스 있어?", {"kind": "exited_slab", "query": "curl"}),
            ("끝난 curl 프로세스 목록", {"kind": "exited_slab", "query": "curl"}),
            ("종료된 프로세스 중 curl 있어?", {"kind": "exited_slab", "query": "curl"}),
            ("실행 중인 curl 프로세스 있어?", {"kind": "live", "query": "curl"}),
            ("살아 있는 프로세스 보여주세요", {"kind": "live"}),
            ("curl 프로세스 있어?", {"query": "curl"}),
            ("worker-background-job 프로세스 목록", {"query": "worker-backgrou"}),
        )
        self.service.call.side_effect = lambda name, args: observed(args, [])
        for question, expected in cases:
            with self.subTest(question=question):
                self.service.call.reset_mock()
                result = self.ask_query(question, {"view": "processes"})
                self.assertEqual(result["status"], "ok")
                name, args = self.service.call.call_args.args
                self.assertEqual((name, args["view"]), ("get_result", "processes"))
                self.assertEqual({key: args[key] for key in ("kind", "query") if key in args}, expected)

    def test_process_fast_path_leaves_negations_compounds_and_noise_to_the_router(self):
        for question in ("종료된 프로세스 말고 실행 중인 curl 프로세스 보여 줘",
                         "종료된 curl 프로세스 없어?", "curl 아닌 프로세스 보여 줘",
                         "종료되지 않은 프로세스 보여 줘",
                         "끝난 프로세스를 설명하고 원인도 조사해", "다른 프로세스 있어?",
                         "종료된 종료된 프로세스 보여 줘", "메모리에 남은 종료된 프로세스 보여 줘"):
            with self.subTest(question=question):
                self.assertIsNone(plan(question))

    def test_process_owner_comes_from_socket_and_uses_destination(self):
        self.service.call.side_effect = lambda name, args: observed(args, [{"dst_ip": "192.0.2.21", "owners": [
            {"comm": "queue-worker", "host_pid": 381}, {"comm": "queue-worker", "host_pid": 419},
        ]}])
        result = self.ask_query("192.0.2.21에 접속한 프로세스 전부 보여 줘", {"view": "sockets"})
        self.assertIn("queue-worker", result["message"])
        name, args = self.service.call.call_args.args
        self.assertEqual((name, args["view"], args["query"]), ("get_result", "sockets", "192.0.2.21"))

    def test_conntrack_does_not_become_an_http_request(self):
        self.service.call.side_effect = lambda name, args: observed(args, [] if args["view"] == "sessions" else [
            {"orig_src_ip": "10.2.0.15", "orig_dst_ip": "192.0.2.21", "protocol": "tcp"}])
        result = self.ask_query("192.0.2.21로 보낸 http 요청 보여 줘", {"view": "sessions"})
        self.assertEqual(result["status"], "ok")
        reads = [call.args[1] for call in self.service.call.call_args_list]
        self.assertEqual([r["view"] for r in reads], ["sessions"])  # a TCP flow is not shown as an HTTP request
        self.assertEqual((reads[0]["kind"], reads[0]["query"]), ("http", "192.0.2.21"))

    def test_literal_endpoint_lookup_requires_a_compatible_picked_view(self):
        self.service.call.side_effect = lambda name, args: observed(args, [])
        self.ask_query("192.0.2.21에 접속한 프로세스 있어?", {"view": "nodes"})
        self.assertTrue(self.service.call.call_args_list)
        for call in self.service.call.call_args_list:
            name, args = call.args
            self.assertEqual(name, "get_result")
            self.assertNotIn(args["view"], {"sockets", "conntrack"})
            self.assertNotIn("where", args)

    def test_offline_explicit_lookup_still_uses_the_local_parser(self):
        offline = InvestigationAgent(self.service, offline=True, model_client=self.model)
        offline.handle("/use collection-east-s2")
        self.service.call.side_effect = lambda name, args: observed(args, [])
        result = offline.handle("종료된 프로세스 보여 줘")
        self.assertEqual(result["status"], "ok")
        name, args = self.service.call.call_args.args
        self.assertEqual((name, args["view"], args["kind"]), ("get_result", "processes", "exited_slab"))
        self.model.chat.assert_not_called()

    def test_routed_pod_endpoint_separates_connection_http_and_send(self):
        pods = [{"uid": "pod-a", "label": "shop/checkout-worker", "node": "control-plane", "state": "dead"},
                {"uid": "pod-a", "label": "shop/checkout-worker", "node": "node-a", "pod_ip": "10.2.0.15", "state": "target"},
                {"uid": "pod-old", "label": "shop/checkout-worker", "node": "node-a", "pod_ip": "10.2.0.19"}]
        self.agent.state["memo"]["last_pod"] = {"run_id": "collection-east-s2", "uid": "pod-a",
                                                "label": "shop/checkout-worker"}

        def response(name, args):
            if name == "list_pods":
                return {"status": "ok", "pods": pods, "truncated": False}
            return observed(args, [{"orig_src_ip": "10.2.0.15", "orig_dst_ip": "192.0.2.21",
                                    "orig_src_port": port, "orig_dst_port": 80, "translated": True}
                                   for port in (45142, 45150, 45162)]
                            if args["view"] == "conntrack" else [])

        self.service.call.side_effect = response
        question = ("checkout-worker에서 192.0.2.21로 나간 흔적을 보여 줘. "
                    "TCP 연결, 복원된 HTTP 요청, 데이터 전송 중 어디까지 확인돼?")
        self.assertIsNone(plan(question))
        result = network_delivery(self.agent, question, screens=[{"view": "sockets"}, {"view": "sessions"}])
        self.assertEqual(result["status"], "ok")
        reads = [c.args[1] for c in self.service.call.call_args_list if c.args[0] == "find_rows"]
        self.assertEqual([r["view"] for r in reads], ["sockets", "conntrack", "sessions", "activities"])
        self.assertTrue(all(r["node"] == "node-a" for r in reads))
        self.assertEqual([evidence["digest"]["total"] for evidence in result["evidence"]], [0, 3, 0, 0])
        self.assertEqual(reads[0]["where"], {"dst_ip": "192.0.2.21", "src_ip": "10.2.0.15",
                                              "state": {"op": "ne", "value": "LISTEN"}})
        self.assertEqual(reads[1]["where"], {"orig_dst_ip": "192.0.2.21", "orig_src_ip": "10.2.0.15"})
        self.assertNotIn("pod", reads[1])
        self.assertEqual(reads[2]["pod"], "pod-a")
        self.assertEqual(reads[3]["where"]["subject_pod_uid"], {"op": "eq", "value": "pod-a"})
        checks = result["answer_checks"]
        self.assertEqual([item["role"] for item in checks], ["tcp_socket", "tcp_conntrack", "http_request", "send_activity"])
        self.assertEqual([item["count"] for item in checks], [0, 3, 0, 0])
        for item, args, env in zip(checks, reads, result["evidence"]):
            self.assertEqual((item["run_id"], item["view"], item["evidence_id"]),
                             (args["run_id"], args["view"], env["id"]))
            self.assertEqual(item["selector"], {k: v for k, v in args.items() if k not in ("run_id", "view", "limit")})
            self.assertIs(item["complete"], True)

        self.service.call.reset_mock()
        pods.append({"uid": "pod-b", "label": "shop/other-worker", "node": "node-a", "pod_ip": "10.2.0.15"})
        self.agent.state["catalog"]["pods"].clear()
        result = network_delivery(self.agent, question, screens=[{"view": "sockets"}])
        self.assertEqual(result["status"], "limited")
        reads = [c.args[1] for c in self.service.call.call_args_list if c.args[0] == "find_rows"]
        self.assertEqual([r["view"] for r in reads], ["sessions", "activities"])
        self.assertTrue(all(r["pod"] == "pod-a" and "node" not in r for r in reads))
        checks = result["answer_checks"]
        self.assertEqual([item["status"] for item in checks], ["scope_unresolved", "scope_unresolved", "ok", "ok"])
        self.assertEqual([item["count"] for item in checks], [None, None, 0, 0])

    def test_answer_checks_keep_file_presence_and_file_read_separate(self):
        target = {"op": "basename", "value": "gateway-config.json"}
        screens = [{"view": "files", "where": {"path": target}},
                   {"view": "activities", "kind": "read", "where": {"object_label": target,
                                                                    "verb": {"op": "eq", "value": "read"}}}]
        files = [{"path": f"/dir-{index}/gateway-config.json"} for index in range(3)]
        self.service.call.side_effect = lambda name, args: observed(args, files if args["view"] == "files" else [])
        result = run_screens(self.agent, screens)
        self.assertEqual([(item["role"], item["count"]) for item in result["answer_checks"]],
                         [("file_trace", 3), ("file_read", 0)])
        self.assertEqual([env["view"] for env in result["evidence"]], ["files", "activities"])
        self.assertEqual([call.args[0] for call in self.service.call.call_args_list], ["find_rows", "find_rows"])

        screens[1]["kind"] = screens[1]["where"]["verb"]["value"] = "write"
        result = run_screens(self.agent, screens)
        self.assertEqual([item["role"] for item in result["answer_checks"]], ["file_trace", "file_write"])

    def test_answer_checks_distinguish_exact_total_from_partial_and_failed_reads(self):
        args = {"run_id": "collection-east-s2", "view": "sockets", "where": {"dst_ip": "192.0.2.21"}}
        expected = expected_check("view", args)
        partial = observed(args, [{"dst_ip": "192.0.2.21"}], matched=3, status="limited", partial=True)
        item = checked_rows(expected, partial)
        self.assertEqual((item["status"], item["complete"], item["count"]), ("limited", False, 3))
        zero = checked_rows(expected, observed(args, [], status="limited", partial=True))
        self.assertEqual((zero["complete"], zero["count"]), (False, None))
        inconsistent = checked_rows(expected, {**partial, "matched": 4})
        self.assertIsNone(inconsistent["count"])
        self.assertIsNone(checked_rows(expected, {"status": "error"})["count"])
        unrelated = ({"run_id": "other-run"}, {"view": "conntrack"},
                     {"selector": {**args, "node": "wrong-node"}}, {"scope": {"unscoped_pod": "other"}})
        for fields in unrelated:
            with self.subTest(fields=fields):
                mismatched = checked_rows(expected, {**partial, "evidence": {**partial["evidence"], **fields}})
                self.assertEqual(mismatched["status"], "scope_mismatch")
                self.assertEqual(mismatched["evidence_id"], partial["evidence"]["id"])
                self.assertIsNone(mismatched["count"])

        args = {"run_id": "collection-east-s2", "view": "processes", "limit": 10, "offset": 0}
        native = observed(args, [{"comm": "worker"}], matched=35)
        native["evidence"]["digest"].update(partial=True, known_total=True)
        native["evidence"]["truncated"] = True
        self.assertEqual(checked_rows(expected_check("view", args), native)["count"], 35)

    def test_mcp_default_detail_does_not_change_answer_scope(self):
        args = {"run_id": "collection-east-s2", "view": "files", "option": ["unlinked"]}
        self.service.call.side_effect = lambda name, selector: observed(
            selector, [{"path": "/tmp/worker.log"}])
        with patch("mcp_server.server._load_fastmcp", return_value=FakeFastMCP):
            server = create_server(self.service, capability="test")
        result = server.tools["get_result"](**args)
        envelope = result["evidence"]
        self.assertIs(envelope["selector"]["detail"], False)

        expected = expected_check("view", args)
        check = checked_rows(expected, result)
        self.assertEqual((check["status"], check["complete"], check["count"]), ("ok", True, 1))
        assessed = self.agent.answer.assess({**result, "answer_checks": [check]})
        self.assertEqual(assessed["answer_findings"][0]["state"], "observed")
        self.assertIs(assessed["evidence"]["selector"]["detail"], False)

        for changed in ({"detail": True}, {"detail": 0}, {"detail": "false"}, {"pod": "wrong-pod"}):
            with self.subTest(changed=changed):
                wrong = {**result, "evidence": {**envelope, "selector": {**envelope["selector"], **changed}}}
                self.assertEqual(checked_rows(expected, wrong)["status"], "scope_mismatch")
                assessed = self.agent.answer.assess({**wrong, "answer_checks": [check]})
                self.assertEqual(assessed["status"], "unverified")
                self.assertEqual(assessed["evidence"], [])

    def test_non_unique_or_incomplete_pod_endpoints_keep_only_uid_scoped_reads(self):
        pod = {"uid": "pod-a", "label": "shop/checkout-worker", "node": "node-a", "pod_ip": "2001:db8::10"}
        question = ("checkout-worker에서 [2001:db8::21]로 나간 흔적을 보여 줘. "
                    "TCP 연결, 복원된 HTTP 요청, 데이터 전송 중 어디까지 확인돼?")
        cases = (
            ("conflicting node", [{**pod, "node": "node-b"}], False),
            ("conflicting IP", [{**pod, "pod_ip": "2001:db8::11"}], False),
            ("same IP with unknown node", [{**pod, "uid": "pod-b", "label": "shop/other-worker", "node": None}], False),
            ("same UID with IP and unknown node", [{**pod, "node": None}], False),
            ("link-local source lacks interface scope", [{**pod, "pod_ip": "fe80::10"}], False),
            ("truncated inventory", [], True),
        )
        for label, other, truncated in cases:
            with self.subTest(label=label):
                self.agent.state.setdefault("catalog", {}).setdefault("pods", {}).clear()
                self.service.call.reset_mock()
                self.service.call.side_effect = lambda name, args: (
                    {"status": "ok", "pods": [*other, pod], "truncated": truncated}
                    if name == "list_pods" else observed(args, []))
                result = network_delivery(self.agent, question, screens=[{"view": "sockets"}])
                self.assertEqual(result["status"], "limited")
                reads = [c.args[1] for c in self.service.call.call_args_list if c.args[0] == "find_rows"]
                self.assertEqual([r["view"] for r in reads], ["sessions", "activities"])
                self.assertTrue(all(r["pod"] == "pod-a" and "node" not in r for r in reads))

        self.agent.state["catalog"]["pods"].clear()
        self.service.call.reset_mock()
        self.service.call.side_effect = lambda name, args: (
            {"status": "ok", "truncated": False, "pods": [
                {**pod, "node": "control-plane", "pod_ip": None}, {**pod, "pod_ip": "2001:0db8::10"}, pod,
                {**pod, "uid": "pod-b", "label": "shop/other-worker", "node": "node-b"},
            ]} if name == "list_pods" else observed(args, []))
        result = network_delivery(self.agent, question, screens=[{"view": "sockets"}])
        self.assertEqual(result["status"], "ok")
        reads = [c.args[1] for c in self.service.call.call_args_list if c.args[0] == "find_rows"]
        self.assertEqual([r["view"] for r in reads], ["sockets", "conntrack", "sessions", "activities"])
        self.assertTrue(all(r["node"] == "node-a" for r in reads))
        self.assertEqual(reads[0]["where"]["src_ip"], "2001:db8::10")

    def test_comparison_does_not_switch_the_current_run_or_match_other_family(self):
        def response(name, args):
            if name == "list_runs":
                return {"runs": [{"run_id": run, "status": "complete"} for run in
                                  ("collection-east-s0-a", "collection-west-s0-b", "collection-east-s2")]}
            if name == "list_dumps":
                return {"cases": []}
            current = args["run_id"].endswith("s2")
            result = observed(args, [], matched=5 if current else 2)
            result["evidence"]["id"] = "E-a0b1c2d3e4f56789" if current else "E-0123456789abcdef"
            return result

        self.agent.state["catalog"]["runs"] = None
        self.service.call.side_effect = response
        self.model.chat.reset_mock()
        routing = json.dumps({"understood": "S0과 노드 간 통신 비교", "scope": "project", "route": "query",
                              "action": None, "refs": [], "mentions": {}, "ask_back": None}, ensure_ascii=False)
        picked = json.dumps({"screens": [{"view": "between", "option": ["cross_node"]}], "need": "show",
                             "compare": "S0"})
        self.model.chat.side_effect = [routing, picked]
        result = self.agent.handle("노드 간 통신이 S0 때보다 늘었어?")
        self.assertIn("2 → 5건", result["message"])
        self.assertEqual([(item["run_id"], item["view"], item["count"]) for item in result["answer_checks"]],
                         [("collection-east-s0-a", "between", 2), ("collection-east-s2", "between", 5)])
        self.assertEqual(self.agent.state["run_id"], "collection-east-s2")

    def test_fast_plan_does_not_accept_compound_or_unrelated_phrases(self):
        self.assertIsNone(plan("192.0.2.21에 연결한 다음 파일 삭제해"))
        self.assertIsNone(plan("보고서와 삭제한 파일 보여 줘"))
        self.assertIsNone(plan("이 원인 가설이 맞는지 엮어서 설명해"))
        self.assertIsNone(plan("노드 간 통신 관계 보여 줘 (S0과 비교)"))  # the model plans comparisons
        self.assertEqual(plan("worker.start 의사코드 보여 줘")["screens"][0]["query"], "worker.start")


class ProcessSelectorGroundingTests(unittest.TestCase):
    def test_regular_planner_does_not_turn_lifecycle_words_into_comm(self):
        cases = (
            ("종료된 프로세스 보여 줘", {"query": "종료된"}, {"kind": "exited_slab"}),
            ("끝난 프로세스 있어?", {"kind": "live", "query": "끝난"}, {"kind": "exited_slab"}),
            ("종료된 curl 프로세스 있어?", {"query": "종료된"}, {"kind": "exited_slab", "query": "curl"}),
            ("종료된 프로세스 중 curl 있어?", {"query": "프로세스"}, {"kind": "exited_slab", "query": "curl"}),
            ("실행 중인 curl 프로세스 보여 줘", {"kind": "exited_slab", "query": "실행"}, {"kind": "live", "query": "curl"}),
            ("살아 있는 프로세스 목록", {"query": "있는"}, {"kind": "live"}),
            ("curl 프로세스 있어?", {"kind": "live", "query": "프로세스"}, {"query": "curl"}),
        )
        for question, proposed, expected in cases:
            with self.subTest(question=question):
                result = ground({"need": "show", "mode": "fixed", "screens": [{"view": "processes", **proposed}]}, question)
                self.assertEqual(result["screens"], [{"view": "processes", **expected}])
                cli = RrudrokCLI()
                cli.run_json = Mock(return_value=[])
                screen = dict(result["screens"][0])
                cli.show(Path("results"), screen.pop("view"), **screen)
                argv = cli.run_json.call_args.args[0]
                if "query" in expected:
                    self.assertEqual(argv[argv.index("--comm") + 1], expected["query"])
                else:
                    self.assertNotIn("--comm", argv)
                if "kind" in expected:
                    self.assertEqual(argv[argv.index("--lifecycle") + 1], expected["kind"])
                else:
                    self.assertNotIn("--lifecycle", argv)


if __name__ == "__main__":
    unittest.main()

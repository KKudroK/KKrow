import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from agent import InvestigationAgent
from agent.cells.lookup import contextual_endpoint, plan
from agent.cells.query import ground
from mcp_server.rrudrok_cli import RrudrokCLI


def observed(args, rows, *, matched=None, status="ok", partial=False):
    count = len(rows) if matched is None else matched
    return {"status": status, "matched": count, "complete": not partial,
            "evidence": {"id": "E-a0b1c2d3e4f56789", "view": args["view"], "run_id": args["run_id"],
                         "data": rows, "selector": args, "digest": {"total": count, "partial": partial}}}


class MemoryLookupTests(unittest.TestCase):
    def setUp(self):
        config = SimpleNamespace(model=SimpleNamespace(confidence_threshold=0.6, name="test"))
        self.service = SimpleNamespace(config=config, call=Mock())
        self.model = Mock()
        self.agent = InvestigationAgent(self.service, model_client=self.model)
        self.agent.handle("/use collection-east-s2")

    def test_path_is_data_and_registered_commands_still_work(self):
        self.service.call.side_effect = lambda name, args: observed(args, [{"path": "/opt/app/worker"}])
        result = self.agent.handle("/opt/app 변조 흔적 보여 주세요")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(self.service.call.call_args.args[1]["query"], "/opt/app")
        self.assertEqual(self.agent.handle("/typo")["status"], "clarification")
        self.model.chat.assert_not_called()

    def test_explicit_process_lifecycle_and_name_requests_do_not_call_the_model(self):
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
                result = self.agent.handle(question)
                self.assertEqual(result["status"], "ok")
                name, args = self.service.call.call_args.args
                self.assertEqual((name, args["view"]), ("get_result", "processes"))
                self.assertEqual({key: args[key] for key in ("kind", "query") if key in args}, expected)
                self.model.chat.assert_not_called()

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
        result = self.agent.handle("192.0.2.21에 접속한 프로세스 전부 보여 줘")
        self.assertIn("queue-worker", result["message"])
        name, args = self.service.call.call_args.args
        self.assertEqual((name, args["view"], args["where"]), ("find_rows", "sockets", {"dst_ip": "192.0.2.21"}))
        self.model.chat.assert_not_called()

    def test_conntrack_does_not_become_an_http_request(self):
        self.service.call.side_effect = lambda name, args: observed(args, [] if args["view"] == "sessions" else [
            {"orig_src_ip": "10.2.0.15", "orig_dst_ip": "192.0.2.21", "protocol": "tcp"}])
        result = self.agent.handle("192.0.2.21로 보낸 http 요청 보여 줘")
        self.assertIn("TCP 연결 흔적으로 HTTP 요청이나 전송을 확인할 수 없습니다", result["message"])
        self.assertEqual([call.args[1]["view"] for call in self.service.call.call_args_list], ["sessions", "conntrack"])
        self.assertEqual(self.service.call.call_args_list[0].args[1]["where"]["remote_ip"], "192.0.2.21")
        self.model.chat.assert_not_called()

    def test_process_existence_keeps_ownerless_connections_separate(self):
        def response(name, args):
            rows = ([{"dst_ip": "192.0.2.21", "state": "TIME_WAIT"}] if args["view"] == "sockets" else
                    [{"orig_dst_ip": "192.0.2.21", "protocol": "tcp"}])
            return observed(args, rows)

        self.service.call.side_effect = response
        result = self.agent.handle("192.0.2.21에 접속한 프로세스 있어?")
        self.assertIn("프로세스 소유자를 지정할 수 없습니다", result["message"])
        self.assertEqual([call.args[1]["view"] for call in self.service.call.call_args_list], ["sockets", "conntrack"])
        self.model.chat.assert_not_called()

    def test_routed_socket_owner_uses_exact_previous_process_and_current_run(self):
        self.agent.targets = {"items": [{"run_id": "collection-east-s2",
                                        "target": {"process": {"node": "node-a", "pid": 81, "key": "81:3"}}}]}
        self.service.call.side_effect = lambda name, args: observed(args, [
            {"node_id": "node-a", "dst_ip": "192.0.2.21", "owners": [{"host_pid": 81, "process_key": "81:3"}]}
        ])
        question = "192.0.2.21에 연결된 소켓 있어? 방금 본 프로세스가 소유한 소켓인지 확인해 줘."
        self.assertIsNone(plan(question))
        result = contextual_endpoint(self.agent, question, screens=[{"view": "sockets"}])
        self.assertIn("직전 프로세스(PID 81)", " ".join(result["notes"]))
        self.assertEqual([c.args[1]["view"] for c in self.service.call.call_args_list], ["sockets"])
        self.agent.targets["items"][0]["run_id"] = "collection-east-s1"
        result = contextual_endpoint(self.agent, question, screens=[{"view": "sockets"}])
        self.assertEqual(result["answer_state"], "partial")

    def test_routed_pod_endpoint_separates_connection_http_and_send(self):
        pods = [{"uid": "pod-a", "label": "shop/checkout-worker", "node": "node-a", "pod_ip": "10.2.0.15"},
                {"uid": "pod-old", "label": "shop/checkout-worker", "node": "node-a", "pod_ip": "10.2.0.19"}]
        self.agent.state["memo"]["last_pod"] = {"run_id": "collection-east-s2", "uid": "pod-a",
                                                "label": "shop/checkout-worker"}

        def response(name, args):
            if name == "list_pods":
                return {"status": "ok", "pods": pods, "truncated": False}
            return observed(args, [{"orig_src_ip": "10.2.0.15", "orig_dst_ip": "192.0.2.21"}]
                            if args["view"] == "conntrack" else [])

        self.service.call.side_effect = response
        question = ("checkout-worker에서 192.0.2.21로 나간 흔적을 보여 줘. "
                    "TCP 연결, 복원된 HTTP 요청, 데이터 전송 중 어디까지 확인돼?")
        self.assertIsNone(plan(question))
        result = contextual_endpoint(self.agent, question, screens=[{"view": "sockets"}, {"view": "sessions"}])
        self.assertEqual(result["status"], "ok")
        reads = [c.args[1] for c in self.service.call.call_args_list if c.args[0] == "find_rows"]
        self.assertEqual([r["view"] for r in reads], ["sockets", "conntrack", "sessions", "activities"])
        self.assertEqual(reads[0]["where"], {"dst_ip": "192.0.2.21", "src_ip": "10.2.0.15",
                                              "state": {"op": "ne", "value": "LISTEN"}})
        self.assertEqual(reads[1]["where"], {"orig_dst_ip": "192.0.2.21", "orig_src_ip": "10.2.0.15"})
        self.assertNotIn("pod", reads[1])
        self.assertEqual(reads[2]["pod"], "pod-a")
        self.assertEqual(reads[3]["where"]["subject_pod_uid"], {"op": "eq", "value": "pod-a"})

        self.service.call.reset_mock()
        pods.append({"uid": "pod-b", "label": "shop/other-worker", "node": "node-a", "pod_ip": "10.2.0.15"})
        self.agent.state["catalog"]["pods"].clear()
        result = contextual_endpoint(self.agent, question, screens=[{"view": "sockets"}])
        self.assertEqual(result["status"], "limited")
        reads = [c.args[1]["view"] for c in self.service.call.call_args_list if c.args[0] == "find_rows"]
        self.assertEqual(reads, ["sessions", "activities"])

    def test_partial_syntax_http_and_file_queries_carry_the_same_target(self):
        self.service.call.side_effect = lambda name, args: observed(args, [], status="limited", partial=True)
        response = self.agent.handle("/v2/upload로 보낸 HTTP 요청 내용 보여 줘")
        self.assertEqual(response["status"], "limited")
        self.assertEqual(self.service.call.call_args.args[1]["where"]["path_or_uri"], "/v2/upload")
        self.service.call.reset_mock()
        self.service.call.side_effect = lambda name, args: observed(args, [])
        self.agent.handle("/run/app/cache에 쓴 파일 기록 보여 줘")
        calls = [call.args[1] for call in self.service.call.call_args_list]
        self.assertEqual([(args["view"], args["query"]) for args in calls],
                         [("activities", "/run/app/cache"), ("files", "/run/app/cache")])
        self.assertEqual(calls[0]["kind"], "write")

    def test_comparison_does_not_switch_the_current_run_or_match_other_family(self):
        def response(name, args):
            if name == "list_runs":
                return {"runs": [{"run_id": run, "status": "complete"} for run in
                                  ("collection-east-s0-a", "collection-west-s0-b", "collection-east-s2")]}
            if name == "list_dumps":
                return {"cases": []}
            return observed(args, [], matched=5 if args["run_id"].endswith("s2") else 2)

        self.service.call.side_effect = response
        result = self.agent.handle("노드 간 통신 관계 보여 줘 (S0과 비교)")
        self.assertIn("2 → 5건", result["message"])
        self.assertEqual(self.agent.state["run_id"], "collection-east-s2")
        self.model.chat.assert_not_called()

    def test_fast_plan_does_not_accept_compound_or_unrelated_phrases(self):
        self.assertIsNone(plan("192.0.2.21에 연결한 다음 파일 삭제해"))
        self.assertIsNone(plan("보고서와 삭제한 파일 보여 줘"))
        self.assertIsNone(plan("이 원인 가설이 맞는지 엮어서 설명해"))
        self.assertEqual(plan("프로세스-worker의 worker.start 의사코드 보여 줘")["screens"][0]["query"], "worker.start")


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

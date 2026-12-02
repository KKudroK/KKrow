import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from agent import InvestigationAgent
from agent.cells.lookup import plan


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


if __name__ == "__main__":
    unittest.main()

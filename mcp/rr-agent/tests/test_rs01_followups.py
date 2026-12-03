"""What went wrong on the RS01 dump (TeamTNT Hildegard, S3 t0, 12-01) and stays fixed.

Each test names the question or screen that misled the analyst on EC2."""
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agent.cells.query import _socket_owner_screen, ground
from mcp_server.ioc import extract_iocs
from mcp_server.rrudrok_cli import RrudrokCLI
from mcp_server.shaping import bounded
from agent import InvestigationAgent
from agent.cells import query_fixed
from agent.router import RouteDecision
from agent.screens import render_screen
from tests.test_answer import FakeModel, FakeService, route


def plan(*screens, need="show"):
    return {"need": need, "mode": "fixed", "screens": list(screens)}


class PodCommandTests(unittest.TestCase):
    def args(self, view, **selectors):
        cli = RrudrokCLI()
        with patch.object(cli, "run_json", return_value={}) as run:
            cli.show(Path("result"), view, **selectors)
        return run.call_args.args[0]

    def test_pod_screen_names_the_pod_once(self):
        # "api-gateway 파드 프로세스 보여 줘": rrudrok 1.0.1 said "Specify the Pod once".
        args = self.args("pod", pod="rs01-hildegard/api-gateway", section="tree")
        self.assertNotIn("--pod", args)
        self.assertEqual(args.count("rs01-hildegard/api-gateway"), 1)
        self.assertEqual(args[args.index("pod") + 1], "rs01-hildegard/api-gateway")

    def test_other_screens_still_filter_by_pod(self):
        args = self.args("sessions", pod="rs01-hildegard/api-gateway")
        self.assertEqual(args[args.index("--pod") + 1], "rs01-hildegard/api-gateway")


class IocTests(unittest.TestCase):
    def test_attack_reference_link_is_not_an_indicator(self):
        # "공개 IOC 뭐 있어?" listed attack.mitre.org (근거 1건): the ATT&CK screen's technique.url.
        evidence = [{"id": "E-1", "data": [{"technique": {"id": "T1496", "url": "https://attack.mitre.org/techniques/T1496/"},
                                            "status": "observed"}]},
                    {"id": "E-2", "data": [{"url": "http://pool.example-miner.net/job", "remote_host": "1.1.1.1"}]}]
        values = {item["value"] for item in extract_iocs(evidence)}
        self.assertNotIn("attack.mitre.org", values)
        self.assertIn("pool.example-miner.net", values)
        self.assertIn("1.1.1.1", values)


class AttackRowsTests(unittest.TestCase):
    def test_four_techniques_fit_without_their_rule_checks(self):
        # "공격 기법 보여 줘": 4 techniques, 11.4 KB with conditions → "4건 중 3건 표시".
        rows = [{"technique": {"id": f"T149{n}", "name": "x" * 40}, "status": "observed", "pod_name": "api-gateway",
                 "evidence_ids": ["a", "b"], "conditions": [{"check": "c" * 200}] * 12} for n in range(4)]
        kept, truncated = bounded(rows, 9000)
        self.assertTrue(truncated)
        self.assertEqual(len(kept), 4)
        self.assertNotIn("conditions", kept[0])
        self.assertEqual(kept[0]["evidence_ids"], ["a", "b"])


    def test_ten_chain_rows_fit_without_their_artifacts(self):
        # "연결 근거 보여 줘": 15 chains, 2.9 KB rows (data_artifacts, payload_summary) → "15건 중 8건 표시".
        rows = [{"chain_kind": "direct_peer_chain", "confidence": "HIGH", "src_pod_name": "api-gateway",
                 "data_artifacts": [{"path": "/tmp/x", "note": "a" * 500}], "payload_summary": "p" * 200,
                 "basis": "b" * 200} for _ in range(10)]
        kept, truncated = bounded(rows, 10000)
        self.assertTrue(truncated)
        self.assertEqual(len(kept), 10)
        self.assertEqual(kept[0], {"chain_kind": "direct_peer_chain", "confidence": "HIGH", "src_pod_name": "api-gateway"})


class WholeRunTests(unittest.TestCase):
    """A pod picked in an earlier question no longer narrows a question about the whole run."""

    def agent(self, question, named=False):
        calls = []
        agent = SimpleNamespace(state={"run_id": "r1", "question": question,
                                       "focus": {"pod": "uid-1", "pod_label": "rs01-hildegard/api-gateway"}},
                                targets={"pod": {"uid": "uid-1", "label": "rs01-hildegard/api-gateway", "run_id": "r1"}} if named else {},
                                calls=calls,
                                need_run=lambda: {"status": "clarification"})
        agent.call = lambda name, args: calls.append(args) or {
            "status": "ok", "evidence": {"id": "E-0123456789abcdef", "view": args["view"], "data": [],
                                         "digest": {"total": 0}}}
        return agent

    def test_whole_run_question_is_not_narrowed_and_says_so(self):
        # "전체 요약 보여 줘" after "api-gateway 파드 프로세스": the sessions screen was api-gateway's only.
        agent = self.agent("전체 요약 보여 줘")
        result = query_fixed.run(agent, RouteDecision("query", view="sessions"))
        self.assertNotIn("pod", agent.calls[0])
        text, _ = render_screen(result["evidence"])
        self.assertIn("run 전체를 봤습니다", text)
        self.assertNotIn("선택된 파드만 본 결과", text)
        self.assertEqual(agent.state["focus"]["pod"], "uid-1")  # still picked for the next question

    def test_follow_up_without_whole_run_words_stays_on_the_picked_pod(self):
        agent = self.agent("변조 흔적 보여 줘")
        query_fixed.run(agent, RouteDecision("query", view="drift"))
        self.assertEqual(agent.calls[0]["pod"], "uid-1")

    def test_a_pod_named_in_the_same_question_still_narrows_it(self):
        agent = self.agent("api-gateway 세션 전체 보여 줘", named=True)
        query_fixed.run(agent, RouteDecision("query", view="sessions"))
        self.assertEqual(agent.calls[0]["pod"], "uid-1")


class RelatedSearchTests(unittest.TestCase):
    def test_ld_so_preload_also_searches_shared_libraries(self):
        # "ld.so.preload 흔적 보여 줘": 0 rows; /usr/local/lib/libprocesshider.so was in drift.
        grounded = ground(plan({"view": "drift", "query": "ld.so.preload"}), "ld.so.preload 흔적 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "drift", "query": "ld.so.preload"},
                                               {"view": "drift", "query": ".so"}])
        self.assertIn("공유 라이브러리", grounded["adjusted"][-1])

    def test_other_questions_get_no_extra_search(self):
        grounded = ground(plan({"view": "drift"}), "변조 흔적 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "drift"}])
        self.assertNotIn("adjusted", grounded)

    def test_no_extra_screen_past_the_limit(self):
        screens = [{"view": "drift", "query": "preload"}, {"view": "pods"}, {"view": "summary"}]
        self.assertEqual(ground(plan(*screens), "preload 흔적이랑 파드 목록, 전체 요약")["screens"][:3], screens)


class ErrorTextTests(unittest.TestCase):
    def agent(self, answers, service):
        return InvestigationAgent(service, model_client=FakeModel(answers))

    def test_a_command_the_error_never_named_is_not_shown(self):
        # "stratum-mock 파드가 누구랑 통신했어?": the model told the analyst to run kubectl on a memory dump.
        service = FakeService()
        service.errors["get_result"] = "rrudrok exited 1: Error: Specify the Pod once, as a selector or with --pod"
        agent = self.agent([route(view="pods"),
                            "파드 이름을 지정하지 않아 오류가 났습니다. `kubectl get pods -n stratum-mock`로 확인하세요."], service)
        agent.handle("/use drive-1")
        result = agent.handle("파드 목록")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertNotIn("kubectl", result["message"])
        self.assertIn("Specify the Pod once", result["message"])

    def test_words_from_the_error_may_be_quoted(self):
        service = FakeService()
        service.errors["get_result"] = "rrudrok exited 1: Error: Specify the Pod once, as a selector or with --pod"
        agent = self.agent([route(view="pods"), "rrudrok가 파드를 한 번만 지정하라고(`--pod`) 거부했습니다."], service)
        agent.handle("/use drive-1")
        self.assertEqual(agent.handle("파드 목록")["answer_node"], "model")


class RoutedConditionTests(unittest.TestCase):
    class Service(FakeService):
        def call(self, name, args):
            if name not in ("get_result", "find_rows", "list_pods"):
                return super().call(name, args)
            self.calls.append((name, args))
            if name == "list_pods":
                return {"status": "ok", "truncated": False, "pods": [
                    {"uid": "uid-1", "label": "app/edge-worker-555", "state": "target", "dumps": 2}]}
            view = args["view"]
            data = []
            if view == "code":
                data = {"unit": {"unit_id": "u1", "name": "main.run", "host_pid": 72, "node_id": "node-a"},
                        "pseudocode": [{"line": 1, "text": "x = 1"}]}
            selector = {field: value for field, value in args.items() if field not in ("run_id", "view")}
            return {"status": "ok", "complete": True, "evidence": {
                "id": "E-0123456789abcdef", "view": view, "run_id": args["run_id"], "selector": selector,
                "data": data, "digest": {"total": int(bool(data))}}}

    def ask(self, question, *screens, mentions=None, need="show"):
        service = self.Service()
        model = FakeModel([route(view="none", mentions=mentions or {}),
                           json.dumps({"screens": screens, "need": need})])
        agent = InvestigationAgent(service, model_client=model)
        agent.handle("/use drive-1")
        result = agent.handle(question)
        self.assertEqual(len(model.messages), 2)
        self.assertIn("[메모]", model.messages[0][-1]["content"])
        self.assertIn("[도구 고르기]", model.messages[1][-1]["content"])
        return agent, result, [(name, args) for name, args in service.calls if name in ("get_result", "find_rows")]

    def test_preserve_compound_read_conditions_after_existing_picker(self):
        samples = [
            ("끝난 프로세스 중 edge-worker가 있어? 어느 노드에서 발견됐어?", "processes", "get_result",
             {"query": "edge-worker", "kind": "exited_slab"}),
            ("/var/tmp 변조 흔적 중에 PID 72와 연결된 항목이 있어?", "drift", "find_rows",
             {"pid": 72, "where": {"path": {"op": "under", "value": "/var/tmp"}, "host_pid": 72}}),
            ("복원된 HTTP 요청에 /api/report 경로가 있어?", "sessions", "find_rows",
             {"kind": "http", "where": {"path_or_uri": "/api/report"}}),
            ("/var/log/app.state 흔적이 아직 있어? 파일 상태와 캐시 여부를 알려 줘.", "files", "find_rows",
             {"where": {"path": {"op": "eq", "value": "/var/log/app.state"}}}),
        ]
        for question, view, tool, expected in samples:
            with self.subTest(question=question):
                _, result, calls = self.ask(question, {"view": view})
                self.assertEqual(result["status"], "ok")
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][0], tool)
                self.assertTrue(expected.items() <= calls[0][1].items())
                if view == "files":
                    self.assertNotIn("option", calls[0][1])

    def test_explicit_pod_name_survives_invalid_model_mention(self):
        _, result, calls = self.ask("edge-worker 파드에 worker 프로세스가 있어?", {"view": "pod", "section": "tree"},
                                    mentions={"pod": "app/not-said"})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(calls[0][1]["pod"], "uid-1")
        self.assertEqual((calls[0][1]["view"], calls[0][1]["query"]), ("processes", "worker"))

    def test_wrong_function_pid_does_not_become_follow_up_context(self):
        agent, result, calls = self.ask("edge-worker 파드의 PID 73에서 복원한 main.run 의사코드를 보여 줘.", {"view": "code"})
        self.assertEqual(calls[0][1]["pid"], 73)
        self.assertEqual(len(calls), 1)
        self.assertEqual(result.get("answer_state"), "mismatch")
        self.assertNotIn("함수 main.run", result["message"])
        self.assertIsNone(getattr(agent, "_code_followup", None))

    def test_excluded_pid_is_not_rebound_after_screen_selection(self):
        _, result, calls = self.ask("PID 73 말고 다른 프로세스의 main.run 의사코드를 보여 줘.", {"view": "code"})
        self.assertEqual(result["status"], "clarification")
        self.assertEqual(calls, [])

    def test_possessive_pod_reference_keeps_the_previously_confirmed_scope(self):
        service = self.Service()
        model = FakeModel([route(view="none"), json.dumps({"screens": [{"view": "code"}], "need": "show"})])
        agent = InvestigationAgent(service, model_client=model)
        agent.handle("/use drive-1")
        from agent.memo import remember_pod
        remember_pod(agent.state, "uid-1", "app/edge-worker-555")
        result = agent.handle("edge-worker의 PID 72에서 복원한 main.run 의사코드를 보여 줘.")
        code_args = next(args for name, args in service.calls if name == "get_result")
        self.assertEqual(result["status"], "ok")
        self.assertEqual((code_args["pid"], code_args["pod"]), (72, "uid-1"))
        self.assertEqual(len(model.messages), 2)

    def test_file_presence_and_read_use_two_scoped_views_without_codeact(self):
        with patch("agent.cells.query_codeact.run", side_effect=AssertionError("unneeded CodeAct")):
            _, result, calls = self.ask("run 전체에서 app-config.json 파일 흔적과 실제 읽기 기록을 각각 보여 줘.",
                                        {"view": "files"}, {"view": "activities"}, {"view": "open-files"}, need="investigate")
        self.assertEqual(result.get("answer_state"), "complete")
        self.assertEqual([args["view"] for _, args in calls], ["files", "activities"])
        self.assertEqual(calls[0][1]["where"]["path"], {"op": "basename", "value": "app-config.json"})
        self.assertEqual(calls[1][1]["kind"], "read")

    def test_answer_rejects_wrong_query_and_does_not_use_it_as_subject(self):
        agent = InvestigationAgent(self.Service(), model_client=FakeModel([]))
        result = agent.answer.assess({"status": "ok", "message": "unrelated",
                                      "query_requirements": [{"view": "files", "selector": {"query": "/expected"}}],
                                      "evidence": {"view": "files", "selector": {"query": "/other"}}})
        self.assertEqual(result["answer_state"], "mismatch")
        self.assertEqual(result["evidence"], [])
        self.assertNotIn("unrelated", result["message"])

    def test_answer_keeps_rows_from_a_limited_lookup(self):
        agent = InvestigationAgent(self.Service(), model_client=FakeModel([]))
        result = agent._answered("/tmp/test의 파일 흔적 보여 줘", {
            "status": "limited", "message": "조회 시간 한도에 도달했습니다.",
            "query_requirements": [{"view": "files", "selector": {"query": "/tmp/test"}}],
            "evidence": {"view": "files", "id": "E-0123456789abcdef", "selector": {"query": "/tmp/test"},
                         "digest": {"total": 1, "partial": True}, "data": [{"path": "/tmp/test"}]},
        })
        self.assertEqual(result["answer_state"], "partial")
        self.assertIn("조회 시간 한도", result["message"])
        self.assertIn("/tmp/test", result["message"])


class SocketOwnerTests(unittest.TestCase):
    question = "192.0.2.20에 연결된 소켓을 보여 줘. 소유 프로세스와 파드도 같이 보여 줘."
    screens = ({"view": "sockets", "query": "192.0.2.20"},
               {"view": "processes", "query": "192.0.2.20"}, {"view": "pods"})

    class Service(FakeService):
        # The process and Pod fields are on the same owner inside the socket row.
        owners = [{"comm": "worker", "host_pid": 61, "pod_name": "api-555", "pod_uid": "uid-1"}]
        complete = True
        truncated = False
        zero = False
        wrong_scope = False
        missing_evidence = False

        def call(self, name, args):
            if name != "find_rows":
                return super().call(name, args)
            self.calls.append((name, args))
            if self.missing_evidence:
                return {"status": "ok"}
            where = args["where"]
            row = {"src_ip": where.get("src_ip", "10.0.1.2"), "src_port": 46001,
                   "dst_ip": where.get("dst_ip", "10.0.1.3"), "dst_port": 8000,
                   "state": "ESTABLISHED", "protocol": "TCP", "owners": self.owners}
            selector = {key: value for key, value in args.items() if key not in ("run_id", "view")}
            if self.wrong_scope:
                selector = {**selector, "pod": "uid-other"}
            data = [] if self.zero else [row]
            return {"status": "ok" if self.complete else "limited",
                    "complete": self.complete, "matched": len(data), "evidence": {
                        "id": "E-0123456789abcdef", "view": "sockets", "run_id": args["run_id"],
                        "data": data, "selector": selector, "truncated": self.truncated,
                        "digest": {"total": len(data), "partial": not self.complete}}}

    def ask(self, service, *, question=None, screens=None, need="investigate", pinned=False):
        model = FakeModel([route(view="none"), json.dumps({"screens": screens or self.screens, "need": need})])
        agent = InvestigationAgent(service, model_client=model)
        agent.handle("/use drive-1")
        if pinned:
            agent.state["focus"] = {"pod": "uid-1", "pod_label": "app/api-555"}
        result = agent.handle(question or self.question)
        self.assertEqual(len(model.messages), 2)
        self.assertIn("[메모]", model.messages[0][-1]["content"])
        self.assertIn("[도구 고르기]", model.messages[1][-1]["content"])
        calls = [(name, args) for name, args in service.calls if name in ("get_result", "find_rows")]
        return result, calls

    def test_same_socket_row_satisfies_show_and_investigate(self):
        for need in ("show", "investigate"):
            with self.subTest(need=need), patch("agent.cells.query_codeact.run", side_effect=AssertionError("unneeded CodeAct")):
                result, calls = self.ask(self.Service(), need=need, pinned=True)
                self.assertEqual([name for name, _ in calls], ["find_rows"])
                args = calls[0][1]
                self.assertEqual(args["pod"], "uid-1")
                self.assertEqual(args["where"], {"dst_ip": "192.0.2.20", "state": {"op": "ne", "value": "LISTEN"}})
                self.assertEqual(result["answer_state"], "complete")
                self.assertEqual(result["answer_node"], "fixed")
                self.assertIn("worker pid 61 api-555", result["message"])

    def test_inbound_ipv6_uses_source_address_and_honors_protocol(self):
        result, calls = self.ask(
            self.Service(), question="[2001:db8::7]에서 들어온 TCP 소켓과 소유 프로세스 및 파드를 함께 알려줘.",
            screens=({"view": "sockets", "kind": "tcp"}, {"view": "pods"}))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][1]["kind"], "tcp")
        self.assertEqual(calls[0][1]["where"]["src_ip"], "2001:db8::7")
        self.assertNotIn("dst_ip", calls[0][1]["where"])

    def test_missing_owner_pod_and_truncated_rows_keep_scoped_evidence(self):
        for issue in ("empty_owners", "disjoint_owner_data", "truncated", "unfinished"):
            with self.subTest(issue=issue):
                service = self.Service()
                if issue == "empty_owners":
                    service.owners = []
                elif issue == "disjoint_owner_data":
                    service.owners = [{"host_pid": 61, "comm": "worker"}, {"pod_name": "other-pod"}]
                elif issue == "truncated":
                    service.truncated = True
                else:
                    service.complete = False
                result, calls = self.ask(service)
                self.assertEqual(len(calls), 1)
                self.assertEqual(result["status"], "limited")
                self.assertEqual(result["answer_state"], "partial")
                self.assertIn("192.0.2.20:8000", result["message"])
                self.assertIn("확인", result["message"])

    def test_complete_scoped_zero_is_distinct_from_missing_evidence(self):
        service = self.Service()
        service.zero = True
        result, calls = self.ask(service)
        self.assertEqual(len(calls), 1)
        self.assertEqual(result["answer_state"], "complete")
        self.assertIn("소켓 0건", result["message"])
        for issue in ("missing_evidence", "wrong_scope"):
            with self.subTest(issue=issue):
                service = self.Service()
                setattr(service, issue, True)
                result, calls = self.ask(service, pinned=True)
                self.assertEqual(len(calls), 1)
                self.assertEqual(result["status"], "unverified")
                self.assertEqual(result["answer_state"], "mismatch")
                self.assertNotIn("소켓 0건", result["message"])
                self.assertNotIn("worker pid", result["message"])

    def test_independent_clauses_and_explicit_screen_filters_are_not_pruned(self):
        samples = (
            ("192.0.2.20에 연결된 소켓과 소유 프로세스를 보여 줘. 프로세스 목록도 보여 줘.", self.screens),
            ("192.0.2.20에 연결된 소켓과 소유 프로세스를 보여 줘. 그 파드 상세도 보여 줘.", self.screens),
            ("192.0.2.20에 연결된 소켓 소유 프로세스와 변조를 엮어 원인을 알려 줘.", self.screens),
            ("192.0.2.20와 연결된 소켓과 소유 프로세스를 보여 줘.", self.screens),
            (self.question, ({"view": "sockets", "option": ["filters"]}, {"view": "processes"})),
            (self.question, ({"view": "sockets"}, {"view": "processes", "query": "worker"})),
            (self.question, ({"view": "sockets"}, {"view": "conntrack"})),
        )
        for question, screens in samples:
            with self.subTest(question=question, screens=screens):
                self.assertIsNone(_socket_owner_screen(screens, question))
        question = "192.0.2.20에 연결된 소켓과 소유 프로세스가 어떤 변조를 했는지 이어서 조사해 줘."
        with patch("agent.cells.query_codeact.run", return_value={"status": "ok", "message": "추가 조사"}) as run:
            _, calls = self.ask(self.Service(), question=question,
                                screens=({"view": "sockets"}, {"view": "drift"}))
        run.assert_called_once()
        self.assertEqual([args["view"] for _, args in calls], ["sockets", "drift"])


if __name__ == "__main__":
    unittest.main()

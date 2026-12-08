"""What went wrong on the RS01 dump (TeamTNT Hildegard, S3 t0, 12-01) and stays fixed.

Each test names the question or screen that misled the analyst on EC2."""
import hashlib
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agent.cells.query import ground
from mcp_server.ioc import extract_iocs
from mcp_server.rrudrok_cli import RrudrokCLI
from mcp_server.shaping import bounded
from agent import InvestigationAgent
from agent.cells import query_fixed
from agent.router import RouteDecision
from agent.screens import render_screen
from tests.test_answer import FakeModel, FakeService, pick, route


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
        agent = self.agent([route(), pick("pods"),
                            "파드 이름을 지정하지 않아 오류가 났습니다. `kubectl get pods -n stratum-mock`로 확인하세요."], service)
        agent.handle("/use drive-1")
        result = agent.handle("파드 목록")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertNotIn("kubectl", result["message"])
        self.assertIn("Specify the Pod once", result["message"])

    def test_tool_error_includes_the_flag_named_by_rrudrok(self):
        service = FakeService()
        service.errors["get_result"] = "rrudrok exited 1: Error: Specify the Pod once, as a selector or with --pod"
        agent = self.agent([route(), pick("pods")], service)
        agent.handle("/use drive-1")
        result = agent.handle("파드 목록")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("--pod", result["message"])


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
            if view == "processes" and "pid" in args:
                # One process per PID in this capture (agent/subject.py checks the model's PID).
                data = [{"host_pid": args["pid"], "node_id": "node-a", "process_key": f"{args['pid']}:1",
                         "comm": "edge-worker", "pod_uid": "uid-1", "pod_name": "edge-worker-555",
                         "pod_namespace": "app"}]
            if view == "code":
                data = {"unit": {"unit_id": "u1", "name": "main.run", "host_pid": 72, "node_id": "node-a"},
                        "pseudocode": [{"line": 1, "text": "x = 1"}]}
            selector = {field: value for field, value in args.items() if field not in ("run_id", "view")}
            evidence_key = hashlib.sha256(json.dumps(args, sort_keys=True).encode()).hexdigest()[:16]
            return {"status": "ok", "complete": True, "evidence": {
                "id": f"E-{evidence_key}", "view": view, "run_id": args["run_id"], "selector": selector,
                "data": data, "digest": {"total": int(bool(data))}}}

    def ask(self, question, *screens, mentions=None, need="show", target=None):
        service = self.Service()
        plan = {"screens": screens, "need": need, **({"target": target} if target else {})}
        model = FakeModel([route(view="none", mentions=mentions or {}), json.dumps(plan)])
        agent = InvestigationAgent(service, model_client=model)
        agent.handle("/use drive-1")
        result = agent.handle(question)
        self.assertEqual(len(model.messages), 2)
        self.assertIn("[메모]", model.messages[0][-1]["content"])
        self.assertIn("[도구 고르기]", model.messages[1][-1]["content"])
        return agent, result, [(name, args) for name, args in service.calls if name in ("get_result", "find_rows")]

    def test_explicit_pod_name_survives_invalid_model_mention(self):
        _, result, calls = self.ask("edge-worker 파드에 worker 프로세스가 있어?", {"view": "pod", "section": "tree"},
                                    mentions={"pod": "app/not-said"})
        self.assertEqual(result["status"], "ok")
        self.assertEqual(calls[0][1]["pod"], "uid-1")
        self.assertEqual((calls[0][1]["view"], calls[0][1].get("section")), ("pod", "tree"))  # the model's screen

    def test_wrong_function_pid_does_not_become_follow_up_context(self):
        agent, result, calls = self.ask("edge-worker 파드의 PID 73에서 복원한 main.run 의사코드를 보여 줘.", {"view": "code"},
                                        target={"from": "question", "pid": 73})
        lookup, code = calls
        self.assertEqual((lookup[1]["view"], lookup[1]["pid"]), ("processes", 73))
        self.assertEqual((code[1]["view"], code[1]["pid"], code[1]["node"]), ("code", 73, "node-a"))
        self.assertEqual(result.get("answer_state"), "mismatch")
        self.assertNotIn("함수 main.run", result["message"])
        self.assertIsNone(getattr(agent, "_code_followup", None))

    def test_a_pid_in_the_wording_is_not_bound_without_the_model(self):
        # 12-08: the model decides what the question is about. "PID 73 말고" with a
        # plan that names no process reads no PID out of the sentence.
        _, _, calls = self.ask("PID 73 말고 다른 프로세스의 main.run 의사코드를 보여 줘.", {"view": "code"})
        self.assertTrue(calls)
        self.assertTrue(all("pid" not in args for _, args in calls))

    def test_possessive_pod_reference_keeps_the_previously_confirmed_scope(self):
        service = self.Service()
        model = FakeModel([route(view="none"), json.dumps({"target": {"from": "question", "pid": 72},
                                                           "screens": [{"view": "code"}], "need": "show"})])
        agent = InvestigationAgent(service, model_client=model)
        agent.handle("/use drive-1")
        from agent.memo import remember_pod
        remember_pod(agent.state, "uid-1", "app/edge-worker-555")
        result = agent.handle("edge-worker의 PID 72에서 복원한 main.run 의사코드를 보여 줘.")
        code_args = next(args for name, args in service.calls if name == "get_result")
        self.assertEqual(result["status"], "ok")
        self.assertEqual((code_args["pid"], code_args["pod"]), (72, "uid-1"))
        # The function's owner is now the current subject for "얘"/"이거" next time.
        self.assertEqual(agent.state["memo"]["subject"]["pid"], 72)
        self.assertIn("[현재 조사 대상] 프로세스 edge-worker · PID 72 · 노드 node-a",
                      __import__("agent.memo", fromlist=["build"]).build(agent.state))
        self.assertEqual(len(model.messages), 2)

    def test_network_conclusion_precedes_artifacts_without_an_extra_model_call(self):
        class NetworkService(FakeService):
            def call(self, name, args):
                if name not in ("list_pods", "find_rows"):
                    return super().call(name, args)
                self.calls.append((name, args))
                if name == "list_pods":
                    return {"status": "ok", "truncated": False, "pods": [
                        {"uid": "uid-2", "label": "app/checkout-555", "state": "target",
                         "node": "node-a", "pod_ip": "10.0.1.2"}]}
                view = args["view"]
                rows = [{"orig_src_ip": "10.0.1.2", "orig_src_port": port, "orig_dst_ip": "192.0.2.9",
                         "orig_dst_port": 80, "protocol": "tcp"}
                        for port in (40001, 40002, 40003)] if view == "conntrack" else []
                selector = {key: value for key, value in args.items() if key not in ("run_id", "view")}
                return {"status": "ok", "complete": True, "matched": len(rows), "evidence": {
                    "id": f"E-{('sockets', 'conntrack', 'sessions', 'activities').index(view) + 1:016x}",
                    "run_id": args["run_id"], "view": view, "selector": selector,
                    "data": rows, "digest": {"total": len(rows)}}}

        service = NetworkService()
        model = FakeModel([route(view="none", mentions={"pod": "checkout"}),
                           json.dumps({"screens": [{"view": "sockets"}, {"view": "sessions"}], "need": "show",
                                       "intent": "network_delivery"})])
        agent = InvestigationAgent(service, model_client=model)
        agent.handle("/use drive-1")
        result = agent.handle("checkout에서 192.0.2.9로 나간 흔적을 보여 줘. TCP 연결, 복원된 HTTP 요청, 데이터 전송 중 어디까지 확인돼?")

        self.assertEqual(len(model.messages), 2)
        self.assertEqual([args["view"] for name, args in service.calls if name == "find_rows"],
                         ["sockets", "conntrack", "sessions", "activities"])
        self.assertEqual(result["answer_node"], "fixed")
        head, artifacts = result["message"].split("■ 소켓", 1)
        self.assertNotIn("이름 확인", head.splitlines()[0])
        for term in ("TCP", "3건", "HTTP", "전송"):
            self.assertIn(term, head)
        self.assertIn("1. tcp", artifacts)
        self.assertEqual(agent.state["memo"]["items"][0]["evidence_id"], "E-0000000000000002")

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

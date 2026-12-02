"""What went wrong on the RS01 dump (TeamTNT Hildegard, S3 t0, 12-01) and stays fixed.

Each test names the question or screen that misled the analyst on EC2."""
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


if __name__ == "__main__":
    unittest.main()

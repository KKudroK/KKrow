import json
import unittest
from unittest.mock import patch

from agent import InvestigationAgent
from agent.cells import query_codeact
from tests.test_memo import Model, Service, decision
from tests.test_query_codeact import code


def show(*screens):
    return json.dumps({"need": "show", "screens": list(screens)})


class ScopeService(Service):
    def call(self, name, args):
        if name not in ("get_result", "find_rows"):
            return super().call(name, args)
        self.calls.append((name, args))
        evidence = {"id": f"E-{len(self.calls):016x}", "view": args["view"], "selector": args,
                    "data": [], "digest": {"total": 0}}
        return {"status": "ok", "matched": 0, "evidence": evidence}


class PodScopeTests(unittest.TestCase):
    def make_agent(self, *responses):
        service = ScopeService()
        agent = InvestigationAgent(service, model_client=Model(*responses))
        agent.handle("/use w1-final")
        return agent, service

    def test_natural_pod_lookup_does_not_narrow_following_rs01_questions(self):
        agent, service = self.make_agent(
            decision(), show({"view": "pod", "section": "activities"}),
            decision(), show({"view": "sockets"}),
            decision(), show({"view": "activities"}, {"view": "files"}),
            decision(), show({"view": "drift"}),
        )
        self.assertEqual(agent.handle("billing 파드 행위 기록 보여 줘")["status"], "ok")
        self.assertEqual(service.calls[-1][1]["pod"], "uid-billing")
        for question, views in (
            ("169.254.169.254에 접속한 프로세스 있어?", ("sockets",)),  # the model's screen only (12-03)
            ("삭제한 파일 보여 줘", ("activities", "files")),
            ("/dev/shm 변조 흔적 보여 줘", ("drift",)),
        ):
            with self.subTest(question=question):
                start = len(service.calls)
                self.assertEqual(agent.handle(question)["status"], "ok")
                scoped = [args for name, args in service.calls[start:] if name in ("get_result", "find_rows")]
                self.assertEqual(tuple(args["view"] for args in scoped), views)
                self.assertTrue(all("pod" not in args for args in scoped))

    def test_explicit_pin_survives_one_turn_entity_reference_and_broad_query(self):
        agent, service = self.make_agent(
            decision(mentions={"pod": "billing"}), show({"view": "sessions"}),
            decision(), show({"view": "drift"}),
            decision(), show({"view": "drift"}),
            decision(), show({"view": "between"}),
        )
        agent.handle("/pod lab/report-api")
        result = agent.handle("billing 파드 세션 전체 보여 줘")
        self.assertIn("이 질문에서 지정한 파드", result["message"])
        self.assertEqual(service.calls[-1][1]["pod"], "uid-billing")
        agent.handle("/dev/shm 변조 흔적 보여 줘")
        self.assertEqual(service.calls[-1][1]["pod"], "uid-report")
        agent.handle("그 파드 변조 흔적 더 보여 줘")
        self.assertEqual(service.calls[-1][1]["pod"], "uid-billing")
        agent.handle("노드끼리 통신 관계 보여 줘")
        self.assertNotIn("pod", service.calls[-1][1])
        self.assertEqual(agent.state["focus"]["pod"], "uid-report")
        self.assertEqual(sum(name == "list_pods" for name, _ in service.calls), 1)

    def test_new_run_cannot_reuse_previous_pod_reference(self):
        agent, service = self.make_agent(decision(view="drift"))
        agent.handle("/pod lab/report-api")
        agent.handle("/use new-run")
        start = len(service.calls)
        result = agent.handle("그 파드 변조 흔적 더 보여 줘")
        self.assertEqual(result["status"], "clarification")
        self.assertNotIn("last_pod", agent.state["memo"])
        self.assertNotIn("get_result", [name for name, _ in service.calls[start:]])

    def test_planned_socket_read_keeps_the_picked_pod_and_the_question_ip(self):
        # 12-03: no sentence-triggered fallback; the model's sockets screen is read
        # in the picked pod, with the IP the question states.
        agent, service = self.make_agent(decision(), show({"view": "sockets"}))
        agent.handle("/pod lab/billing")
        result = agent.handle("169.254.169.254에 접속한 프로세스 있어?")
        name, args = service.calls[-1]
        self.assertEqual((name, args["view"], args["pod"], args["query"]),
                         ("get_result", "sockets", "uid-billing", "169.254.169.254"))
        self.assertIn("파드 lab/billing만", result["message"])

    def test_codeact_relay_inherits_resolved_pod_and_rejects_mismatched_scope(self):
        agent, service = self.make_agent(json.dumps(code()))
        agent.handle("/pod lab/billing")
        agent.state["question"] = "그 파드의 변조와 행위를 엮어서 봐 줘"
        service.audit = unittest.mock.Mock()

        def execute(source, run_id, relay):
            relay("find_rows", {"run_id": run_id, "view": "drift"})
            for view, pod in (("drift", "uid-report"), ("conntrack", "uid-billing")):
                result = relay("get_result", {"run_id": run_id, "view": view, "pod": pod})
                self.assertEqual(result["status"], "error")
            return {"status": "denied", "error": "test"}

        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = execute
            query_codeact.run(agent, None)
        scoped = [args for name, args in service.calls if name in ("get_result", "find_rows")]
        self.assertEqual(len(scoped), 1)
        self.assertEqual(scoped[0]["pod"], "uid-billing")


if __name__ == "__main__":
    unittest.main()

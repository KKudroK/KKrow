import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from agent.answer import AnswerNode
from agent.cells import query
from agent.query_answer import respond
from agent.router import RouteDecision


RUN = "analysis-example"
FIRST = "E-0123456789abcdef"
SECOND = "E-1234567890abcdef"


def _result(eid=FIRST, view="processes", *, count=1, selector=None):
    return {"status": "ok", "evidence": {
        "id": eid, "run_id": RUN, "view": view, "selector": selector or {},
        "digest": {"total": count, "shown": count},
        "data": [{"host_pid": 41, "comm": "worker", "node_id": "node-east"}] if count else [],
    }}


def _response(text="PID 41을 확인했습니다.", facts=None, counts=None):
    """The answer call: text and the values it cites."""
    return json.dumps({"text": text, "counts": counts or [],
                       "facts": ([{"evidence_id": FIRST, "path": "/0/host_pid", "value": 41}]
                                 if facts is None else facts)})


def _next(kind, lookup=None):
    """The step-choice call (12-08: separate from the answer)."""
    return json.dumps({"kind": kind, "lookup": lookup})


def _agent(*responses):
    agent = SimpleNamespace(state={"run_id": RUN, "question": "프로세스가 무엇인지 설명해 줘", "evidence": []},
                            targets={}, model=SimpleNamespace(chat=Mock(side_effect=responses)), step=Mock())
    agent.answer = AnswerNode(agent)
    return agent


class GroundedQueryAnswerTest(unittest.TestCase):
    def test_matching_facts_keep_the_original_artifact(self):
        agent = _agent(_response())
        result = _result()
        answer = respond(agent, {"need": "explain"}, result)
        self.assertEqual(answer["grounded_conclusion"], f"PID 41을 확인했습니다. [{FIRST}]")
        self.assertEqual(answer["evidence"], result["evidence"])
        self.assertEqual(agent.model.chat.call_count, 1)

    def test_pseudocode_explanation_cites_the_displayed_line(self):
        agent = _agent(_response("rax에 rbx를 대입합니다.", [
            {"evidence_id": FIRST, "path": "/L012/source", "value": "rax = rbx"},
        ]))
        agent._code_followup = SimpleNamespace(
            run_id=RUN, evidence_id=FIRST, unit_id="function-id", name="main.main", pid=41, node="node-east",
            partial=True, lines=((12, "rax = rbx"), (13, "rax = rcx")), operations=(),
        )
        result = {"status": "ok", "answer_mode": "code_followup", "unit_id": "function-id",
                  "evidence_ids": [FIRST], "facts": [{"evidence_id": FIRST, "path": "/pseudocode/11"}],
                  "message": "복원한 코드 [L012]"}
        answer = respond(agent, {"need": "explain"}, result)
        self.assertEqual(answer["grounded_conclusion"], f"rax에 rbx를 대입합니다. [{FIRST}] · L012")
        self.assertEqual(answer["facts"], result["facts"])
        self.assertNotIn("rax = rcx", agent.model.chat.call_args.args[0][1]["content"])

    def test_wrong_value_or_prior_turn_citation_cannot_replace_the_artifact(self):
        for eid, value in [(FIRST, 99), (SECOND, 41)]:
            with self.subTest(eid=eid, value=value):
                agent = _agent(_response(facts=[{"evidence_id": eid, "path": "/0/host_pid", "value": value}]))
                agent.state["evidence"] = [{"id": SECOND}]
                self.assertNotIn("grounded_conclusion", respond(agent, {"need": "explain"}, _result()))

    def test_wrong_scope_is_removed_before_the_model_is_called(self):
        result = _result(view="conntrack", selector={"kind": "tcp", "where": {"orig_dst_ip": "192.0.2.21"}})
        result["answer_checks"] = [{
            "role": "tcp_conntrack", "run_id": RUN, "view": "conntrack", "status": "ok", "count": 1,
            "complete": True, "evidence_id": FIRST, "selector": {"kind": "tcp", "where": {"orig_dst_ip": "192.0.2.22"}},
        }]
        agent = _agent()
        answer = respond(agent, {"need": "explain", "intent": "network_delivery"}, result)
        self.assertEqual(answer["status"], "unverified")
        agent.model.chat.assert_not_called()

    def test_scoped_zero_count_and_transfer_limit(self):
        result = _result(view="activities", count=0, selector={"kind": "send", "where": {"object_label": "192.0.2.22"}})
        result["answer_checks"] = [{
            "role": "send_activity", "run_id": RUN, "view": "activities", "status": "ok", "count": 0,
            "complete": True, "evidence_id": FIRST, "selector": result["evidence"]["selector"],
        }]
        claims = [{"evidence_id": FIRST, "role": "send_activity", "state": "empty", "count": 0}]
        agent = _agent(_response("전송 행위 기록은 조회 범위에서 0건입니다.", facts=[], counts=claims))
        proposed = {"need": "explain", "intent": "network_delivery"}
        self.assertIn("grounded_conclusion", respond(agent, proposed, result))
        bad = _agent(_response("유출에 성공했습니다.", facts=[], counts=claims))
        self.assertNotIn("grounded_conclusion", respond(bad, proposed, result))
        assumed = _agent(_response("전송 행위 기록은 조회 범위에서 0건입니다.", facts=[], counts=claims))
        limited = {**result, "answer_checks": [{**result["answer_checks"][0], "complete": False}]}
        self.assertNotIn("grounded_conclusion", respond(assumed, proposed, limited))

    def test_followup_uses_same_observed_process_and_node_once(self):
        lookup = {"view": "open-files", "evidence_id": FIRST, "path": "/0/host_pid"}
        agent = _agent(_next("follow_up", lookup), _response())
        follow_up = Mock(return_value=_result(SECOND, "open-files"))
        result = respond(agent, {"need": "investigate"}, _result(), follow_up=follow_up)
        follow_up.assert_called_once_with({"view": "open-files", "where": {
            "host_pid": 41, "node_id": "node-east",
        }})
        self.assertEqual(len(result["evidence"]), 2)
        self.assertEqual(agent.model.chat.call_count, 2)

    def test_query_executes_one_same_run_followup_through_the_actual_dispatch(self):
        lookup = {"view": "open-files", "evidence_id": FIRST, "path": "/0/host_pid"}
        agent = _agent(_next("follow_up", lookup), _response())
        agent.offline = False
        agent.state["focus"] = {"pod": "ns/selected-pod"}
        predicates = {"host_pid": 41, "node_id": {"op": "eq", "value": "node-east"}}
        decision = RouteDecision("query", plan={"need": "investigate", "screens": [{"view": "processes"}]})
        agent._decision = decision
        agent.call = Mock(side_effect=[
            _result(selector={"pod": "ns/selected-pod"}),
            {**_result(SECOND, "open-files", selector={"pod": "ns/selected-pod", "where": predicates}),
             "complete": True, "matched": 1},
        ])
        answer = query.run(agent, decision)
        calls = agent.call.call_args_list
        self.assertEqual([call.args[0] for call in calls], ["get_result", "find_rows"])
        self.assertEqual(calls[1].args[1]["run_id"], RUN)
        self.assertEqual(calls[1].args[1]["pod"], "ns/selected-pod")
        self.assertEqual(calls[1].args[1]["where"], predicates)
        self.assertEqual(agent.model.chat.call_count, 2)
        self.assertIn("grounded_conclusion", answer)

    def test_followup_cannot_choose_an_unrelated_source_or_private_screen(self):
        for lookup in ({"view": "secrets", "evidence_id": FIRST, "path": "/0/host_pid"},
                       {"view": "sockets", "evidence_id": SECOND, "path": "/0/host_pid"},
                       {"view": "sockets", "evidence_id": FIRST, "path": "/0/not_real"}):
            with self.subTest(lookup=lookup):
                agent = _agent(_next("follow_up", lookup), _response())
                follow_up = Mock()
                answer = respond(agent, {"need": "investigate"}, _result(), follow_up=follow_up)
                follow_up.assert_not_called()
                # A follow-up that cannot be read is no reason to leave the question unanswered.
                self.assertIn("grounded_conclusion", answer)

    def test_codeact_requires_a_live_selection_and_positive_evidence(self):
        for plan, count, allowed in [("explain", 1, False), ("investigate", 0, False), ("investigate", 1, True)]:
            with self.subTest(plan=plan, count=count):
                # Without CodeAct on offer there is no step choice: the one call writes the answer.
                agent = _agent(_next("codeact") if allowed else _response())
                codeact = Mock(return_value={"status": "limited"})
                respond(agent, {"need": plan}, _result(count=count), codeact=codeact)
                self.assertEqual(codeact.call_count, int(allowed))
                self.assertEqual(agent.model.chat.call_count, 1)

    def test_choosing_the_step_and_writing_the_answer_are_separate_calls(self):
        agent = _agent(_next("answer"), _response())
        answer = respond(agent, {"need": "investigate"}, _result(), follow_up=Mock())
        self.assertIn("grounded_conclusion", answer)
        step, write = [call.args for call in agent.model.chat.call_args_list]
        self.assertIn("다음 할 일", step[0][0]["content"])
        self.assertEqual(set(step[1]["properties"]), {"kind", "lookup"})
        self.assertIn("[답변 원칙]", write[0][0]["content"])
        self.assertEqual(set(write[1]["properties"]), {"text", "facts", "counts"})

    def test_explanation_prompts_are_korean_and_share_one_policy(self):
        import inspect
        from agent import answer, query_answer
        self.assertIn(answer.ANSWER_POLICY, answer._ANSWER_SYSTEM)
        self.assertIn(answer.ANSWER_POLICY, query_answer._SYSTEM)
        source = inspect.getsource(query_answer)
        self.assertEqual(source.count("+ ANSWER_POLICY"), 3)  # explanation, its check, the row answer
        for english in ("Answer in Korean", "Decide whether", "natural Korean"):
            self.assertNotIn(english, source)


if __name__ == "__main__":
    unittest.main()

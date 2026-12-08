import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from agent import InvestigationAgent
from agent.cells.query import parse_plan
from agent.grounded import explain_previous, observations, purpose_sources
from agent.query_answer import respond_checked


RUN = "sample-s3"
PROCESS_EID = "E-aaaaaaaaaaaaaaaa"
ACTIVITY_EID = "E-bbbbbbbbbbbbbbbb"
SESSION_EID = "E-cccccccccccccccc"
PROCESS = {"host_pid": 42, "process_key": "42:100", "comm": "worker-very-lon", "node_id": "a",
           "exe_path": "/tmp/worker-very-long", "parent_comm": "starter", "ppid": 20}


def result(view, rows, eid=PROCESS_EID, *, total=None, run_id=RUN, **digest):
    envelope = {"view": view, "run_id": run_id, "id": eid, "data": rows, "selector": {"limit": 10},
                "digest": {"total": len(rows) if total is None else total, "shown": len(rows), **digest}, "truncated": False}
    return {"status": "ok", "evidence": envelope}


def plan(intent, screens=(), **options):
    return {"screens": [{"view": view} for view in screens], "need": "explain", "intent": intent, **options}


def route(query_plan):
    return json.dumps({"route": "query", "plan": query_plan})


class GroundedTurnsTests(unittest.TestCase):
    def setUp(self):
        config = SimpleNamespace(model=SimpleNamespace(confidence_threshold=0.6, model_answer=True))
        self.service = SimpleNamespace(config=config, call=Mock())
        self.model = Mock()
        self.agent = InvestigationAgent(self.service, model_client=self.model)
        self.agent.state.update(run_id=RUN, catalog={"cases": [], "runs": [], "pods": {}})

    def test_provenance_uses_same_run_receipt_and_skips_reads_and_answer_model(self):
        with patch.object(self.agent.answer, "_model_answer", return_value=None):
            self.agent._finish("worker-very-long 정보 보여 줘", result("processes", [PROCESS]))
        self.model.chat.side_effect = [route(plan("provenance", basis="previous")), route(plan("provenance", basis="previous"))]
        with patch.object(self.agent.answer, "_model_answer") as generic:
            reply = self.agent.handle("그건 어떻게 알아낸 거야?")
            self.assertIn("실행 파일 경로 /tmp/worker-very-long", reply["message"])
            self.assertIn("수행 목적을 확인하려면", reply["message"])
            self.assertEqual(reply["evidence_ids"], [PROCESS_EID])
            self.agent._set_run("different-capture")
            stale = self.agent.handle("근거를 보여줘")
            self.assertEqual(stale["status"], "clarification")
            self.assertNotIn(PROCESS_EID, stale["message"])
            generic.assert_not_called()
        self.assertEqual(self.model.chat.call_count, 2)
        self.service.call.assert_not_called()

    def test_process_read_requires_exact_owner_before_adding_behavior(self):
        self.agent.state["question"] = "worker-very-long PID 42는 무슨 작업을 해?"
        def response(name, args):
            if name == "get_result":
                return result("processes", [PROCESS])
            self.assertEqual(name, "find_rows")
            self.assertEqual(args["node"], "a")
            self.assertEqual(args["where"], {"subject_kind": "process", "subject_id": "42:100"})
            rows = [{"node_id": "a", "subject_kind": "process", "subject_id": "42:100", "verb": "open", "object_label": "example"},
                    {"node_id": "b", "subject_kind": "process", "subject_id": "42:100", "verb": "send", "object_label": "outside"}]
            return result("activities", rows, ACTIVITY_EID)
        self.service.call.side_effect = response
        sources, claims = purpose_sources(self.agent, plan("process_purpose", ["activities"], process_pid=42))
        self.assertEqual([claim["node"] for claim in claims], ["a", "a"])
        self.assertEqual(claims[-1]["path"], "/0")
        self.assertNotIn("outside", str(sources))
        self.assertEqual(self.service.call.call_count, 2)

    def test_role_group_uses_only_exact_owners_and_reuses_its_evidence_on_followup(self):
        self.agent.scoped_process_evidence = True
        self.agent.state["question"] = "worker-very-long은 무슨 작업을 해?"
        members = [PROCESS, {**PROCESS, "node_id": "b"},
                   {**PROCESS, "node_id": "c", "exe_path": "/tmp/unrelated"}]
        owners = [{"node_id": node, "process_key": "42:100"} for node in ("a", "b")]
        data = {"owners": 2, "code_calls": [{"caller": "main.main", "callee": "job.run", "owners": 2}],
                "sockets": [{"protocol": "tcp", "state": "ESTABLISHED", "count": 2,
                             "sent_owners": 2, "received_owners": 1}]}
        behavior = result("process_behavior", data, ACTIVITY_EID)
        behavior["evidence"]["selector"] = {"owners": owners}
        self.service.call.side_effect = [{**result("processes", members), "complete": True}, behavior]
        chosen = plan("process_purpose", ["activities", "code"], process_name="worker-very-long", basis="current")
        source, claims = purpose_sources(self.agent, chosen)

        self.service.call.assert_called_with("process_behavior", {"run_id": RUN, "owners": owners})
        self.assertEqual([claim["view"] for claim in claims[:2]], ["code", "sockets"])
        self.assertEqual(claims[0]["process_key"], "")
        self.model.chat.return_value = json.dumps({"claims": ["C3"], "explanation": ""})
        reply = respond_checked(self.agent, chosen, source, claims)
        self.assertIn("main.main → job.run", reply["checked_lead"])
        self.assertIn("ESTABLISHED", reply["checked_lead"])
        self.agent._finish(self.agent.state["question"], reply)
        self.service.call.reset_mock()

        followup = explain_previous(self.agent, plan("provenance", basis="previous", process_name="worker-very-long"))
        self.assertIn(ACTIVITY_EID, followup["evidence_ids"])
        self.assertIn("main.main → job.run", followup["message"])
        self.service.call.assert_not_called()

    def test_role_group_does_not_read_a_partial_owner_list(self):
        self.agent.scoped_process_evidence = True
        self.agent.state["question"] = "worker-very-long은 무슨 작업을 해?"
        self.service.call.return_value = {**result("processes", [PROCESS], total=20), "complete": False}
        reply, claims = purpose_sources(self.agent, plan("process_purpose", ["code"], process_name="worker-very-long"))
        self.assertEqual(reply["status"], "clarification")
        self.assertFalse(claims)
        self.service.call.assert_called_once()

    def test_numbered_provenance_binds_the_row_not_just_the_evidence_envelope(self):
        rows = [{"remote_endpoint": "10.1.2.3:8080", "protocol": "http"},
                {"remote_endpoint": "10.5.6.7:443", "protocol": "tls"}]
        with patch.object(self.agent.answer, "_model_answer", return_value=None):
            self.agent._finish("세션을 보여줘", result("sessions", rows, SESSION_EID))
        self.model.chat.return_value = json.dumps({"route": "query", "refs": ["#2"],
                                                  "plan": plan("provenance", basis="previous")})
        response = self.agent.handle("두 번째 항목을 어떤 근거에서 봤어?")
        self.assertIn("10.5.6.7:443", response["message"])
        self.assertNotIn("10.1.2.3:8080", response["message"])
        self.assertEqual(response["checked_claims"][0]["path"], "/1")
        self.model.chat.assert_called_once()
        self.service.call.assert_not_called()

    def test_partial_incident_read_reports_private_peer_and_skips_generic_model(self):
        peer = {"node_id": "a", "remote_endpoint": "10.1.2.3:8080", "protocol": "http",
                "source_kind": "go_http_client", "direction": "outbound", "endpoint_scopes": {"remote_endpoint": "private"}}
        self.service.call.return_value = result("sessions", [peer], SESSION_EID, total=3413, partial=True, known_total=True)
        self.model.chat.side_effect = [route(plan("incident_assessment", ["sessions"])),
                                       json.dumps({"claims": ["C1"], "explanation": ""})]
        with patch.object(self.agent.answer, "_model_answer") as generic:
            reply = self.agent.handle("침해라고 볼 증거가 모였어?")
            generic.assert_not_called()
        self.assertIn("공격 유형이나 인과관계를 확정할 수 없습니다", reply["message"])
        self.assertIn("10.1.2.3:8080 (사설 IP)", reply["message"])
        self.assertEqual(self.model.chat.call_count, 2)

    def test_source_pointer_and_classification_remain_on_the_same_row(self):
        rows = [{"indicator_value": "123.245.9.147", "source_table": "sockets", "source_key": "[REDACTED]",
                 "source_ref": {"table": "sockets", "row_id": "0xff"}, "node_id": "a"}]
        (observation,) = observations(result("indicators", rows), RUN)
        self.assertEqual(observation["path"], "/0")
        self.assertIn("출처 키 0xff", observation["label"])
        self.assertNotIn("[REDACTED]", observation["label"])

    def test_scoped_preview_is_only_rendered_to_analyst(self):
        data = {"status": "ok", "answer_mode": "scoped_memory", "grounded_conclusion": "관측 개수",
                "message": "출처 메타데이터", "analyst_previews": "bounded excerpt"}
        with patch.object(self.agent.answer, "_model_answer") as generic:
            displayed, _ = self.agent.answer.compose("통신 본문 보여줘", data)
            generic.assert_not_called()
        self.assertIn("bounded excerpt", displayed)
        self.assertEqual(self.agent.answer.lead, "관측 개수")

    def test_no_blank_untyped_read_and_no_cross_run_receipt(self):
        with self.assertRaises(ValueError):
            parse_plan(json.dumps({"screens": [], "need": "show"}), combined=True)
        with self.assertRaises(ValueError):
            parse_plan(json.dumps(plan("provenance", compare="s0")), combined=True)

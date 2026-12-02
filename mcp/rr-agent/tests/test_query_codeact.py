from __future__ import annotations

import copy
import json
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from agent import InvestigationAgent
from agent.cells import query_codeact
from agent.router import ModelError
from agent.evidence import EvidenceValidationError, evidence_catalog, render_verified_facts


EVIDENCE_ID = "E-1111111111111111"
PROBE = "r = get_result(view='pods', limit=3)\ne = r['evidence']\nprint(e['id'], e['data'], e['truncated'])"


class SequenceModel:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.calls = []

    def chat(self, messages, schema):
        self.calls.append((copy.deepcopy(messages), copy.deepcopy(schema)))
        return json.dumps(next(self.responses))


def code(source=PROBE):
    return {"kind": "code", "code": source, "answer": ""}


def final(answer=f"MEDIUM [{EVIDENCE_ID}]"):
    return {"kind": "final", "code": "", "answer": answer}


class CodeActTests(unittest.TestCase):
    def make_agent(self, responses, tool_result=None):
        result = tool_result if tool_result is not None else {
            "status": "ok", "evidence": {"id": EVIDENCE_ID,
            "data": {"confidence": "MEDIUM", "wire": "unobserved"}, "truncated": False}}
        service = SimpleNamespace(
            config=SimpleNamespace(sandbox=SimpleNamespace(image="rr-codeact-runner:1", timeout_s=60,
                max_calls=30, max_iterations=8, output_bytes=4096)),
            call=Mock(return_value=result), audit=SimpleNamespace(record=Mock()))
        model = SequenceModel(responses)
        agent = InvestigationAgent(service, model_client=model)
        agent.state.update(run_id="run-one", question="선택한 결과의 근거를 조사해 줘")
        return agent, model, service

    @staticmethod
    def query_in_sandbox(source, run_id, relay):
        # Model code is never executed on the host; emulate only the scoped relay.
        if source != PROBE:
            raise AssertionError("Unexpected model-generated code")
        result = relay("get_result", {"run_id": run_id, "view": "pods", "limit": 3})
        return {"status": "ok", "output": json.dumps(result), "output_truncated": False}

    def test_first_final_still_fails_closed_without_executing_code(self):
        agent, model, _ = self.make_agent([final()])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(result["observations"], [])
        self.assertEqual(model.calls[0][1]["properties"]["kind"]["enum"], ["code"])
        sandbox.return_value.execute.assert_not_called()

    def test_real_scoped_evidence_unlocks_final_and_documents_wrapper(self):
        agent, model, service = self.make_agent([code(), final()])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = self.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["message"], f"MEDIUM [{EVIDENCE_ID}]")
        self.assertEqual(model.calls[0][1]["properties"]["kind"]["enum"], ["code"])
        self.assertEqual(model.calls[1][1]["properties"]["kind"]["enum"], ["code", "final"])
        prompt = model.calls[0][0][0]["content"]
        for text in ("evidence.data", "find_rows('drift', where=", "e['id']", "r['matched']", "The first step must be code"):
            self.assertIn(text, prompt)
        self.assertIn("there is no filters argument", prompt.lower())
        self.assertIn("option=['filters']", prompt)
        service.call.assert_called_once_with("get_result", {"run_id": "run-one", "view": "pods", "limit": 3})
        sandbox.return_value.execute.assert_called_once()
        self.assertEqual(sandbox.call_args.kwargs["max_calls"], 30)

    def test_printed_or_prior_evidence_does_not_unlock_final(self):
        agent, model, _ = self.make_agent([code("print('MEDIUM')"), final()])
        agent.call("get_result", {"run_id": "run-one", "view": "summary"})
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.return_value = {"status": "ok", "output": f"MEDIUM [{EVIDENCE_ID}]"}
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(model.calls[1][1]["properties"]["kind"]["enum"], ["code"])

    def test_failed_tool_response_does_not_unlock_final(self):
        agent, model, _ = self.make_agent([code(), final()], {"status": "error", "error": "query failed"})
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = self.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(model.calls[1][1]["properties"]["kind"]["enum"], ["code"])

    def test_silent_tool_error_is_sanitized_feedback_for_model_repair(self):
        bad_code = "get_result(view='summary', filters=[{'pod':'pods','remaining':'evidence'}])"
        agent, model, service = self.make_agent([code(bad_code), code(), final()])
        good_result = service.call.return_value
        service.call.side_effect = [
            {"status": "error", "error": "Unexpected keyword 'filters' at /evidence/private/case token=synthetic-token"},
            good_result]

        def silent_first_query(source, run_id, relay):
            if source == bad_code:
                relay("get_result", {"run_id": run_id, "view": "summary", "filters": [{"pod": "pods", "remaining": "evidence"}]})
                return {"status": "ok", "output": "\n\n"}
            return self.query_in_sandbox(source, run_id, relay)

        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = silent_first_query
            result = query_codeact.run(agent, None)
        feedback = model.calls[1][0][-1]["content"]
        self.assertIn("Unexpected keyword", feedback)
        self.assertIn("filters", feedback)
        self.assertIn("tool_results", feedback)
        self.assertNotIn("/evidence/private", feedback)
        self.assertNotIn("synthetic-token", feedback)
        self.assertEqual(model.calls[1][1]["properties"]["kind"]["enum"], ["code"])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(service.call.call_count, 2)

    def test_tool_response_feedback_stays_inside_observation_and_message_budgets(self):
        agent, model, _ = self.make_agent([code(), final()], {"status": "error", "error": "도구실패" * 3000})

        def silent_query(source, run_id, relay):
            self.query_in_sandbox(source, run_id, relay)
            return {"status": "ok", "output": "가" * 3000, "output_truncated": True}

        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = silent_query
            result = query_codeact.run(agent, None)
        feedback = model.calls[1][0][-1]["content"]
        self.assertLessEqual(len(feedback.encode("utf-8")), 2048)
        payload = json.loads(feedback.split(": ", 1)[1])
        self.assertLessEqual(len(payload["observation"].encode("utf-8")), 1600)
        self.assertTrue(payload["observation_truncated"])
        self.assertIn("도구실패", payload["observation"])
        self.assertEqual(result["status"], "unverified")

    def test_repeated_actual_import_failure_stops_after_two_executions(self):
        generated = "import get_result, extract_iocs\nextract_iocs(summary)"
        agent, model, service = self.make_agent([code(generated), code(generated)])
        execution = {"status": "error", "output": "Traceback:\nModuleNotFoundError: No module named 'get_result'\n"}
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.return_value = execution
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "limited")
        self.assertEqual(result["reason"], "repeated_execution")
        self.assertEqual(sandbox.return_value.execute.call_count, 2)
        self.assertEqual(len(result["observations"]), 2)
        service.call.assert_not_called()
        prompt = model.calls[0][0][0]["content"]
        self.assertIn("never import them", prompt)
        self.assertIn("extract_iocs() accepts no positional arguments", prompt)
        feedback = json.loads(model.calls[1][0][-1]["content"].split(": ", 1)[1])
        self.assertEqual(feedback["trusted_execution"]["status"], "error")
        self.assertIn("predefined Python globals", feedback["trusted_guidance"])
        self.assertIn("ModuleNotFoundError", feedback["observation"])

    def test_same_code_with_new_real_tool_observations_continues(self):
        last_id = "E-3333333333333333"
        agent, model, service = self.make_agent([code(), code(), code(), final(f"MEDIUM [{last_id}]")])
        service.call.side_effect = [
            {"status": "ok", "evidence": {"id": "E-" + str(i) * 16,
             "data": {"confidence": "MEDIUM", "sequence": i}, "truncated": False}}
            for i in (1, 2, 3)]

        def silent_new_observation(source, run_id, relay):
            relay("get_result", {"run_id": run_id, "view": "pods", "limit": 3})
            return {"status": "ok", "output": "\n\n"}

        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = silent_new_observation
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["message"], f"MEDIUM [{last_id}]")
        self.assertEqual(sandbox.return_value.execute.call_count, 3)
        self.assertEqual(service.call.call_count, 3)

    def test_execution_guidance_and_escaped_observation_share_valid_json_budget(self):
        shaped = {"status": "error", "error": "host error" * 100,
                  "tool_results": [{"tool": "get_result", "result": {"status": "error", "error": '\\"\n가' * 3000}}], "output": "x" * 5000}
        message = query_codeact._feedback_message({"output_truncated": True}, shaped)
        self.assertLessEqual(len(message.encode("utf-8")), 2048)
        feedback = json.loads(message.split(": ", 1)[1])
        self.assertLessEqual(len(feedback["observation"].encode("utf-8")), 1600)
        self.assertTrue(feedback["observation_truncated"])
        self.assertEqual(feedback["trusted_execution"]["status"], "error")
        self.assertIn("extract_iocs() accepts no positional", feedback["trusted_guidance"])

    def test_invalid_citation_gets_one_bounded_repair_after_real_query(self):
        agent, model, _ = self.make_agent([code(), final(f"Confirmed HIGH [{EVIDENCE_ID}]"), final()])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = self.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["message"], f"MEDIUM [{EVIDENCE_ID}]")
        self.assertIn("failed evidence validation", model.calls[2][0][-1]["content"])
        self.assertLessEqual(len(model.calls[2][0]), 6)

    def test_repeated_invented_claim_remains_unverified(self):
        invented = final(f"Confirmed HIGH [{EVIDENCE_ID}]")
        agent, model, _ = self.make_agent([code(), invented, invented])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = self.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(len(model.calls), 3)

    def test_generation_budget_still_uses_utf8_bytes(self):
        agent, _, _ = self.make_agent([code("#" + "가" * 1400)])
        with patch("sandbox.host.CodeActSandbox") as sandbox, self.assertRaises(ModelError):
            query_codeact.run(agent, None)
        sandbox.return_value.execute.assert_not_called()


class EvidenceFactsTests(unittest.TestCase):
    @staticmethod
    def observation(data, *, truncated=False, **metadata):
        return {"status": "ok", "evidence": {"id": EVIDENCE_ID, "run_id": "run-one",
            "view": "sessions", "selector": {"limit": 1, "offset": 0},
            "truncated": truncated, "data": data, **metadata}}

    @staticmethod
    def facts(*paths):
        return [{"evidence_id": EVIDENCE_ID, "path": path} for path in paths]

    def test_scalar_facts_read_actual_values_and_keep_caveats(self):
        observation = self.observation([{"comm": "k3s-server", "host_pid": 1624,
            "present": False, "missing": None, "confidence": "MEDIUM", "wire": "unobserved",
            "reconstruction_status": "partial_content"}], interpretation="presence does not establish causality")
        result = render_verified_facts(self.facts("/0/comm", "/0/host_pid", "/0/present", "/0/missing"),
                                       [observation], "run-one")
        text = result["message"]
        for value in ("k3s-server", "1624", "false", "null", "MEDIUM", "unobserved", "partial_content", EVIDENCE_ID):
            self.assertIn(value, text)
        self.assertIn("조회 범위: limit=1, offset=0", text)
        self.assertNotIn("HIGH", text)

    def test_paths_and_source_are_checked_without_model_values(self):
        observation = self.observation([{"comm": "actual"}])
        bad_facts = [[{"evidence_id": "E-9999999999999999", "path": "/0/comm"}],
                     [{"evidence_id": EVIDENCE_ID, "path": "/0/comm", "value": "invented"}]]
        for path in ("/../comm", "/-1/comm", "/01/comm", "/0/missing", "/0/comm/x", "/~2bad", "/1/comm"):
            bad_facts.append(self.facts(path))
        for facts in bad_facts:
            with self.subTest(facts=facts), self.assertRaises(EvidenceValidationError):
                render_verified_facts(facts, [observation], "run-one")
        with self.assertRaises(EvidenceValidationError):
            render_verified_facts(self.facts("/0/comm"), [dict(observation, status="error")], "run-one")
        observation["evidence"]["run_id"] = "another-run"
        with self.assertRaises(EvidenceValidationError):
            render_verified_facts(self.facts("/0/comm"), [observation], "run-one")

    def test_empty_result_is_limited_to_the_returned_selector(self):
        result = render_verified_facts(self.facts(""), [self.observation([], truncated=True)], "run-one")
        self.assertIn("부재를 판정할 수 없습니다", result["message"])
        self.assertNotIn("0건", result["message"])
        self.assertIn("전체 결과를 나타내지 않습니다", result["message"])
        self.assertNotIn("세션이 없습니다", result["message"])
        complete = render_verified_facts(self.facts(""), [self.observation([])], "run-one")
        self.assertIn("이번 조회 범위에서 0건", complete["message"])
        with self.assertRaises(EvidenceValidationError):
            render_verified_facts(self.facts("/0/comm"), [self.observation([])], "run-one")

    def test_pointer_escaping_and_terminal_control_values(self):
        result = render_verified_facts(self.facts("/a~1b~0c"),
            [self.observation({"a/b~c": "one\n\x1b[31m"})], "run-one")
        self.assertIn("one\\n\\u001b[31m", result["message"])
        self.assertNotIn("\x1b", result["message"])

    def test_conflicting_ids_are_not_silently_overwritten(self):
        with self.assertRaisesRegex(EvidenceValidationError, "conflicting_evidence_id"):
            render_verified_facts(self.facts("/0/comm"), [self.observation([{"comm": "a"}]),
                self.observation([{"comm": "b"}])], "run-one")

    def test_fact_catalog_has_only_existing_paths_and_stays_bounded(self):
        data = [{"drift_id": "drift:44", "comm": "networkd-dispat", "size_bytes": None,
                 **{("long_" + "가" * 100 + str(i)): i for i in range(20)}}]
        catalog = evidence_catalog([self.observation(data)], "run-one")
        paths = catalog[0]["paths"]
        self.assertIn("/0/drift_id", paths)
        self.assertNotIn("/0/process_key", paths)
        self.assertNotIn("/0/byte_length", paths)
        self.assertLessEqual(len(json.dumps(catalog, ensure_ascii=False).encode()), 900)
        shaped = {"status": "ok", "tool_results": [{"tool": "get_result", "result": self.observation(data)}],
                  "output": "가" * 5000}
        message = query_codeact._feedback_message({}, shaped, run_id="run-one")
        self.assertLessEqual(len(message.encode()), 2048)
        self.assertIn("evidence_catalog", message)

    def test_codeact_uses_checked_facts_and_never_displays_free_claim(self):
        structured = {"kind": "final", "code": "", "answer": "invented HIGH causal result",
                      "facts": self.facts("/confidence")}
        agent, _, service = CodeActTests().make_agent([code(), structured])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = CodeActTests.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["answer_mode"], "verified_facts")
        self.assertIn("MEDIUM", result["message"])
        self.assertNotIn("invented", result["message"])
        self.assertNotIn("HIGH", result["message"])
        service.call.assert_called_once()

    def test_bad_final_fields_get_one_repair_then_precise_failure(self):
        bad = {"kind": "final", "code": "", "answer": "", "facts": self.facts("/missing")}
        agent, model, service = CodeActTests().make_agent([code(), bad, bad])
        with patch("sandbox.host.CodeActSandbox") as sandbox:
            sandbox.return_value.execute.side_effect = CodeActTests.query_in_sandbox
            result = query_codeact.run(agent, None)
        self.assertEqual(result["status"], "unverified")
        self.assertEqual(result["reason"], "pointer_missing")
        self.assertIn("도구 조회는 성공", result["message"])
        self.assertIn("pointer_missing", model.calls[2][0][-1]["content"])
        rejected = [call for call in service.audit.record.call_args_list if call.kwargs.get("status") == "rejected"]
        self.assertEqual(len(rejected), 2)


if __name__ == "__main__":
    unittest.main()

"""Model wording is bounded by the current turn’s structured evidence."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from agent.answer import AnswerNode, _ANSWER_BYTES, _answer_catalog, answer_problems, first_line, lead_answer
from agent.code_followup import _Source, answer_routed

SCREEN = """■ 소켓 (query=198.51.100.77) [E-a746650426977789]
소켓 6건
1. TCP · 10.244.1.2:42160 → 198.51.100.77:3333 · ESTABLISHED · compute-worker pid 6190 storefront-gateway-6dc6bf7df8-mpbfp
2. TCP · 10.244.3.2:49524 → 198.51.100.77:3333 · ESTABLISHED · compute-worker pid 6262 order-processor-7fcb4b9cb6-rpnnt"""


def envelope(view, total, rows=(), unfiltered=None, **extra):
    digest = {"total": total, "rows": list(rows)}
    if unfiltered is not None:
        digest["unfiltered_total"] = unfiltered
    return {"view": view, "id": "E-0123456789abcdef", "digest": digest, **extra}


def activity(i):
    return {"subject_label": f"proc{i} pid {8400 + i}", "verb": "send", "object_label": f"tcp:45.9.150.{i}:80",
            "temporal_state": "residual"}


class AnswerProblemsTests(unittest.TestCase):
    def test_a_long_answer_in_several_lines_passes(self):
        text = ("네, 198.51.100.77:3333에 연결된 소켓이 6건 있습니다. 모두 ESTABLISHED 상태입니다.\n"
                "- compute-worker pid 6190 (storefront-gateway-6dc6bf7df8-mpbfp)\n"
                "- compute-worker pid 6262 (order-processor-7fcb4b9cb6-rpnnt)")
        self.assertEqual(answer_problems(text, SCREEN, "198.51.100.77에 접속한 프로세스 전부 보여 줘"), [])

    def test_each_value_not_in_the_results_is_named(self):
        text = "소켓 6건이 있습니다. 그중 compute-worker 8건이 채굴 풀에 붙어 있습니다. pid 9999도 보입니다."
        self.assertEqual(answer_problems(text, SCREEN, "q"),
                         ["'8건/개': 결과에 없는 건수입니다.", "'9999': 결과에 없는 값입니다."])

    def test_success_claims_and_evidence_ids_are_named(self):
        self.assertEqual(answer_problems("198.51.100.77로 유출했습니다.", SCREEN, "q"),
                         ["'유출했': 결과에 이 단정의 근거가 없습니다."])
        self.assertEqual(answer_problems("소켓 6건 [E-a746650426977789]", SCREEN, "q"),
                         ["'E-a746650426977789': 근거 번호는 앱이 답 아래에 붙입니다."])

    def test_list_numbers_are_not_values(self):
        text = "통신 6건입니다.\n1. compute-worker pid 6190\n2. compute-worker pid 9999\n3. compute-worker pid 6262"
        self.assertEqual(answer_problems(text, SCREEN, "q"), ["'9999': 결과에 없는 값입니다."])

    def test_unicode_dashes_in_names_are_plain_dashes(self):
        text = "compute\u2011worker pid 6190이 storefront\u2011gateway\u20116dc6bf7df8\u2011mpbfp에 있습니다."
        self.assertEqual(answer_problems(text, SCREEN, "q"), [])

    def test_nothing_is_a_problem(self):
        self.assertEqual(answer_problems("", SCREEN, "q"), ["답이 비어 있습니다."])
        self.assertEqual(answer_problems(None, SCREEN, "q"), ["답이 비어 있습니다."])


class Model:
    def __init__(self, *replies):
        self.replies, self.seen = list(replies), []

    def chat(self, messages, schema=None):
        self.seen.append((messages, schema))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return json.dumps(reply, ensure_ascii=False)


def make_agent(model, *, enabled=True, plan=None, router_messages=None):
    router = SimpleNamespace(last_turn={"question": "q", "messages": router_messages} if router_messages else None)
    return SimpleNamespace(
        model=model, offline=False, step=Mock(), query_plan=plan or {"need": "explain"},
        router=router, state={"run_id": "rs01-s3", "route": "query", "evidence": []}, targets={}, call=Mock(),
        service=SimpleNamespace(config=SimpleNamespace(
            model=SimpleNamespace(model_answer=enabled, num_ctx=65536),
            limits=SimpleNamespace(max_rows=100, approval_ttl_s=300))))


def result(*rows, view="processes", total=None, **fields):
    source = envelope(view, len(rows) if total is None else total, data=list(rows), run_id="rs01-s3", **fields)
    return {"status": "ok", "evidence": source}


def reply(text, *refs, kind="observation"):
    return {"sentences": [{"kind": kind, "text": text, "refs": list(refs)}]}


class ModelAnswerTests(unittest.TestCase):
    def test_wide_rows_keep_the_execution_source_and_drift_kind_in_answer_evidence(self):
        from agent.query_answer import _data_sample

        for view, fields in (("processes", {"exec_layer": "tmpfs", "exec_backing_path": "/dev/shm/check"}),
                             ("drift", {"drift_kind": "encrypted_artifact"})):
            row = {**dict.fromkeys((f"detail_{n}" for n in range(20)), 0), **fields}
            source = result(row, view=view)["evidence"]
            entry = _answer_catalog({source["id"]: source})["R2"]["data"]
            for projected in (entry, _data_sample(row)):
                with self.subTest(view=view):
                    self.assertEqual({key: projected.get(key) for key in fields}, fields)

    def test_an_answer_uses_only_current_refs_but_preserves_router_prefix(self):
        router = [{"role": "system", "content": "guide"}, {"role": "user", "content": "q"},
                  {"role": "assistant", "content": "{}"}]
        model = Model(reply("compute-worker의 PID는 6190입니다.", "R2"))
        agent = make_agent(model, router_messages=router)
        answer = AnswerNode(agent)
        evidence = result({"comm": "compute-worker", "host_pid": 6190})
        self.assertEqual(answer._model_answer("q", evidence), "compute-worker의 PID는 6190입니다.")
        messages, schema = model.seen[0]
        self.assertEqual(messages[:-1], router)
        self.assertNotIn("more", schema["properties"])
        payload = json.loads(messages[-1]["content"].rsplit("\n\n", 1)[1])
        self.assertEqual(payload["references"]["R2"]["path"], "/0")
        self.assertEqual(answer.references, [{"evidence_id": evidence["evidence"]["id"], "path": "/0"}])

    def test_disallowed_feedback_missing_or_mixed_values_can_retry_once(self):
        bad_replies = (
            reply("The following values were not found. 결과를 확인합니다.", "R2"),
            reply("자세히 보려면 sudo kkrow를 실행하세요.", "R2"),
            reply("일반적으로 조사하는 편이 좋습니다.", "R2"),
            reply("app-a의 PID는 9999입니다.", "R2"),
            reply("app-a의 PID는 413입니다.", "R2"),
            reply("app-a의 PID는 413입니다.", "R2", "R3"),
            reply("모든 프로세스의 PID는 412입니다.", "R2"),
            reply("app-a의 PID는 412입니다.", "R999"),
        )
        for bad in bad_replies:
            with self.subTest(bad=bad):
                model = Model(bad, reply("app-a의 PID는 412입니다.", "R2"))
                answer = AnswerNode(make_agent(model))
                evidence = result({"comm": "app-a", "host_pid": 412}, {"comm": "app-b", "host_pid": 413})
                self.assertEqual(answer._model_answer("PID 9999 설명", evidence), "app-a의 PID는 412입니다.")
                self.assertEqual(len(model.seen), 2)
                first, retry = (entry[0][-1]["content"] for entry in model.seen)
                self.assertTrue(retry.startswith(first + "\n"))
                self.assertNotIn(bad["sentences"][0]["text"], retry)

    def test_rejected_final_answer_cannot_reach_screen_or_dialogue_lead(self):
        bad = reply("PID 9999가 확인됐습니다.", "R2")
        model = Model(bad, bad)
        answer = AnswerNode(make_agent(model))
        text, source = answer.compose("프로세스가 무엇인지 설명해 줘", result({"comm": "worker", "host_pid": 412}))
        self.assertEqual(source, "fixed")
        self.assertNotIn("9999", text)
        self.assertNotIn("9999", answer.lead)
        self.assertIn("PID", text.upper())
        self.assertIn("조회 결과만 표시합니다.", text)
        self.assertEqual(answer.references, [])
        self.assertEqual(len(model.seen), 2)

    def test_interpretation_is_visibly_separate_from_observation(self):
        model = Model(reply("net.DialTimeout을 호출하는 쪽으로 해석됩니다.", "R2", kind="interpretation"))
        answer = AnswerNode(make_agent(model))
        evidence = result({"name": "net.DialTimeout"}, view="code")
        self.assertEqual(answer._model_answer("무엇을 하나요?", evidence),
                         "해석: net.DialTimeout을 호출하는 쪽으로 해석됩니다.")

    def test_function_purpose_uses_the_exact_current_unit_and_its_calls(self):
        model = Model(reply("net.DialTimeout을 호출하는 함수로 해석됩니다.", "R1", kind="interpretation"))
        agent = make_agent(model)
        agent._code_followup = _Source(run_id="rs01-s3", evidence_id="E-0123456789abcdef", unit_id="func:1",
                                       name="main.probe", process="worker", node="node-a", pid=21,
                                       partial=False, lines=((1, "func main.probe()"),), operations=(), flow=None,
                                       calls=("net.DialTimeout",))
        writer = AnswerNode(agent)
        evidence = answer_routed(agent, {"kind": "purpose"})
        text, _ = writer.compose("이 함수는 무슨 함수야?", evidence)
        self.assertTrue(text.startswith("해석: net.DialTimeout을 호출하는 함수로 해석됩니다."))
        payload = json.loads(model.seen[0][0][-1]["content"].rsplit("\n\n", 1)[1])
        self.assertEqual(payload["references"]["R1"]["data"]["calls"], ["net.DialTimeout"])
        self.assertEqual(writer.references[0]["evidence_id"], agent._code_followup.evidence_id)
        self.assertIsNone(writer._model_answer("다른 함수는?", {**evidence, "unit_id": "func:2"}))
        self.assertEqual(len(model.seen), 1)

    def test_partial_count_is_not_an_exact_claim(self):
        source = result({"comm": "worker"}, total=30)["evidence"]
        source["digest"].update(partial=True)
        catalog = _answer_catalog({source["id"]: source})
        self.assertEqual(catalog["R1"]["data"]["state"], "lower_bound")
        model = Model(reply("프로세스 30건입니다.", "R1"), reply("프로세스 30건 이상입니다.", "R1"))
        answer = AnswerNode(make_agent(model))
        self.assertEqual(answer._model_answer("확인 범위를 설명", {"status": "limited", "evidence": source}),
                         "프로세스 30건 이상입니다.")

    def test_bound_applies_without_native_paging_and_excludes_other_runs(self):
        evidence = result(*(activity(i) for i in range(1, 81)), view="activities", total=2000)
        wrong = result({"subject_label": "different-run"}, view="activities")["evidence"]
        wrong["id"] = "E-1111111111111111"
        wrong["run_id"] = "old-run"
        evidence["evidence"] = [evidence["evidence"], wrong]
        model = Model({"sentences": []})
        agent = make_agent(model)
        self.assertIsNone(AnswerNode(agent)._model_answer("어떤 동작인가요?", evidence))
        agent.call.assert_not_called()
        payload = json.loads(model.seen[0][0][-1]["content"].rsplit("\n\n", 1)[1])
        refs = payload["references"]
        self.assertLessEqual(sum(row["kind"] == "row" for row in refs.values()), 24)
        self.assertLessEqual(len(json.dumps(refs, ensure_ascii=False, separators=(",", ":")).encode()), _ANSWER_BYTES)
        self.assertNotIn("different-run", str(refs))

    def test_fixed_list_count_and_operational_messages_use_no_answer_model(self):
        model = Model()
        agent = make_agent(model, plan={"need": "show", "screens": [{"view": "sockets"}]})
        answer = AnswerNode(agent)
        evidence = result({"protocol": "tcp"}, view="sockets", total=16, selector={"destination_scope": "public"})
        text, source = answer.compose("공인 목적지 소켓 목록 보여 줘", evidence)
        self.assertIn("16건", text)
        self.assertEqual(source, "fixed")
        text, _ = answer.compose("공인 목적지 소켓 몇 개야?", evidence)
        self.assertTrue(text.startswith("소켓(공인 목적지 기준) 16건"))
        clarifying = {"status": "clarification", "message": "어떤 PID인지 지정해 주세요."}
        self.assertEqual(answer.compose("그것", clarifying)[0], clarifying["message"])
        approval = {"id": "one", "action": "cleanup", "details": {"target": "reports"}}
        self.assertIn("300초", answer.compose("정리해", {"status": "approval_required", "approval": approval})[0])
        self.assertEqual(answer.compose("/use rs01", {"status": "ok", "command": True, "message": "run 선택"})[0], "run 선택")
        self.assertEqual(answer.compose("조사", {"status": "ok", "answer_mode": "verified_facts",
                                                  "message": "확인한 행위 24건"})[0], "확인한 행위 24건")
        self.assertEqual(model.seen, [])


class LeadAnswerTests(unittest.TestCase):
    """The code-written answer when the model gives nothing usable."""

    def test_a_list_question_gets_a_count_and_the_first_rows(self):
        row = {"drift_kind": "writable_container_artifact", "path": "/tmp/telemetry-heartbeat", "host_pid": 4434}
        text = lead_answer("/tmp 변조 흔적 보여 줘", {"ask": "list"}, {"status": "ok", "evidence": [envelope("drift", 1, [row])]})
        self.assertTrue(text.startswith("변조 흔적 1건입니다"), text)

    def test_an_empty_lookup_says_so_with_the_unfiltered_count(self):
        result = {"status": "ok", "evidence": [envelope("sockets", 0, unfiltered=1775)]}
        self.assertEqual(lead_answer("누구야?", {"ask": "list"}, result), "이 조건으로 찾은 소켓은 없습니다(조건 없이 보면 1775건).")

    def test_distinct_indicator_count_uses_groups_only_when_requested(self):
        for selector in ({"distinct": True}, {"option": ["distinct"]}, {}):
            with self.subTest(selector=selector):
                evidence = result(view="indicators", total=8, selector=selector)
                expected = "고유 지표 8개" if selector else "지표 8건"
                self.assertTrue(first_line("몇 개야?", {"ask": "count"}, evidence).startswith(expected))
                self.assertTrue(lead_answer("보여 줘", {"ask": "list"}, evidence).startswith(expected))


if __name__ == "__main__":
    unittest.main()

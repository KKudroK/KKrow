"""12-04: every question ends at the answer node, and the model answers it from what came back."""
import json
import unittest
from types import SimpleNamespace
from unittest import mock

from agent.answer import AnswerNode, answer_input, checked_answer, lead_answer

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


class CheckedAnswerTests(unittest.TestCase):
    def test_a_long_answer_in_several_lines_is_kept_whole(self):
        text = ("네, 198.51.100.77:3333에 연결된 소켓이 6건 있습니다. 모두 ESTABLISHED 상태입니다.\n"
                "- compute-worker pid 6190 (storefront-gateway-6dc6bf7df8-mpbfp)\n"
                "- compute-worker pid 6262 (order-processor-7fcb4b9cb6-rpnnt)")
        self.assertEqual(checked_answer(text, SCREEN, "198.51.100.77에 접속한 프로세스 전부 보여 줘"), (text, 0))

    def test_only_sentences_with_values_not_in_the_results_go(self):
        text = "소켓 6건이 있습니다. 그중 compute-worker 8건이 채굴 풀에 붙어 있습니다. pid 9999도 보입니다."
        self.assertEqual(checked_answer(text, SCREEN, "q"), ("소켓 6건이 있습니다.", 2))

    def test_success_claims_and_evidence_ids_go(self):
        self.assertEqual(checked_answer("198.51.100.77로 유출했습니다.", SCREEN, "q"), (None, 1))
        self.assertEqual(checked_answer("소켓 6건 [E-a746650426977789]", SCREEN, "q"), (None, 1))

    def test_a_list_item_keeps_its_number_or_goes_whole(self):
        text = "통신 6건입니다.\n1. compute-worker pid 6190\n2. compute-worker pid 9999\n3. compute-worker pid 6262"
        self.assertEqual(checked_answer(text, SCREEN, "q"),
                         ("통신 6건입니다.\n1. compute-worker pid 6190\n3. compute-worker pid 6262", 1))

    def test_unicode_dashes_in_names_are_plain_dashes(self):
        text = "compute\u2011worker pid 6190이 storefront\u2011gateway\u20116dc6bf7df8\u2011mpbfp에 있습니다."
        self.assertEqual(checked_answer(text, SCREEN, "q"),
                         ("compute-worker pid 6190이 storefront-gateway-6dc6bf7df8-mpbfp에 있습니다.", 0))

    def test_nothing_is_none(self):
        self.assertEqual(checked_answer("", SCREEN, "q"), (None, 0))
        self.assertEqual(checked_answer(None, SCREEN, "q"), (None, 0))


class AnswerInputTests(unittest.TestCase):
    def test_the_whole_result_goes_in(self):
        text = answer_input("q", {"screens": [{"view": "sockets", "query": "198.51.100.77", "kind": None}]},
                            {}, SCREEN, 6000)
        self.assertIn('"query": "198.51.100.77"', text)
        self.assertNotIn("kind", text)
        self.assertIn("compute-worker pid 6262", text)

    def test_only_a_result_past_the_context_window_loses_its_last_rows(self):
        rows = "\n".join(f"{i}. TCP · row {i} " + "x" * 60 for i in range(1, 40))
        rendered = "■ 소켓\n소켓 39건\n종류: TCP 39\n" + rows
        text = answer_input("q", None, {}, rendered, 800)
        self.assertIn("소켓 39건", text)
        self.assertIn("1. TCP · row 1 ", text)
        self.assertNotIn("39. TCP · row 39", text)
        self.assertRegex(text, r"행 \d+줄은 모델 입력 한도 때문에 생략")


class Model:
    """Replies in order; records each request and its schema."""

    def __init__(self, *replies):
        self.replies, self.seen = list(replies), []

    def chat(self, messages, schema=None):
        self.seen.append((messages, schema))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return json.dumps(reply, ensure_ascii=False)


def make_agent(model, *, enabled=True, router_messages=None, prefix=None, calls=None):
    turn = {"question": "q", "messages": router_messages} if router_messages else None
    router = SimpleNamespace(last_turn=turn, prefix=(lambda: prefix) if prefix is not None else None)
    agent = SimpleNamespace(
        model=model, offline=False, step=lambda text: None, query_plan={"screens": [{"view": "activities"}]},
        router=router, state={"run_id": "rs01-s3", "route": "query", "evidence": []}, targets={},
        call=(lambda name, args: {"status": "error"}) if calls is None else (lambda name, args: _call(calls, name, args)),
        service=SimpleNamespace(config=SimpleNamespace(
            model=SimpleNamespace(model_answer=enabled, num_ctx=8192),
            limits=SimpleNamespace(max_rows=100, approval_ttl_s=300))))
    return agent


def _call(calls, name, args):
    calls.append((name, dict(args)))
    if name == "get_result":
        start = args["offset"]
        rows = [activity(i) for i in range(start + 1, min(start + args["limit"], 24) + 1)]
    else:
        rows = [activity(i) for i in range(1, min(args["limit"], 24) + 1)]
    return {"status": "ok", "evidence": envelope("activities", 24, data=rows, run_id="rs01-s3")}


class ModelAnswerTests(unittest.TestCase):
    def answer(self, agent, result=None, question="q"):
        result = result or {"status": "ok", "evidence": [envelope("sockets", 6, [{"proto": "TCP"}])]}
        return AnswerNode(agent)._model_answer(question, result, SCREEN)

    def test_the_answer_continues_the_router_conversation(self):
        router = [{"role": "system", "content": "guide"}, {"role": "user", "content": "q"},
                  {"role": "assistant", "content": "{}"}]
        model = Model({"answer": "소켓 6건이 있습니다."})
        self.assertEqual(self.answer(make_agent(model, router_messages=router)), ("소켓 6건이 있습니다.", ""))
        messages, schema = model.seen[0]
        self.assertEqual(messages[:3], router)
        self.assertTrue(messages[3]["content"].startswith("[답변]"))
        self.assertIn("compute-worker pid 6262", messages[3]["content"])
        self.assertNotIn("more", schema["properties"])  # nothing more to read on this screen

    def test_without_a_router_turn_the_router_prefix_still_leads(self):
        model = Model({"answer": "소켓 6건이 있습니다."})
        self.answer(make_agent(model, prefix=[{"role": "system", "content": "guide"}]))
        self.assertEqual(model.seen[0][0][0], {"role": "system", "content": "guide"})

    def test_a_dropped_sentence_is_counted_in_the_reply(self):
        model = Model({"answer": "소켓 6건이 있습니다. pid 9999가 열었습니다."})
        self.assertEqual(self.answer(make_agent(model))[0],
                         "소켓 6건이 있습니다.\n※ 결과에서 확인되지 않는 값이 들어간 문장 1개는 뺐습니다.")

    def test_off_or_failing_model_gives_none(self):
        model = Model()
        self.assertIsNone(self.answer(make_agent(model, enabled=False)))
        self.assertEqual(model.seen, [])
        self.assertIsNone(self.answer(make_agent(Model(RuntimeError("timeout")))))

    def test_the_model_asks_for_the_next_rows_and_answers_after_reading_them(self):
        calls = []
        first = [activity(i) for i in range(1, 11)]
        env = envelope("activities", 24, data=first, run_id="rs01-s3",
                        selector={"pod": "pod:payment", "limit": 10, "offset": 0, "target_only": True,
                                  "exclude_namespace": ["monitoring", "infra"]})
        model = Model({"answer": "", "more": [1]}, {"answer": "proc12가 45.9.150.12:80으로 보냈습니다.", "more": []})
        answer, extra = self.answer(make_agent(model, calls=calls), {"status": "ok", "evidence": [env]},
                                    question="payment 파드 행위 전부 보여 줘")
        self.assertEqual(answer, "proc12가 45.9.150.12:80으로 보냈습니다.")
        self.assertEqual(calls, [("get_result", {"run_id": "rs01-s3", "view": "activities", "pod": "pod:payment",
                                                  "limit": 10, "offset": 10, "target_only": True,
                                                  "exclude_namespace": ["monitoring", "infra"]})])
        self.assertIn("추가 행 11~20번째 (전체 24건 중 20건 봄, 화면 1)", extra)
        self.assertIn("proc12", extra)
        second, schema = model.seen[1]
        self.assertEqual(second[-2]["role"], "assistant")
        self.assertTrue(second[-1]["content"].startswith("[추가 행]"))
        self.assertIn("more", schema["properties"])  # rows 21-24 are still there
        self.assertIn("1) 행위 전체 24건 중 10건 봄", "\n".join(m["content"] for m in model.seen[0][0]))

    def test_a_search_result_pages_by_asking_for_more_rows(self):
        calls = []
        env = envelope("activities", 24, data=[activity(i) for i in range(1, 11)], run_id="rs01-s3",
                       selector={"where": {"object": "45.9.150"}, "fields": [], "limit": 10, "exclude_namespace": "infra"})
        model = Model({"answer": "", "more": [1]}, {"answer": "proc11도 있습니다.", "more": []})
        answer, extra = self.answer(make_agent(model, calls=calls), {"status": "ok", "evidence": [env]},
                                    question="45.9.150으로 보낸 행위 모두 찾아 줘")
        self.assertEqual(calls[0][0], "find_rows")
        self.assertEqual(calls[0][1]["limit"], 20)
        self.assertEqual(calls[0][1]["exclude_namespace"], "infra")
        self.assertNotIn("fields", calls[0][1])
        self.assertIn("· proc11 pid 8411 → ", extra)
        self.assertNotIn("45.9.150.10:80", extra)  # rows 1-10 are not repeated
        self.assertIn("추가 행 11~20번째", extra)

    def test_no_rows_back_means_answer_from_what_was_seen(self):
        env = envelope("activities", 24, data=[activity(i) for i in range(1, 11)], run_id="rs01-s3",
                       selector={"limit": 10, "offset": 0})
        agent = make_agent(Model({"answer": "", "more": [1]}, {"answer": "본 행으로는 소켓 6건입니다."}), calls=[])
        agent.call = lambda name, args: {"status": "error"}
        self.assertEqual(self.answer(agent, {"status": "ok", "evidence": [env]}, question="행위 전부 보여 줘"),
                         ("본 행으로는 소켓 6건입니다.", ""))
        last, schema = agent.model.seen[1]
        self.assertIn("추가 행을 가져오지 못했습니다", last[-1]["content"])
        self.assertNotIn("more", schema["properties"])


class MoreRowsGateTests(unittest.TestCase):
    def env(self):
        return envelope("activities", 24, data=[activity(i) for i in range(1, 11)], run_id="rs01-s3",
                        selector={"limit": 10, "offset": 0})

    def test_a_list_question_is_answered_from_the_visible_rows(self):
        model = Model({"answer": "소켓 6건입니다."})
        AnswerNode(make_agent(model, calls=[]))._model_answer("파드 목록 보여 줘", {"status": "ok", "evidence": [self.env()]}, SCREEN)
        self.assertNotIn("more", model.seen[0][1]["properties"])

    def test_an_answer_written_with_more_is_kept_and_no_rows_are_read(self):
        calls = []
        model = Model({"answer": "소켓 6건입니다.", "more": [1]})
        got = AnswerNode(make_agent(model, calls=calls))._model_answer(
            "행위 전부 보여 줘", {"status": "ok", "evidence": [self.env()]}, SCREEN)
        self.assertEqual((got, calls, len(model.seen)), (("소켓 6건입니다.", ""), [], 1))


class EveryQuestionTests(unittest.TestCase):
    """The model answers every question; what came back stays under the answer."""

    def compose(self, result, *replies, question="q"):
        model = Model(*replies)
        agent = make_agent(model, calls=[])
        return AnswerNode(agent).compose(question, result), model

    def test_stored_indicator_counts_reach_the_model_and_ground_its_answer(self):
        row = {"indicator_kind": "ip", "indicator_value": "45.9.148.108",
               "reputation": {"last_analysis_stats": {"malicious": 8, "suspicious": 0, "harmless": 48, "undetected": 36}}}
        result = {"status": "ok", "evidence": [envelope("indicators", 1, data=[row])]}
        answer = "45.9.148.108의 VirusTotal 판정은 악성 8건, 의심 0건, 정상 48건, 미탐지 36건입니다."
        (text, source), model = self.compose(result, {"answer": answer + " 악성 판정이 88건입니다."},
                                             question="저장된 IoC 평판을 알려 줘")
        self.assertIn("malicious=8개 suspicious=0개 harmless=48개 undetected=36개", model.seen[0][0][-1]["content"])
        self.assertIn("표시된 행 중 저장된 평판이 있는 지표 1건", text)
        self.assertEqual(source, "grounded")
        self.assertTrue(text.startswith(answer))
        self.assertNotIn("88건", text)

    def test_a_question_back_gets_the_models_answer_first(self):
        (text, source), model = self.compose({"status": "clarification", "message": "어떤 PID를 조회할지 하나 지정해 주세요."},
                                             {"answer": "PID를 하나 골라 주시면 그 프로세스만 보겠습니다."})
        self.assertEqual(text, "PID를 하나 골라 주시면 그 프로세스만 보겠습니다.\n\n어떤 PID를 조회할지 하나 지정해 주세요.")
        self.assertEqual(source, "grounded")

    def test_an_approval_request_keeps_the_exact_prompt_under_the_answer(self):
        result = {"status": "approval_required", "approval": {"id": "one", "action": "cleanup",
                                                             "details": {"target": "reports"}}}
        (text, _), model = self.compose(result, {"answer": "보고서 폴더 정리는 승인이 필요합니다."})
        self.assertTrue(text.startswith("보고서 폴더 정리는 승인이 필요합니다.\n\n"))
        self.assertIn("300초 안에 답하지 않으면 승인이 만료됩니다.", text)

    def test_codeact_facts_and_lookup_errors_are_answered_too(self):
        (text, _), _ = self.compose({"status": "ok", "answer_mode": "verified_facts", "message": "행위 24건 [E-0123456789abcdef]"},
                                    {"answer": "행위 24건이 확인됐습니다."})
        self.assertEqual(text, "행위 24건이 확인됐습니다.\n\n행위 24건 [E-0123456789abcdef]")
        (text, _), _ = self.compose({"status": "error", "error": "rrudrok timed out"},
                                    {"answer": "조회가 끝나지 않았습니다. 범위를 좁혀 다시 물어봐 주세요."})
        self.assertTrue(text.startswith("조회가 끝나지 않았습니다."))

    def test_a_what_kind_of_function_question_asks_for_the_role_first(self):
        result = {"status": "ok", "answer_mode": "code_followup", "code_question": "purpose",
                  "message": "main.main [E-0123456789abcdef]\n호출하는 함수: net.DialTimeout\n문자열: \"198.51.100.77:3333\""}
        (text, _), model = self.compose(result, {"answer": "이 함수는 198.51.100.77:3333에 접속하는 함수로 해석됩니다."})
        self.assertIn("'이 함수는 ~하는 함수로 해석됩니다'", "\n".join(m["content"] for m in model.seen[0][0]))
        self.assertTrue(text.startswith("이 함수는 198.51.100.77:3333에 접속하는 함수로 해석됩니다."))

    def test_cli_commands_and_model_errors_do_not_call_the_model(self):
        (text, _), model = self.compose({"status": "ok", "message": "run 선택: rs01-s3", "command": True})
        self.assertEqual((text, model.seen), ("run 선택: rs01-s3", []))
        (text, _), model = self.compose({"status": "error", "error": "timed out", "error_code": "timeout"})
        self.assertEqual(model.seen, [])
        self.assertIn("제한 시간", text)

    def test_when_the_model_fails_code_writes_the_lead(self):
        row = {"drift_kind": "writable_container_artifact", "path": "/tmp/telemetry-heartbeat", "host_pid": 4434}
        result = {"status": "ok", "evidence": [envelope("drift", 1, data=[row])]}
        (text, source), _ = self.compose(result, RuntimeError("timeout"), question="/tmp 변조 흔적 보여 줘")
        self.assertTrue(text.startswith("변조 흔적 1건입니다"), text)
        self.assertEqual(source, "fixed")


class LeadAnswerTests(unittest.TestCase):
    """The code-written answer when the model gives nothing usable."""

    def test_a_list_question_gets_a_count_and_the_first_rows(self):
        row = {"drift_kind": "writable_container_artifact", "path": "/tmp/telemetry-heartbeat", "host_pid": 4434}
        text = lead_answer("/tmp 변조 흔적 보여 줘", {"ask": "list"}, {"status": "ok", "evidence": [envelope("drift", 1, [row])]})
        self.assertTrue(text.startswith("변조 흔적 1건입니다"), text)

    def test_an_empty_lookup_says_so_with_the_unfiltered_count(self):
        result = {"status": "ok", "evidence": [envelope("sockets", 0, unfiltered=1775)]}
        self.assertEqual(lead_answer("누구야?", {"ask": "list"}, result), "이 조건으로 찾은 소켓은 없습니다(조건 없이 보면 1775건).")


if __name__ == "__main__":
    unittest.main()

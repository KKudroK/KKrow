"""12-04: every question ends at the answer node, and the model answers it from what came back."""
import json
import unittest
from types import SimpleNamespace
from unittest import mock

from agent.answer import AnswerNode, answer_input, answer_problems, lead_answer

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
            model=SimpleNamespace(model_answer=enabled, num_ctx=65536),
            limits=SimpleNamespace(max_rows=100, approval_ttl_s=300))))
    return agent


def _call(calls, name, args):
    calls.append((name, dict(args)))
    start = args.get("offset", 0)
    rows = [activity(i) for i in range(start + 1, min(start + args["limit"], 24) + 1)]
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

    def test_a_value_not_in_the_results_goes_back_and_the_model_writes_again(self):
        model = Model({"answer": "소켓 6건이 있습니다. pid 9999가 열었습니다."}, {"answer": "소켓 6건이 있습니다."})
        self.assertEqual(self.answer(make_agent(model)), ("소켓 6건이 있습니다.", ""))
        again = model.seen[1][0]
        self.assertEqual(again[-2]["role"], "assistant")
        self.assertTrue(again[-1]["content"].startswith("[답 확인] 앱이 이번 결과에서 확인하지 못한 것:"))
        self.assertIn("'9999': 결과에 없는 값입니다.", again[-1]["content"])

    def test_after_two_returns_the_answer_is_shown_with_the_values_named(self):
        # [09] 12-08: nine sentences went in silence and only the heading was left.
        bad = {"answer": "소켓 6건이 있습니다. pid 9999가 열었습니다."}
        model = Model(bad, bad, bad)
        answer, _ = self.answer(make_agent(model))
        self.assertEqual(answer, "소켓 6건이 있습니다. pid 9999가 열었습니다.\n"
                                 "※ 결과에서 확인되지 않은 값: '9999': 결과에 없는 값입니다.")
        self.assertEqual(len(model.seen), 3)

    def test_paths_and_urls_in_the_answer_are_kept(self):
        screen = SCREEN + "\n3. /tmp/.perfcc/miner · http://198.51.100.77:3333/upload"
        model = Model({"answer": "/tmp/.perfcc/miner가 http://198.51.100.77:3333/upload로 연결했습니다."})
        answer, _ = AnswerNode(make_agent(model))._model_answer("q", {"status": "ok", "evidence": []}, screen)
        self.assertEqual(answer, "/tmp/.perfcc/miner가 http://198.51.100.77:3333/upload로 연결했습니다.")

    def test_off_or_failing_model_gives_none(self):
        model = Model()
        self.assertIsNone(self.answer(make_agent(model, enabled=False)))
        self.assertEqual(model.seen, [])
        self.assertIsNone(self.answer(make_agent(Model(RuntimeError("timeout")))))


class RestRowsTests(unittest.TestCase):
    """12-08 ([10]~[13]): the model reads past the screen's rows without the question saying 전부/모두."""

    def answer(self, agent, env, question="payment 파드 행위 보여 줘"):
        return AnswerNode(agent)._model_answer(question, {"status": "ok", "evidence": [env]}, SCREEN)

    def test_rows_after_the_screen_are_read_up_front(self):
        calls = []
        env = envelope("activities", 24, data=[activity(i) for i in range(1, 11)], run_id="rs01-s3",
                       selector={"pod": "pod:payment", "limit": 10, "offset": 0, "target_only": True,
                                 "exclude_namespace": ["monitoring", "infra"]})
        model = Model({"answer": "proc24가 45.9.150.24:80으로 보냈습니다."})
        answer, extra = self.answer(make_agent(model, calls=calls), env)
        self.assertEqual(answer, "proc24가 45.9.150.24:80으로 보냈습니다.\n"
                                 "※ 행위: 화면의 10건 밖 행까지 전체 24건을 읽었습니다.")
        self.assertEqual(extra, "")
        (name, args), = calls
        self.assertEqual(name, "get_result")
        self.assertEqual({k: args[k] for k in ("offset", "limit", "pod", "target_only", "exclude_namespace")},
                         {"offset": 10, "limit": 1000, "pod": "pod:payment", "target_only": True,
                          "exclude_namespace": ["monitoring", "infra"]})
        material = model.seen[0][0][-1]["content"]
        self.assertIn("[화면 뒤의 행]", material)
        self.assertIn("■ 행위 11~24번째 행 (전체 24건)", material)
        self.assertIn("proc24 pid 8424", material)
        self.assertEqual(len(model.seen), 1)  # one answer, no asking for more

    def test_a_search_reads_on_with_its_offset(self):
        calls = []
        env = envelope("activities", 24, data=[activity(i) for i in range(1, 11)], run_id="rs01-s3",
                       selector={"where": {"object": "45.9.150"}, "fields": [], "limit": 10, "exclude_namespace": "infra"})
        model = Model({"answer": "proc11도 있습니다."})
        self.answer(make_agent(model, calls=calls), env, question="45.9.150으로 보낸 행위")
        (name, args), = calls
        self.assertEqual((name, args["offset"], args["limit"], args["exclude_namespace"]), ("find_rows", 10, 100000, "infra"))
        self.assertNotIn("fields", args)
        material = model.seen[0][0][-1]["content"]
        self.assertIn("· proc11 pid 8411 → ", material)
        self.assertNotIn("· proc10 pid 8410", material)  # rows 1-10 are on the screen already

    def test_rows_already_in_the_result_need_no_call(self):
        calls = []
        env = envelope("activities", 24, data=[activity(i) for i in range(1, 25)], run_id="rs01-s3",
                       selector={"limit": 50, "offset": 0})
        model = Model({"answer": "행위 24건입니다."})
        self.answer(make_agent(model, calls=calls), env)
        self.assertEqual(calls, [])
        self.assertIn("proc24 pid 8424", model.seen[0][0][-1]["content"])

    def test_what_could_not_be_read_is_said_to_the_model_and_the_analyst(self):
        env = envelope("activities", 24, data=[activity(i) for i in range(1, 11)], run_id="rs01-s3",
                       selector={"limit": 10, "offset": 0})
        agent = make_agent(Model({"answer": "행위 24건 중 10건까지 읽었습니다."}), calls=[])
        agent.call = lambda name, args: {"status": "error"}
        answer, _ = self.answer(agent, env)
        self.assertEqual(answer, "행위 24건 중 10건까지 읽었습니다.\n※ 행위: 전체 24건 중 10건까지 읽었습니다(모델 입력 한도).")
        self.assertIn("[읽은 범위]\n- 행위: 전체 24건 중 10건까지 읽었습니다", agent.model.seen[0][0][-1]["content"])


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
        (text, source), model = self.compose(result, {"answer": answer + " 악성 판정이 88건입니다."}, {"answer": answer},
                                             question="저장된 IoC 평판을 알려 줘")
        self.assertIn("'88건/개': 결과에 없는 건수입니다.", model.seen[1][0][-1]["content"])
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

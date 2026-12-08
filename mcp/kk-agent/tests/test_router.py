"""Regression coverage for routing failures observed on the EC2 Qwen run."""
import json
import io
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock
import urllib.error

from agent.router import ModelError, OllamaClient, RouteDecision, Router
from agent.state import initial_state


class RouterRegressionTests(unittest.TestCase):
    def parse(self, **changes):
        value = {"understood": "요약", "scope": "project", "route": "query", "mode": "fixed", "view": "summary",
                 "action": None, "refs": [], "mentions": {}, "filters": {}, "confidence": 0.9, "ask_back": None}
        value.update(changes)
        return RouteDecision.parse(json.dumps(value))

    def test_observed_empty_pod_and_exact_no_sentinel_are_harmless(self):
        # Preserve the model's analyze choice; canonicalization must not turn
        # an incorrect route into a fabricated successful query.
        raw = {"route": "analyze", "mode": "fixed", "mentions": {"pod": ""},
               "confidence": 0.6, "ask_back": "no", "view": "summary", "action": "get_status"}
        encoded = json.dumps(raw)
        decision = RouteDecision.parse(encoded)
        self.assertEqual(decision.route, "analyze")
        self.assertEqual(decision.action, "get_status")
        self.assertEqual(decision.mentions, {})
        self.assertIsNone(decision.ask_back)
        self.assertEqual(json.loads(encoded), raw)

    def test_only_exact_observed_sentinel_is_canonicalized(self):
        for text in ("NO", "none", "null", " no ", "대상을 알려 주세요", "no, which case?"):
            with self.subTest(text=text):
                self.assertEqual(self.parse(ask_back=text).ask_back, text)

    def test_route_action_and_codeact_boundaries(self):
        for changes in ({"route": "server", "action": "get_status"},
                        {"route": "server", "mode": "codeact", "action": "server_status"},
                        {"route": "analyze", "mode": "codeact", "action": "start_analysis"},
                        {"route": "query", "action": "start_analysis"},
                        {"route": "query", "action": "get_result"}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.parse(**changes)
        self.assertEqual(self.parse(mode="codeact").mode, "codeact")

    def test_omitted_selectors_do_not_weaken_rejection_of_untrusted_targets(self):
        self.assertEqual(self.parse(filters={"query": "", "kind": ""}).filters, {})
        for filters in ({"query": "/etc/passwd"}, {"kind": "../other"}, {"kind": None},
                        {"query": "-flag"}, {"approval": ""}, {"pod": "lab/api"}):
            with self.subTest(filters=filters), self.assertRaises(ValueError):
                self.parse(filters=filters)
        with self.assertRaises(ValueError):
            RouteDecision.parse('{"route":"query","approved":true}')
        with self.assertRaises(ValueError):  # the old free-form target field is gone
            RouteDecision.parse('{"route":"query","target":{"case":"lab"}}')

    def test_mentions_keep_typed_names_but_stay_bounded(self):
        decision = self.parse(route="analyze", view="none", action="start_analysis",
                              mentions={"case": " manual ", "run": ""})
        self.assertEqual(decision.mentions, {"case": "manual"})   # trimmed, empty dropped
        self.assertEqual(self.parse(mentions={"case": "팔코 덤프"}).mentions, {"case": "팔코 덤프"})
        for mentions in ({"case": "x" * 81}, {"case": "a<|end|>"}, {"case": "a\nb"}, {"case": 3},
                         {"path": "lab"}, ["lab"]):
            with self.subTest(mentions=mentions), self.assertRaises(ValueError):
                self.parse(mentions=mentions)

    def test_refs_scope_and_understanding_are_checked(self):
        self.assertEqual(self.parse(refs=["#2", "#1"]).refs, ["#2", "#1"])
        for refs in (["#11"], ["1"], ["#1", "#1"], ["#1", "#2", "#3", "#4"], "#1"):
            with self.subTest(refs=refs), self.assertRaises(ValueError):
                self.parse(refs=refs)
        off = self.parse(scope="off", route="none", view="none")
        self.assertEqual((off.scope, off.route), ("off", "none"))
        for changes in ({"scope": "off"}, {"scope": "project", "route": "none"}, {"scope": "chat"},
                        {"scope": "general", "route": "none", "action": "list_dumps"},
                        {"understood": "x" * 301}, {"understood": None}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.parse(**changes)
        self.assertEqual(RouteDecision.parse('{"route":"query"}').view, "none")

    def test_schema_restricts_route_combinations(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("jsonschema is supplied by the MCP SDK")
        schema = RouteDecision.schema()
        validator = Draft202012Validator(schema)
        good = {"understood": "결과 조회", "scope": "project", "route": "query", "action": None,
                "refs": [], "mentions": {}, "ask_back": None,
                "plan": {"target": {"from": "none"}, "screens": [{"view": "pods"}], "need": "show"}}
        self.assertTrue(validator.is_valid(good))
        # The plan says which process the question is about (12-08), always, with "none" as a choice.
        self.assertFalse(validator.is_valid({**good, "plan": {"screens": [{"view": "pods"}], "need": "show"}}))
        for target in ({"from": "question", "pid": 6189}, {"from": "question", "name": "telemetry-heart"},
                       {"from": "current"}, {"from": "refs"}):
            with self.subTest(target=target):
                self.assertTrue(validator.is_valid({**good, "plan": {**good["plan"], "target": target}}))
        for target in ({"from": "question", "pid": "6189"}, {"from": "memo"}, {"pid": 1}):
            with self.subTest(target=target):
                self.assertFalse(validator.is_valid({**good, "plan": {**good["plan"], "target": target}}))
        for field in ("process_pid", "process_name", "basis"):
            with self.subTest(field=field):
                self.assertFalse(validator.is_valid({**good, "plan": {**good["plan"], field: 1}}))
        self.assertTrue(validator.is_valid({**good, "plan": {**good["plan"], "intent": "none"}}))
        # Runtime execution controls remain outside the model schema.
        for changes in ({"mentions": {"pod": ""}}, {"route": "server", "action": "get_status"},
                        {"action": "lookup_iocs"}, {"approval": True}, {"refs": ["#11"]},
                        {"view": "summary"}, {"mode": "codeact"}, {"filters": {}}, {"confidence": 0.9},
                        {"scope": "off"}, {"route": "none"}, {"target": {}}):
            with self.subTest(changes=changes):
                self.assertFalse(validator.is_valid({**good, **changes}))
        base = {k: v for k, v in good.items() if k != "plan"}
        self.assertFalse(validator.is_valid(base))
        self.assertTrue(validator.is_valid({**good, "plan": None}))
        self.assertIsNone(RouteDecision.parse(json.dumps({**good, "plan": None})).plan)
        self.assertIsNone(RouteDecision.parse(json.dumps(base)).plan)
        self.assertTrue(validator.is_valid({**base, "route": "server", "action": "server_status"}))
        self.assertTrue(validator.is_valid({**base, "scope": "off", "route": "none"}))
        self.assertFalse(validator.is_valid({**good, "route": "server", "action": "server_status"}))
        explain = {**good, "action": "explain_code",
                   "plan": {"target": {"from": "none"}, "screens": [{"view": "code"}], "need": "explain"}}
        self.assertTrue(validator.is_valid(explain))
        self.assertFalse(validator.is_valid({**explain, "route": "server"}))
        self.assertFalse(Draft202012Validator(RouteDecision.schema(has_code=False)).is_valid(explain))
        # The interpretation is generated before every choice in every branch.
        self.assertEqual(list(schema["properties"])[:3], ["understood", "scope", "route"])
        for branch in schema["oneOf"]:
            self.assertEqual(list(branch["properties"])[:3], ["understood", "scope", "route"])
            self.assertEqual("plan" in branch["properties"], branch["properties"]["route"]["const"] == "query")

    def test_refs_schema_offers_only_numbers_the_memo_shows(self):
        try:
            from jsonschema import Draft202012Validator
        except ImportError:
            self.skipTest("jsonschema is supplied by the MCP SDK")
        good = {"understood": "x", "scope": "project", "route": "query", "action": None,
                "refs": [], "mentions": {}, "ask_back": None, "plan": None}
        none_shown = Draft202012Validator(RouteDecision.schema(refs=[]))
        self.assertTrue(none_shown.is_valid(good))
        self.assertFalse(none_shown.is_valid({**good, "refs": ["#1"]}))
        two_shown = Draft202012Validator(RouteDecision.schema(refs=["#1", "#2"]))
        self.assertTrue(two_shown.is_valid({**good, "refs": ["#2"]}))
        self.assertFalse(two_shown.is_valid({**good, "refs": ["#3"]}))

        class Model:
            def chat(inner, messages, schema):
                inner.schema = schema
                return '{"route":"query"}'
        model = Model()
        Router(model).route("두 번째 거", initial_state())
        self.assertEqual(model.schema["properties"]["refs"], {"type": "array", "maxItems": 0})

    def test_router_prompt_carries_the_route_manual(self):
        from agent.manual import ROUTE_MANUAL
        from agent.router import _SYSTEM
        self.assertIn(ROUTE_MANUAL, _SYSTEM)
        for tool in ("list_dumps", "list_runs", "start_analysis", "build_report"):
            self.assertIn(tool, ROUTE_MANUAL)
        # 12-04: IOCs are read with show indicators; no IOC route or external lookup.
        from agent.router import ROUTES
        self.assertNotIn("ioc", ROUTES)
        for tool in ("extract_iocs", "lookup_iocs"):
            self.assertNotIn(tool, _SYSTEM)
        # IoC questions reach indicators by the screen's own description, not a separate rule (12-08).
        self.assertIn("indicators: 메모리에서 관측한 IOC", _SYSTEM)

    def test_prompt_contains_varied_valid_examples_without_changing_raw_answer(self):
        class Model:
            def chat(inner, messages, schema):
                inner.messages, inner.schema = messages, schema
                return '{"route":"query","view":"summary"}'
        model = Model()
        question = "선택한 분석 결과의 전체 요약(summary)을 보여줘."
        state = initial_state()
        state.update(case_id="lab", run_id="lab-1")
        decision = Router(model).route(question, state)
        self.assertEqual(decision.route, "query")
        last = model.messages[-1]["content"]
        self.assertTrue(last.startswith("[메모]\n[현재 선택] case=lab run=lab-1"))
        self.assertTrue(last.endswith("[질문] " + question))
        # Rules carry no per-turn state; the memo travels with the question.
        self.assertNotIn("lab-1", model.messages[0]["content"])
        example_users = [row["content"] for row in Router._examples() if row["role"] == "user"]
        self.assertFalse(any(row.endswith("[질문] " + question) for row in example_users))
        self.assertEqual(len(set(example_users)), len(example_users))
        for row in Router._examples():
            if row["role"] == "assistant":
                RouteDecision.parse(row["content"])
        # Evaluation questions are not copied into the examples.
        import pathlib
        corpus = json.loads((pathlib.Path(__file__).parent / "router_questions.json").read_text(encoding="utf-8"))
        for entry in corpus["questions"]:
            self.assertFalse(any(row.endswith("[질문] " + entry["question"]) for row in example_users), entry["id"])


class OllamaHTTPRetryTests(unittest.TestCase):
    def setUp(self):
        self.client = OllamaClient(SimpleNamespace(name="qwen3:0.6b", host="http://127.0.0.1:11434",
                                                   temperature=0, num_ctx=8192))
        self.client.opener = MagicMock()

    def http_error(self, code):
        return urllib.error.HTTPError(self.client.url, code, "private-error-reason", {},
                                      io.BytesIO(b"private-error-body"))

    def response(self, data=b'{"message":{"content":"actual model answer"}}'):
        response = MagicMock()
        response.__enter__.return_value.read.return_value = data
        return response

    def test_default_and_configured_timeouts_are_forwarded(self):
        self.client.opener.open.return_value = self.response()
        self.client.chat([])
        self.assertEqual(self.client.opener.open.call_args.kwargs["timeout"], 90)
        for timeout in (1, 180, 300):
            with self.subTest(timeout=timeout):
                config = SimpleNamespace(**vars(self.client.config), timeout_s=timeout)
                client = OllamaClient(config)
                client.opener = MagicMock()
                client.opener.open.return_value = self.response()
                self.assertEqual(client.chat([]), "actual model answer")
                self.assertEqual(client.opener.open.call_args.kwargs["timeout"], timeout)

    def test_invalid_timeout_types_and_bounds_are_rejected(self):
        for timeout in (True, False, 0, -1, 301, 1.5, "180", None):
            with self.subTest(timeout=timeout), self.assertRaises(ValueError):
                OllamaClient(SimpleNamespace(timeout_s=timeout))

    def test_retry_500_once_then_return_actual_response(self):
        for status in (500, 502, 503, 504):
            with self.subTest(status=status):
                self.client.opener.reset_mock()
                error = self.http_error(status)
                self.client.opener.open.side_effect = [error, self.response()]
                self.assertEqual(self.client.chat([]), "actual model answer")
                self.assertEqual(self.client.opener.open.call_count, 2)
                first, second = self.client.opener.open.call_args_list
                self.assertEqual(first.args[0].data, second.args[0].data)
                self.assertTrue(error.fp.closed)

    def test_repeated_500_stops_after_two_attempts_without_body_or_reason(self):
        self.client.opener.open.side_effect = [self.http_error(500), self.http_error(500)]
        with self.assertRaises(ModelError) as caught:
            self.client.chat([])
        self.assertEqual(self.client.opener.open.call_count, 2)
        self.assertIn("HTTP 500", str(caught.exception))
        self.assertNotIn("private", str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_400_is_not_retried(self):
        self.client.opener.open.side_effect = self.http_error(400)
        with self.assertRaisesRegex(ModelError, "HTTP 400"):
            self.client.chat([])
        self.assertEqual(self.client.opener.open.call_count, 1)

    def test_success_invalid_json_and_non_transient_5xx_are_not_retried(self):
        self.client.opener.open.side_effect = None
        self.client.opener.open.return_value = self.response()
        self.assertEqual(self.client.chat([]), "actual model answer")
        self.assertEqual(self.client.opener.open.call_count, 1)
        self.client.opener.reset_mock()
        self.client.opener.open.return_value = self.response(b"not json")
        with self.assertRaises(ModelError):
            self.client.chat([])
        self.assertEqual(self.client.opener.open.call_count, 1)
        self.client.opener.reset_mock()
        self.client.opener.open.side_effect = self.http_error(501)
        with self.assertRaisesRegex(ModelError, "HTTP 501"):
            self.client.chat([])
        self.assertEqual(self.client.opener.open.call_count, 1)

    def test_response_sizes_and_timings_are_kept_without_content(self):
        self.client.opener.open.return_value = self.response(
            b'{"message":{"content":"private answer"},"prompt_eval_count":812,"prompt_eval_duration":4000000000,'
            b'"eval_count":40,"total_duration":6000000000,"context":[1,2,3]}')
        self.client.chat([])
        self.assertEqual(self.client.last_stats, {"prompt_eval_count": 812, "prompt_eval_duration": 4000000000,
                                                  "eval_count": 40, "total_duration": 6000000000})
        self.assertNotIn("private", json.dumps(self.client.last_stats))


class RouterEvaluationTests(unittest.TestCase):
    def setUp(self):
        import importlib.util
        from pathlib import Path
        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location("evaluate_router", root / "scripts" / "evaluate_router.py")
        self.ev = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.ev)
        self.corpus = json.loads((root / "tests" / "router_questions.json").read_text(encoding="utf-8"))

    def test_expected_fields_match_as_subsets_and_sets(self):
        m = self.ev._matches
        self.assertTrue(m({"route": "query", "mode": "fixed"}, {"route": "query"}))
        self.assertTrue(m({"mentions": {"case": "manual", "run": "x"}}, {"mentions": {"case": "manual"}}))
        self.assertFalse(m({"mentions": {"case": "worker-a"}}, {"mentions": {"case": "manual"}}))
        self.assertTrue(m({"refs": ["#2", "#1"]}, {"refs": ["#1", "#2"]}))
        self.assertFalse(m({"refs": ["#1"]}, {"refs": ["#2"]}))
        # A router without the field is scored as wrong, not skipped.
        self.assertFalse(m({"route": "query"}, {"scope": "off"}))
        self.assertFalse(m({"target": {"case": "manual"}}, {"mentions": {"case": "manual"}}))

    def test_result_questions_are_scored_after_the_tool_choice(self):
        routed = ('{"understood":"변조 조회","scope":"project","route":"query","action":null,'
                  '"refs":[],"mentions":{},"ask_back":null,"mode":"codeact","view":"summary"}')

        class Model:
            last_stats = None

            def __init__(inner, *plans):
                inner.plans, inner.calls = list(plans), []

            def chat(inner, messages, schema=None):
                inner.calls.append(messages)
                inner.last_stats = {"prompt_eval_count": 10, "prompt_eval_duration": 1_000_000, "total_duration": 2_000_000}
                return routed if "route" in schema.get("properties", {}) else inner.plans.pop(0)
        corpus = {"questions": [
            {"id": "Q1", "question": "변조 있어?", "expected": {"route": "query", "mode": "fixed", "view": "drift"}},
            {"id": "M1", "question": "변조랑 세션 같이 보여 줘", "expected": {"route": "query", "mode": "fixed", "views": ["sessions", "drift"]}},
            {"id": "V1", "question": "제일 위험한 게 뭐야?", "expected": {"route": "query", "need": "investigate"}},
            {"id": "V2", "question": "그거 왜 의심스러워?", "expected": {"route": "query", "need": "investigate"}}]}
        model = Model('{"need":"show","screens":[{"view":"drift"}]}',
                      '{"need":"show","screens":[{"view":"drift"},{"view":"sessions"}]}',
                      '{"need":"investigate","screens":[{"view":"summary"},{"view":"drift"}]}',
                      '{"need":"show","screens":[{"view":"memory"}]}')
        metrics, rows = self.ev.evaluate(Router(model), corpus, threshold=0.6)
        self.assertEqual(metrics["answered_correctly"], 3)
        self.assertEqual(rows[0]["plan"]["screens"], [{"view": "drift"}])
        self.assertEqual(rows[1]["actual"]["view"], "none")  # two screens: no single view
        self.assertEqual(rows[2]["actual"]["need"], "investigate")
        self.assertIn("plan_error", rows[3])
        self.assertIsNone(rows[3]["actual"]["mode"])
        self.assertTrue(rows[3]["ask_back"])
        self.assertFalse(rows[3]["exact_match"])
        self.assertEqual(metrics["plan_errors"], 1)
        self.assertEqual(metrics["picker_calls"], 4)
        self.assertEqual(rows[0]["ollama"]["prompt_eval_count"], 10)
        # The tool choice continues the router call: its messages, its answer, then the request.
        router_call, choice = model.calls[0], model.calls[1]
        self.assertEqual(choice[:-1], [*router_call, {"role": "assistant", "content": routed}])
        self.assertTrue(choice[-1]["content"].startswith("[도구 고르기]"))

    def test_combined_plan_is_scored_without_picker_call(self):
        class Model:
            last_stats = None
            calls = 0

            def chat(inner, messages, schema=None):
                inner.calls += 1
                return '{"route":"query","plan":{"need":"show","screens":[{"view":"pods"}]}}'

        model = Model()
        corpus = {"questions": [{"id": "Q1", "question": "파드 목록 보여 줘",
                                 "expected": {"route": "query", "view": "pods"}}]}
        metrics, rows = self.ev.evaluate(Router(model), corpus, threshold=0.6)
        self.assertEqual((model.calls, metrics["answered_correctly"]), (1, 1))
        self.assertNotIn("ollama_picker", rows[0])

    def test_corpus_ids_groups_and_offline_run(self):
        ids = [q["id"] for q in self.corpus["questions"]]
        self.assertEqual(len(ids), len(set(ids)))
        metrics, rows = self.ev.evaluate(Router(offline=True), self.corpus, threshold=0.6)
        self.assertEqual(metrics["questions"], len(ids))
        self.assertEqual(sum(g["questions"] for g in metrics["by_group"].values()), len(ids))
        self.assertTrue({"F", "N", "V", "M", "X", "G"} <= set(metrics["by_group"]))
        self.assertEqual(metrics["errors"], 0)


if __name__ == "__main__":
    unittest.main()

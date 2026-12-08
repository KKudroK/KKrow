"""Fixed answer rendering, cited evidence, and human approval."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from agent import InvestigationAgent
from agent.approve import approval_prompt
from agent.presentation import render_ioc_items, render_iocs
from agent.router import ModelError, OllamaClient

EVIDENCE = {"id": "E-0123456789abcdef", "view": "sessions", "truncated": False,
            "data": [{"session_id": "sess:20:core", "host_pid": 1624, "confidence": "MEDIUM"}]}


class FakeService:
    def __init__(self, cases=None):
        self.calls = []
        self.cases = cases if cases is not None else [
            {"case_id": "drive-t1190-20261126", "available": True, "nodes": 1, "pod_dumps": 2},
            {"case_id": "drive-t1190-manual-20261126", "available": True, "nodes": 1, "pod_dumps": 2}]
        self.config = SimpleNamespace(
            model=SimpleNamespace(name="gpt-oss:20b", host="http://127.0.0.1:11434", temperature=0,
                                  num_ctx=8192, confidence_threshold=0.6),
            limits=SimpleNamespace(approval_ttl_s=300),
            sandbox=SimpleNamespace(image="rr-codeact-runner:1", timeout_s=60, max_calls=30,
                                    max_iterations=8, output_bytes=4096))
        self.errors = {}

    def call(self, name, args):
        self.calls.append((name, args))
        if name in self.errors:
            return {"status": "error", "error": self.errors[name]}
        if name == "list_dumps":
            return {"status": "ok", "cases": self.cases}
        if name == "get_result":
            return {"status": "ok", "evidence": EVIDENCE}
        if name == "build_report":
            return {"status": "ok", "report_id": "report", "filename": f"{args['run_id']}.{args['format']}"}
        if name == "check_case":
            return {"status": "ok", "case_id": args["case_id"], "check": {}}
        if name == "start_analysis":
            return {"status": "approval_required", "approval": {"id": "one", "action": name,
                    "details": {"case_id": args["case_id"], "check": {"status": "ok"}, "verify_hashes": False}}}
        return {"status": "ok"}

    def approve(self, approval_id, approved):
        return {"status": "started", "run_id": "drive-1", "case_id": "drive"} if approved else {"status": "denied"}


class FakeModel:
    def __init__(self, answers):
        self.answers = list(answers)
        self.messages = []

    def chat(self, messages, schema=None):
        self.messages.append(messages)
        value = self.answers.pop(0)
        if isinstance(value, Exception):
            raise value
        return value


def route(**value):
    base = {"route": "query", "mode": "fixed", "filters": {}, "confidence": 0.9, "ask_back": None,
            "view": "summary", "action": None}
    base.update(value)
    return json.dumps(base)


def pick(*views, need="show"):
    return json.dumps({"need": need, "screens": [{"view": view} for view in views]})


class AnswerNodeTests(unittest.TestCase):
    def agent(self, answers, service=None):
        self.service = service or FakeService()
        self.model = FakeModel(answers)
        return InvestigationAgent(self.service, model_client=self.model)

    def test_graph_has_router_and_answer_as_common_nodes(self):
        agent = self.agent([])
        if agent._graph is None:
            self.skipTest("LangGraph dependency is not installed")
        self.assertIn("answer", set(agent._graph.get_graph().nodes))

    def test_obvious_inventory_is_fixed_text_without_model_writing(self):
        agent = self.agent([route(route="server", action="list_dumps")])
        result = agent.handle("지금 덤프 뭐 있어")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("drive-t1190-manual-20261126", result["message"])
        self.assertEqual(len(self.model.messages), 1)  # router only

    def test_query_screen_is_not_model_written(self):
        agent = self.agent([route(), pick("sessions")])
        agent.handle("/use drive-1")
        result = agent.handle("세션 뭐 나왔어?")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn('session_id: "sess:20:core"', result["message"])
        self.assertIn("인과관계", result["message"])
        self.assertEqual(len(self.model.messages), 2)

    def test_show_list_puts_the_same_conclusion_on_screen_and_in_the_memo(self):
        agent = self.agent([])
        agent.query_plan = {"need": "show", "ask": "list"}
        for total, expected in ((3, "세션 3건입니다"), (0, "이 조건으로 찾은 세션은 없습니다.")):
            with self.subTest(total=total):
                evidence = {**EVIDENCE, "digest": {"total": total}, "data": EVIDENCE["data"] if total else []}
                result = agent._answered("세션 목록 보여 줘", {"status": "ok", "evidence": evidence})
                text = result["message"]
                self.assertTrue(text.startswith(expected), text)
                self.assertEqual(text.split("\n\n", 1)[0], result["answer_lead"])
                self.assertEqual(text.count(result["answer_lead"]), 1)
                self.assertIn(f"■ 세션 [{EVIDENCE['id']}]", text)
        self.assertEqual(self.model.messages, [])

    def test_show_keeps_existing_conclusions_and_does_not_invent_an_empty_lead(self):
        agent = self.agent([])
        agent.query_plan = {"need": "show", "ask": "list"}
        evidence = {**EVIDENCE, "digest": {"total": 3}}
        for previous in ({"checked_lead": "검사된 결론입니다.", "checked_response": True},
                         {"command": True, "message": "명령이 완료됐습니다."},
                         {"message": "해당 입력의 관측 결과입니다."}):
            with self.subTest(previous=previous):
                result = agent._answered("세션 목록 보여 줘", {"status": "ok", "evidence": evidence, **previous})
                expected = previous.get("checked_lead") or previous["message"]
                self.assertTrue(result["message"].startswith(expected), result["message"])
                self.assertEqual(result["message"].count(expected), 1)
                self.assertNotIn("세션 3건입니다", result["message"])
        empty = agent._answered("세션 목록 보여 줘", {"status": "ok", "evidence": []})
        self.assertIsNone(empty["answer_lead"])
        self.assertEqual(self.model.messages, [])

    def test_checker_rejects_paging_numbers_and_claims_about_all_rows(self):
        node = self.agent([]).answer
        data = {"evidence": {"id": "E-0123456789abcdef", "selector": {"limit": 30, "offset": 0},
                             "digest": {"total": 27, "shown": 10}, "data": [{"state": "dead"}] * 10}}
        ids = ["E-0123456789abcdef"]
        self.assertFalse(node.check("파드 30개가 보입니다 [E-0123456789abcdef]", data, ids))
        self.assertFalse(node.check("파드는 모두 dead입니다 [E-0123456789abcdef]", data, ids))
        self.assertTrue(node.check("파드는 27개입니다 [E-0123456789abcdef]", data, ids))

    def test_checker_rejects_invented_numbers_ids_or_claims(self):
        node = self.agent([]).answer
        data = {"evidence": EVIDENCE}
        ids = [EVIDENCE["id"]]
        for bad in ("세션 3개가 확인됐습니다 [E-0123456789abcdef]",          # number not in result
                    "host_pid 1624 세션이 있습니다 [E-ffffffffffffffff]",    # unknown evidence id
                    "host_pid 1624 세션은 악성으로 확정됐습니다 [E-0123456789abcdef]",  # claim not in data
                    "host_pid 1624 세션이 HIGH입니다 [E-0123456789abcdef]",   # verdict not in data
                    "host_pid 1624 세션이 있습니다"):                          # missing citation
            with self.subTest(bad=bad):
                self.assertFalse(node.check(bad, data, ids))

    def test_picker_failure_uses_fixed_error_before_any_query(self):
        agent = self.agent([route(), ModelError("slow", code="timeout")])
        agent.handle("/use drive-1")
        result = agent.handle("세션 뭐 나왔어?")
        self.assertEqual(result["status"], "error")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("시간 안에", result["message"])
        self.assertEqual(len(self.model.messages), 2)
        self.assertNotIn("get_result", [name for name, _ in self.service.calls])

    def test_unknown_case_error_names_the_case_and_next_step(self):
        # A dump that disappears after matching still gets the named error.
        service = FakeService(cases=[{"case_id": "manual", "available": True}])
        service.errors["check_case"] = "[Errno 2] No such file or directory: '[LOCAL_PATH]/manual'"
        agent = self.agent([route(route="analyze", view="none", action="start_analysis", mentions={"case": "manual"})], service)
        result = agent.handle("그럼 manual 이거 분석 좀 해보자")
        self.assertEqual(result["status"], "error")
        self.assertIn("'manual' 덤프를 찾을 수 없습니다", result["message"])
        self.assertIn("덤프 목록", result["message"])
        self.assertNotIn("조회 실패", result["message"])

    def test_typed_name_is_matched_to_the_real_dump_and_said_so(self):
        agent = self.agent([route(route="analyze", view="none", action="start_analysis", mentions={"case": "manual"})])
        result = agent.handle("manual 이거 분석")
        self.assertEqual(result["status"], "approval_required")
        self.assertIn(("check_case", {"case_id": "drive-t1190-manual-20261126"}), self.service.calls)
        self.assertIn("'manual' → drive-t1190-manual-20261126", result["message"])

    def test_unmatched_or_ambiguous_name_asks_with_real_names_before_any_tool(self):
        for said, expected in (("blue", "찾지 못했습니다"), ("drive", "여러 개입니다")):
            with self.subTest(said=said):
                agent = self.agent([route(route="analyze", view="none", action="start_analysis", mentions={"case": said})])
                result = agent.handle(f"{said} 분석해")
                self.assertEqual(result["status"], "clarification")
                self.assertIn(expected, result["message"])
                self.assertIn("drive-t1190-20261126", result["message"])
                self.assertIn("drive-t1190-manual-20261126", result["message"])
                self.assertNotIn("check_case", [name for name, _ in self.service.calls])
                self.assertIn("되물은 말", __import__("agent.memo").memo.build(agent.state))

    def test_query_error_keeps_absence_caveat(self):
        service = FakeService()
        service.errors["get_result"] = "Run has no analysis.db"
        agent = self.agent([route(), pick("pods")], service)
        agent.handle("/use drive-1")
        result = agent.handle("파드 목록")
        self.assertIn("'drive-1'에 analysis.db가 없습니다", result["message"])
        self.assertIn("'결과 없음'으로 판단하면 안 됩니다", result["message"])

    def test_model_errors_use_fixed_text_and_never_call_the_model_again(self):
        agent = self.agent([ModelError("x", code="timeout")])
        result = agent.handle("파드 목록")
        self.assertEqual(result["status"], "error")
        self.assertIn("시간 안에", result["message"])
        self.assertEqual(len(self.model.messages), 1)

    def test_unknown_query_error_shows_reason_without_another_model_call(self):
        service = FakeService()
        service.errors["get_result"] = "rrudrok exited with status 3"
        agent = self.agent([route(), pick("pods")], service)
        agent.handle("/use drive-1")
        result = agent.handle("파드 목록")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("rrudrok exited with status 3", result["message"])
        self.assertEqual(len(self.model.messages), 2)

    def test_fixed_routes_never_ask_the_model_to_write(self):
        service = FakeService()
        service.errors["list_dumps"] = "rrudrok exited with status 3"
        agent = self.agent([route(route="server", action="list_dumps")], service)
        result = agent.handle("덤프 목록")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("원인: rrudrok exited with status 3", result["message"])
        self.assertEqual(len(self.model.messages), 1)  # router only
        for question, decision in (("감사 기록 보여줘", route(route="server", action="get_audit")),
                                   ("입력 검사만 해줘", route(route="analyze", action="check_case"))):
            with self.subTest(question=question):
                agent = self.agent([decision])
                agent.handle("/use drive-1")
                agent.handle("/case drive-t1190-manual-20261126")
                agent.state["run_id"] = "drive-1"
                result = agent.handle(question)
                self.assertEqual(result["answer_node"], "fixed")
                self.assertEqual(len(self.model.messages), 1)

    def test_ioc_is_no_longer_a_route(self):
        # 12-04: IOCs come from rrudrok show (indicators); the router cannot pick an IOC tool.
        agent = self.agent([route(route="ioc", action="extract_iocs")])
        agent.handle("/use drive-1")
        agent.handle("공개 IOC 뭐 있어?")
        called = [name for name, _ in self.service.calls]
        self.assertNotIn("extract_iocs", called)
        self.assertNotIn("lookup_iocs", called)

    def test_report_uses_stored_evidence_without_a_model_summary(self):
        agent = self.agent([route(route="report", action="build_report")])
        agent.handle("/use drive-1")
        result = agent.handle("HTML 보고서 만들어 줘")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("drive-1.html", result["message"])
        report_calls = [(name, args) for name, args in self.service.calls if name in ("get_evidence", "build_report")]
        self.assertEqual(report_calls, [("build_report", {"run_id": "drive-1", "format": "html", "summary_text": ""})])
        self.assertEqual(len(self.model.messages), 1)

    def test_answered_lookups_are_kept_for_the_report(self):
        class Turns:
            def __init__(self):
                self.saved = []

            def save_turn(self, *values):
                self.saved.append(values)

        service = FakeService()
        service.audit = Turns()
        agent = InvestigationAgent(service, offline=True)
        agent.handle("/use drive-1")
        agent.handle("세션 보여 줘")
        self.assertEqual(service.audit.saved, [("drive-1", "세션 보여 줘", "", ["E-0123456789abcdef"])])
        service.errors["get_result"] = "rrudrok exited with status 3"
        agent.handle("세션 다시 보여 줘")
        self.assertEqual(len(service.audit.saved), 1)  # errors are not part of the record

    def test_offline_never_uses_model_and_errors_show_reason(self):
        service = FakeService()
        service.errors["list_dumps"] = "rrudrok exited with status 3"
        agent = InvestigationAgent(service, offline=True)
        result = agent.handle("덤프 목록")
        self.assertIn("원인: rrudrok exited with status 3", result["message"])

    def test_missing_case_lists_registered_names_instead_of_example(self):
        agent = self.agent([route(route="analyze", action="start_analysis")])
        result = agent.handle("분석 돌려 줘")
        self.assertEqual(result["status"], "clarification")
        self.assertIn("drive-t1190-20261126, drive-t1190-manual-20261126", result["message"])
        self.assertNotIn("worker-a", result["message"])
        one = FakeService(cases=[{"case_id": "lab-a", "available": True}])
        agent = self.agent([route(route="analyze", action="start_analysis")], one)
        self.assertIn("lab-a 하나", agent.handle("분석 돌려 줘")["message"])
        none = FakeService(cases=[])
        agent = self.agent([route(route="analyze", action="start_analysis")], none)
        self.assertIn("분석할 수 있는 덤프가 없습니다", agent.handle("분석 돌려 줘")["message"])

    def test_approval_is_korean_text_and_resume_passes_answer_node(self):
        agent = self.agent([route(route="analyze", action="start_analysis")])
        agent.handle("/case drive-t1190-manual-20261126")
        result = agent.handle("분석 시작해")
        self.assertEqual(result["status"], "approval_required")
        self.assertIn("[승인 필요] 새 분석을 시작합니다", result["message"])
        self.assertIn("drive-t1190-manual-20261126", result["message"])
        self.assertIn("300초", result["message"])
        self.assertNotIn("{", result["message"])
        resumed = agent.resume_approval(True)
        self.assertEqual(resumed["answer_node"], "fixed")
        self.assertIn("drive-1", resumed["message"])


class CodeActAnswerTests(unittest.TestCase):
    VALUES = [{"evidence_id": "E-0123456789abcdef", "path": "/0/session_id", "value": "sess:20:core"},
              {"evidence_id": "E-0123456789abcdef", "path": "/0/host_pid", "value": "1624"}]

    def run_codeact(self, answer):
        from tests.test_memory_lookup import observed

        service = FakeService()
        call = service.call
        service.call = lambda name, args: observed(args, EVIDENCE["data"]) if name == "get_result" else call(name, args)
        plan = {"need": "investigate", "screens": [{"view": "sessions"}, {"view": "processes"}]}
        select = json.dumps({"kind": "codeact", "lookup": None})
        model = FakeModel([route(plan=plan), select, answer])
        agent = InvestigationAgent(service, model_client=model)
        agent.handle("/use drive-1")
        agent._sources["E-0123456789abcdef"] = {"id": "E-0123456789abcdef", "data": EVIDENCE["data"]}
        cell = {"status": "ok", "answer_mode": "verified_facts", "message": "조회한 근거에서 확인한 값:\n- 세션 ID: sess:20:core",
                "facts": [{"evidence_id": v["evidence_id"], "path": v["path"]} for v in self.VALUES],
                "evidence_ids": ["E-0123456789abcdef"], "values": self.VALUES,
                "observations": [{"status": "ok", "output": "1624 sess:20:core"}]}
        with patch("agent.cells.query_codeact.run", return_value=cell) as investigation:
            result = agent.handle("세션이랑 프로세스 엮어서 조사해")
        investigation.assert_called_once()
        self.assertEqual(len(model.messages), 2)
        return result

    def test_codeact_values_are_written_by_code_not_rephrased(self):
        # 12-01 EC2: the rephrasing model took 207 s and read a dump count as a
        # tamper sign. The values the app read are shown as they are.
        result = self.run_codeact("호스트 PID 1624 프로세스에서 세션 sess:20:core가 관측됐습니다 [E-0123456789abcdef]")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("세션 ID: sess:20:core", result["message"])
        self.assertNotIn("관측됐습니다", result["message"])

    def test_model_prose_never_replaces_values_read_by_the_app(self):
        result = self.run_codeact("PID 4242 세션이 악성으로 확정됐습니다 [E-0123456789abcdef]")
        self.assertEqual(result["answer_node"], "fixed")
        self.assertIn("세션 ID: sess:20:core", result["message"])
        self.assertNotIn("4242", result["message"])


class ApprovalPromptTests(unittest.TestCase):
    def test_each_action_says_what_happens_without_json(self):
        ioc = approval_prompt({"action": "lookup_iocs", "details": {"items": [
            {"type": "ip", "value": "8.8.8.8"}, {"type": "sha256", "value": "a" * 64}]}})
        self.assertIn("공개 지표 2개", ioc)
        self.assertIn("IP 1개: 8.8.8.8", ioc)
        self.assertIn("저장된 IoC 평판 조회 (kkrow show indicators)", ioc)
        self.assertNotIn("외부", ioc)
        cleanup = approval_prompt({"action": "cleanup", "details": {"target": "reports", "bytes": 3 * 1024 ** 2,
                                   "files": [{"name": "a.pdf"}, {"name": "b.pdf"}]}})
        self.assertIn("보고서 2개(3.0 MiB)", cleanup)
        self.assertIn("복구할 수 있는", cleanup)
        for text in (ioc, cleanup):
            self.assertNotIn("{", text)

    def test_unknown_action_and_untrusted_names_are_not_echoed(self):
        text = approval_prompt({"action": "../../evil", "details": {"case_id": "/data/x"}})
        self.assertIn("(이름 확인 불가)", text)
        self.assertNotIn("/data/x", text)


class IOCPresentationTests(unittest.TestCase):
    def test_reputation_numbers_come_from_service_fields(self):
        text = render_iocs([
            {"provider": "virustotal", "item": {"type": "ip", "value": "203.0.113.7"}, "status": "ok",
             "data": {"last_analysis_stats": {"malicious": 12, "suspicious": 1, "harmless": 50, "undetected": 7}, "country": "NL"}},
            {"provider": "virustotal", "item": {"type": "sha256", "value": "b" * 64}, "status": "not_found"},
            {"provider": "show_indicators", "item": {"type": "domain", "value": "evil.test"},
             "status": "unavailable", "reason": "reputation_not_stored"}])
        self.assertIn("저장된 IoC 평판 조회 (kkrow show indicators) · 3건", text)
        self.assertIn("203.0.113.7 (IP) · VirusTotal: 악성 12 · 의심 1 · 정상 50 · 미탐지 7 · NL", text)
        self.assertIn("기록 없음", text)
        self.assertIn("evil.test (도메인) · kkrow: 저장된 IoC 평판이 없습니다 (kkrow ioc search 실행 후 다시 조회하세요)", text)
        self.assertNotIn("API 키", text)

    def test_extracted_items_point_to_stored_reputation(self):
        text = render_ioc_items([{"type": "ip", "value": "203.0.113.7", "evidence_ids": ["E-1", "E-2"]}])
        self.assertIn("관측된 공개 지표: 1개", text)
        self.assertIn("저장된 평판을 보려면", text)
        self.assertIn("IP: 203.0.113.7 (근거 2건)", text)
        self.assertIn("공개 지표(공인 IP·도메인·해시)가 없습니다", render_ioc_items([]))
        text = render_ioc_items([], {"scanned": ["between", "sessions"], "failed": ["indicators"],
                                     "private_ips": {"192.168.76.10": 3}, "private_ip_count": 1})
        self.assertIn("훑은 결과(run 전체): 통신 관계, 세션", text)
        self.assertIn("읽지 못한 결과: 지표", text)
        self.assertIn("공개 지표 목록에서 제외한 내부·사설 IP 1개 (예: 192.168.76.10)", text)


class KeepAliveTests(unittest.TestCase):
    def client(self, **extra):
        config = SimpleNamespace(name="gpt-oss:20b", host="http://127.0.0.1:11434", temperature=0,
                                 num_ctx=8192, timeout_s=180, **extra)
        client = OllamaClient(config)
        client.opener = MagicMock()
        return client

    def test_requests_keep_model_loaded(self):
        client = self.client()
        response = MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {"response": "ok", "done": True, "done_reason": "stop"}).encode()
        client.opener.open.return_value = response
        client.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(json.loads(client.opener.open.call_args.args[0].data)["keep_alive"], -1)
        self.assertEqual(self.client(keep_alive="30m").keep_alive, "30m")
        with self.assertRaises(ValueError):
            self.client(keep_alive="forever")

    def test_warm_loads_without_generating_and_never_raises(self):
        client = self.client()
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"model":"gpt-oss:20b","done":true}'
        client.opener.open.return_value = response
        self.assertTrue(client.warm())
        request = client.opener.open.call_args.args[0]
        payload = json.loads(request.data)
        self.assertTrue(request.full_url.endswith("/api/generate"))
        self.assertEqual(payload["prompt"], "")
        self.assertEqual(payload["keep_alive"], -1)
        self.assertEqual(payload["options"]["num_ctx"], client.config.num_ctx)  # no reload on the first question
        client.opener.open.side_effect = OSError("down")
        self.assertFalse(client.warm())

    def test_warm_reads_the_fixed_prefix_every_router_prompt_starts_with(self):
        from agent.router import Router
        from agent.state import initial_state
        client = self.client()
        response = MagicMock()
        response.__enter__.return_value.read.return_value = b'{"done":true}'
        client.opener.open.return_value = response
        self.assertTrue(client.warm(prefix=Router.prefix()))
        load, prefill = [json.loads(call.args[0].data) for call in client.opener.open.call_args_list]
        self.assertEqual(load["prompt"], "")
        self.assertTrue(prefill["raw"])
        self.assertEqual(prefill["options"]["num_predict"], 1)
        self.assertEqual(prefill["options"]["num_ctx"], client.config.num_ctx)
        router_prompt = client._harmony_prompt(Router.messages("덤프 뭐 있어?", initial_state()))
        self.assertTrue(router_prompt.startswith(prefill["prompt"]))
        # A failed prefill only costs the first question time; the model is loaded.
        client.opener.open.side_effect = [response, OSError("slow")]
        self.assertTrue(client.warm(prefix=Router.prefix()))


class ConclusionFirstTests(unittest.TestCase):
    def setUp(self):
        self.service = FakeService()
        self.model = FakeModel([])
        self.agent = InvestigationAgent(self.service, model_client=self.model)
        self.agent.state["route"] = "query"

    @staticmethod
    def check(role, view, count, index=1, *, run_id="run-1", complete=True, status="ok", **selector):
        evidence_id = f"E-{index:016x}"
        check = {"role": role, "run_id": run_id, "view": view, "selector": selector,
                 "status": status, "evidence_id": evidence_id, "complete": complete, "count": count}
        env = {"id": evidence_id, "run_id": run_id, "view": view, "selector": {**selector, "limit": 10},
               "data": [], "digest": {"total": count, "partial": not complete}}
        return check, env

    def answer(self, parts, **extra):
        result = self.agent._answered("이 근거들을 확인해 줘.", {
            "status": "ok", "answer_checks": [check for check, _ in parts],
            "evidence": [env for _, env in parts if env is not None], **extra,
        })
        self.assertEqual(self.model.messages, [])
        self.assertEqual(self.service.calls, [])
        return result

    def test_scoped_zero_and_positive_partial_counts_stay_distinct(self):
        trace = self.check("file_trace", "files", 3, complete=False, status="limited",
                           where={"path": "/tmp/app.log"})
        read = self.check("file_read", "activities", 0, 2, kind="read", where={"object_label": "/tmp/app.log"})
        result = self.answer([trace, read], notes=["기존 조회 조건"], message="본문 설명")
        self.assertEqual(result["status"], "limited")
        self.assertEqual(result["answer_state"], "partial")
        text = result["message"]
        self.assertTrue(text.startswith("파일 흔적 · 조회한 범위에서 3건 확인 · 전체 건수 미확인"))
        self.assertIn("읽기 행위 · 해당 조회 범위에서 0건", text)
        self.assertLess(text.index("읽기 행위"), text.index("본문 설명"))
        self.assertLess(text.index("기존 조회 조건"), text.index("■ 파일"))
        self.assertEqual(result["evidence"], [trace[1], read[1]])

    def test_incomplete_zero_is_not_a_scoped_zero(self):
        part = self.check("http_request", "sessions", 0, kind="http", complete=False, status="limited")
        text = self.answer([part])["message"].split("\n\n", 1)[0]
        self.assertIn("전체 건수 미확인", text)
        self.assertNotIn("0건", text)

    def test_send_observation_is_reported_without_inferring_success(self):
        connection = self.check("tcp_conntrack", "conntrack", 3, kind="tcp")
        http = self.check("http_request", "sessions", 0, 2, kind="http")
        send = self.check("send_activity", "activities", 1, 3, kind="send")
        text = self.answer([connection, http, send])["message"].split("\n\n", 1)[0]
        self.assertIn("전송 행위 1건 확인", text)
        self.assertIn("데이터 전송 성공 여부는 이 근거만으로 판단할 수 없습니다.", text)

    def test_exact_native_count_survives_display_truncation(self):
        check, env = self.check("view", "between", 37)
        env.update(truncated=True, digest={"total": 37, "partial": True, "known_total": True})
        text = self.answer([(check, env)])["message"]
        self.assertTrue(text.startswith("통신 관계 37건 확인"))

    def test_scope_mismatches_are_not_displayed_or_remembered(self):
        for difference in ({"run_id": "other-run"}, {"view": "sockets"}, {"selector": {"pod": "other"}},
                           {"scope": {"unscoped_pod": "app/pod-a"}}):
            with self.subTest(difference=difference):
                check, env = self.check("view", "processes", 0, pod="uid-a")
                result = self.answer([(check, {**env, **difference})])
                self.assertEqual(result["status"], "unverified")
                self.assertEqual(result["answer_state"], "mismatch")
                self.assertEqual(result["evidence"], [])
                self.assertNotIn("0건", result["message"])

    def test_wrong_or_conflicting_ids_and_counts_are_not_asserted(self):
        check, env = self.check("view", "conntrack", 2)
        for parts in ([(check, {**env, "id": "E-000000000000000f"})],
                      [({**check, "count": 77}, env)],
                      [(check, env), (check, {**env, "digest": {"total": 77}})]):
            with self.subTest(parts=parts):
                result = self.answer(parts)
                headline = result["message"].split("\n\n", 1)[0]
                self.assertIn("근거 미확인", headline)
                self.assertNotIn("2건", headline)
                self.assertNotIn("77건", headline)

    def test_comparison_labels_each_run_without_changing_detail_order(self):
        old = self.check("view", "between", 4, run_id="run-old")
        new = self.check("view", "between", 8, 2, run_id="run-new")
        self.agent.targets = {"matched": ["이전 run 확인"]}
        result = self.answer([old, new], adjusted=["조건 확인"])
        remembered = self.agent._remember("비교해 줘.", result)
        text = remembered["message"]
        self.assertTrue(text.startswith("통신 관계 (run-old) 4건 확인"))
        self.assertIn("통신 관계 (run-new) 8건 확인", text)
        self.assertEqual(text.count("이름 확인:"), 1)
        self.assertLess(text.index("통신 관계 (run-new)"), text.index("이름 확인:"))
        self.assertLess(text.index("조건 확인"), text.index("■ 통신 관계"))
        self.assertEqual(remembered["evidence"], [old[1], new[1]])

    def test_all_failed_compound_keeps_the_fixed_error(self):
        check, _ = self.check("view", "sockets", None, status="error", complete=None)
        result = self.answer([({**check, "evidence_id": None}, None)],
                             status="error", error="unexpected backend error")
        self.assertEqual(result["status"], "error")
        self.assertIn("조회에 실패", result["message"])
        self.assertNotIn("0건", result["message"])


if __name__ == "__main__":
    unittest.main()

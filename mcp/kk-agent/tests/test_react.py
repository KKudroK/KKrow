"""ReAct loop (agent/react.py, 12-08): the model reads step by step and answers from what it saw.

Built from the 12-08 RS01 S3 failures:
- [10]~[13] "45로 시작하는 ip": the "contains 45" search found 18 rows, but the
  model never saw them, and the same plan ran four times. Here the model reads
  the rows and picks the ones that start with 45 itself;
- [07]/[14] "없다" from a partial or capped read;
- [09] every sentence removed in silence, leaving an empty answer.
"""
import json
import re
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent import InvestigationAgent
from agent.react import ACTION_SCHEMA, REACT_SYSTEM, ReactLoop

RUN = "rs01-s3-20261204-62873ad"
INDICATORS = [
    {"indicator_kind": "ip", "indicator_value": "123.245.9.147", "ip_scope": "public", "occurrence_count": 9,
     "source_view": "sockets", "host_pid": 6189},
    {"indicator_kind": "ip", "indicator_value": "45.33.32.156", "ip_scope": "public", "occurrence_count": 3,
     "source_view": "sessions", "host_pid": 6189},
    {"indicator_kind": "ip", "indicator_value": "45.9.20.1", "ip_scope": "public", "occurrence_count": 7,
     "source_view": "sockets", "host_pid": 2303},
    {"indicator_kind": "ip", "indicator_value": "10.0.0.45", "ip_scope": "private", "occurrence_count": 1,
     "source_view": "sockets", "host_pid": 2303},
]
PROCESSES = [{"host_pid": 6189, "node_id": "node-a", "process_key": "6189:7", "comm": "telemetry-heart",
              "pod_uid": "uid-1", "pod_name": "telemetry-0", "pod_namespace": "obs"}]


class FakeCLI:
    """rrudrok's paged list output for a few views; indicators' --value is a substring search."""

    def __init__(self, tables):
        self.tables = tables
        self.pages = []
        self.timeout_after = None

    def capabilities(self):
        return {"commands": {}}

    def show_page(self, path, view, *, offset, limit, **selectors):
        rows = list(self.tables.get(view, []))
        if view == "indicators" and selectors.get("query"):
            rows = [row for row in rows if selectors["query"] in row["indicator_value"]]  # --value: contains
        if self.timeout_after is not None and offset >= self.timeout_after:
            from mcp_server.rrudrok_cli import CLITimeout
            raise CLITimeout("rrudrok query timed out")
        self.pages.append((view, selectors))
        return {"items": rows[offset:offset + limit], "has_more": offset + limit < len(rows), "total": len(rows),
                "offset": offset}

    def show(self, path, view, **selectors):
        return list(self.tables.get(view, []))


def capture_service(tables=None):
    from mcp_server.service import Service
    service = Service.__new__(Service)
    service.config = SimpleNamespace(
        limits=SimpleNamespace(max_rows=50, result_bytes=12000, query_timeout_s=10),
        model=SimpleNamespace(num_ctx=65536, confidence_threshold=0.6, model_answer=False),
        agent=SimpleNamespace(mode="react"), paths=SimpleNamespace())
    service.cli = FakeCLI(tables or {"indicators": INDICATORS, "processes": PROCESSES})
    service.get_status = Mock(return_value={"status": "complete", "run_id": RUN})
    service._run = Mock(return_value=Path("out"))
    service.roots = []
    service.audit = Mock()
    return service


class ScriptModel:
    """Each answer is JSON text or a function of the messages so far (to cite the evidence ID it saw)."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def chat(self, messages, schema=None):
        self.calls.append((list(messages), schema))
        answer = self.answers.pop(0)
        return json.dumps(answer(messages) if callable(answer) else answer, ensure_ascii=False)


def last_evidence(messages):
    return re.findall(r"E-[0-9a-f]{16}", "\n".join(m["content"] for m in messages if m["role"] == "user"))[-1]


def act(tool, **args):
    return {"tool": tool, "args": args}


def agent_with(answers, service=None):
    service = service or capture_service()
    agent = InvestigationAgent(service, model_client=ScriptModel(answers))
    agent.state.update(case_id="rs01", run_id=RUN,
                       catalog={"cases": ["rs01"], "runs": [{"run_id": RUN, "status": "complete"}], "pods": {}})
    return agent, service


PREFIX = act("rows", view="indicators", kind="ip", query="45")


def prefix_answer(messages):
    evidence = last_evidence(messages)
    return act("answer", text="45로 시작하는 IP는 45.33.32.156과 45.9.20.1 두 개입니다.", basis="evidence",
               cites=[{"evidence_id": evidence, "value": "45.33.32.156"}, {"evidence_id": evidence, "value": "45.9.20.1"}])


class ReactLoopTests(unittest.TestCase):
    def test_react_mode_takes_every_question_and_classic_stays_available(self):
        agent, _ = agent_with([])
        self.assertIsInstance(agent.react, ReactLoop)
        classic = InvestigationAgent(SimpleNamespace(config=SimpleNamespace(model=SimpleNamespace())),
                                     model_client=ScriptModel([]))
        self.assertIsNone(classic.react)  # a config without [agent] keeps the classic path

    def test_a_prefix_question_reads_every_contains_match_and_the_model_picks(self):
        agent, service = agent_with([PREFIX, prefix_answer])
        result = agent.handle("45로 시작하는 ip 알려줘")
        self.assertEqual(result["status"], "ok")
        self.assertTrue(result["message"].startswith("45로 시작하는 IP는 45.33.32.156과 45.9.20.1 두 개입니다."))
        observation = agent.model.calls[1][0][-1]["content"]
        # Every "contains 45" row is in front of the model, 123.245.9.147 and 10.0.0.45 included.
        self.assertIn("조건에 맞는 행 4건 · 끝까지 읽음, 전부 보임 · 아래 1~4번째", observation)
        for value in ("123.245.9.147", "45.33.32.156", "45.9.20.1", "10.0.0.45"):
            self.assertIn(f"indicator_value={value}", observation)
        self.assertEqual(service.cli.pages[0], ("indicators", {"kind": "ip", "query": "45"}))
        self.assertIn("조회: rows view=indicators kind=ip query=45 → 4건", result["message"])

    def test_no_row_count_limit_only_the_room_left_in_the_context(self):
        many = [{**INDICATORS[0], "indicator_value": f"45.0.{n // 250}.{n % 250}"} for n in range(600)]
        service = capture_service({"indicators": many})
        agent, _ = agent_with([PREFIX, act("ask", question="x")], service)
        agent.handle("45로 시작하는 ip 알려줘")
        observation = agent.model.calls[1][0][-1]["content"]
        self.assertIn("아래 1~600번째", observation)  # 600 rows: far past the old 15/50
        service.config.model.num_ctx = 8192        # a small context: the rest is named, not dropped silently
        agent, _ = agent_with([PREFIX, act("ask", question="x")], service)
        agent.handle("45로 시작하는 ip 알려줘")
        observation = agent.model.calls[1][0][-1]["content"]
        self.assertIn("끝까지 읽음, 일부만 보임", observation)
        self.assertRegex(observation, r"나머지는 offset=\d+로 이어 읽기")

    def test_the_next_turn_sees_the_previous_question_answer_and_reads(self):
        agent, _ = agent_with([PREFIX, prefix_answer, act("ask", question="어느 IP를 볼까요?")])
        agent.handle("45로 시작하는 ip 알려줘")
        agent.handle("그중에 sockets에서 나온 거")
        messages = agent.model.calls[-1][0]
        self.assertEqual(messages[1], {"role": "user", "content": "45로 시작하는 ip 알려줘"})
        self.assertEqual(messages[2]["role"], "assistant")
        self.assertIn("45.33.32.156과 45.9.20.1", messages[2]["content"])
        self.assertIn("(조회: rows view=indicators kind=ip query=45 → 4건", messages[2]["content"])
        self.assertTrue(messages[3]["content"].endswith("[질문] 그중에 sockets에서 나온 거"))

    def test_the_same_read_is_not_run_twice(self):
        agent, service = agent_with([PREFIX, PREFIX, prefix_answer])
        agent.handle("45로 시작하는 ip 알려줘")
        self.assertEqual(len([page for page in service.cli.pages if page[0] == "indicators"]), 1)
        self.assertIn("같은 조회를 이미 했습니다([관측 1])", agent.model.calls[2][0][-1]["content"])

    def test_an_answer_with_values_it_did_not_read_goes_back_with_reasons(self):
        def invented(messages):
            return act("answer", text="45로 시작하는 IP는 45.1.2.3입니다.", basis="evidence",
                       cites=[{"evidence_id": last_evidence(messages), "value": "45.1.2.3"}])
        agent, _ = agent_with([PREFIX, invented, prefix_answer])
        result = agent.handle("45로 시작하는 ip 알려줘")
        self.assertEqual(result["status"], "ok")
        sent_back = agent.model.calls[2][0][-1]["content"]
        self.assertTrue(sent_back.startswith("[답 반려]"))
        self.assertIn("'45.1.2.3'은", sent_back)
        self.assertIn("IP 45.1.2.3는 읽은 근거에 없습니다", sent_back)

    def test_an_answer_that_keeps_failing_is_shown_with_what_is_unverified_never_emptied(self):
        bad = act("answer", text="45.1.2.3이 있습니다.", basis="evidence")
        agent, _ = agent_with([PREFIX, bad, bad, bad])
        result = agent.handle("45로 시작하는 ip 알려줘")
        self.assertEqual(result["status"], "limited")
        self.assertTrue(result["message"].startswith("45.1.2.3이 있습니다."))
        self.assertIn("※ 아래 값은 읽은 근거에서 확인되지 않았습니다: IP 45.1.2.3", result["message"])

    def test_absence_needs_a_read_that_reached_the_end(self):
        sockets = [{"node_id": "node-a", "dst_ip": f"10.1.{n // 250}.{n % 250}", "fd": n} for n in range(300)]
        service = capture_service({"sockets": sockets})
        service.cli.timeout_after = 128  # rrudrok times out on the second page
        read = act("rows", view="sockets", query="123.")

        def absent(messages):
            return act("answer", text="외부 IP와 통신한 소켓은 없습니다.", basis="evidence",
                       absence=[last_evidence(messages)])

        def honest(messages):
            return act("answer", text="읽은 소켓 128개 안에서는 123으로 시작하는 연결이 없었고, 나머지는 확인하지 못했습니다.",
                       basis="evidence")
        agent, _ = agent_with([read, absent, honest], service)
        result = agent.handle("외부 통신 흔적이 있어?")
        observation = agent.model.calls[1][0][-1]["content"]
        self.assertIn("일부만 읽음(전체를 확인하지 못함)", observation)
        self.assertIn("일부만 읽은 결과라 '없다'의 근거가 될 수 없습니다", agent.model.calls[2][0][-1]["content"])
        self.assertTrue(result["message"].startswith("읽은 소켓 128개 안에서는"))

    def test_tool_errors_come_back_as_observations_and_stalls_are_noticed(self):
        unknown = act("rows", view="indicators", where={"risk": "high"})
        other = act("rows", view="indicators", where={"danger": 1})
        agent, _ = agent_with([unknown, other, act("ask", question="어떤 기준의 위험도를 말씀하시나요?")])
        result = agent.handle("위험도 높은 순으로 알려줘")
        first = agent.model.calls[1][0][-1]["content"]
        self.assertIn("오류: Unsupported search field for show indicators: risk (fields:", first)
        self.assertIn("occurrence_count", first)  # the fields that do exist
        self.assertIn("[알림] 두 번 연속 새 근거가 없습니다", agent.model.calls[2][0][-1]["content"])
        self.assertEqual(result["status"], "clarification")

    def test_the_safety_ceiling_asks_for_an_answer_from_what_was_read(self):
        reads = [act("rows", view="indicators", offset=n) for n in (1, 2)]

        def final(messages):
            return act("answer", text="지표는 4건입니다.", basis="evidence")
        agent, _ = agent_with([*reads, final])
        agent.react.max_steps = 2
        result = agent.handle("지표 전부 정리해 줘")
        _, schema = agent.model.calls[-1]
        self.assertEqual(schema["properties"]["tool"]["enum"], ["answer"])
        self.assertIn("[한도] 조회를 2번 했습니다", agent.model.calls[-1][0][-1]["content"])
        self.assertIn("'계속'이라고 하면 이어서 조사합니다", result["message"])
        self.assertIn("미완료", agent.state["dialogue"][-1]["reads"])

    def test_a_model_that_never_answers_still_ends_with_what_was_read(self):
        agent, _ = agent_with([PREFIX] + [act("answer", text="45.1.2.3", basis="evidence")] * 3)
        agent.react.max_steps = 1
        result = agent.handle("45로 시작하는 ip")
        self.assertEqual(result["status"], "limited")  # three rejections, then shown with what is unverified
        agent, _ = agent_with([PREFIX] + ["not json"] * 30)
        agent.model.answers = [PREFIX] + ["{}"] * 30
        agent.react.max_steps = 1
        result = agent.handle("45로 시작하는 ip")
        self.assertTrue(result["message"].startswith("답을 확정하지 못했습니다."))
        self.assertLessEqual(len(agent.model.calls), 1 + 2 + 4 + 1)

    def test_general_and_unrelated_answers_show_the_models_own_words(self):
        # 12-08: "분석할 수 있는 덤프 있어?" came back as the fixed scope reply three
        # times; the model's text was replaced whenever it chose general or off.
        from agent.resolve import _SCOPE_REPLY
        agent, _ = agent_with([act("answer", text="eBPF는 커널 안에서 작은 프로그램을 돌리는 기능입니다.", basis="general")])
        message = agent.handle("eBPF가 뭐야?")["message"]
        self.assertTrue(message.startswith("eBPF는 커널 안에서"))
        self.assertIn("덤프 근거가 아닌 일반 설명", message)
        self.assertNotIn(_SCOPE_REPLY["general"], message)
        agent, _ = agent_with([act("answer", text="안녕하세요. 메모리 덤프 분석을 돕는 KKrow입니다.", basis="off")])
        result = agent.handle("안녕")
        self.assertEqual(result["message"], "안녕하세요. 메모리 덤프 분석을 돕는 KKrow입니다.")
        self.assertEqual(agent.state["dialogue"][-1]["answer"], "안녕하세요. 메모리 덤프 분석을 돕는 KKrow입니다.")

    def test_the_dump_list_question_is_answered_from_the_list_tool(self):
        service = capture_service()
        service.list_dumps = Mock(return_value={"status": "ok", "cases": [{"case_id": "rs01"}, {"case_id": "rs04"}]})
        with patch.object(InvestigationAgent, "call", lambda self, name, args: getattr(service, name)(**args)):
            agent, _ = agent_with([act("list_dumps"),
                                   act("answer", text="등록된 덤프는 rs01, rs04 두 개입니다.", basis="evidence")], service)
            result = agent.handle("분석할 수 있는 덤프 있어?")
        self.assertTrue(result["message"].startswith("등록된 덤프는 rs01, rs04 두 개입니다."))
        self.assertIn("list_dumps", REACT_SYSTEM.split("[화면]")[0])
        self.assertIn("KKrow는 쿠버네티스 노드의 메모리 덤프를 분석하는 도구다", REACT_SYSTEM)

    def test_each_step_is_traced_with_its_thinking_and_written_to_the_state_folder(self):
        import tempfile
        from agent.router import ModelError

        class ThinkingModel(ScriptModel):
            def chat(self, messages, schema=None):
                self.last_reasoning = f"생각 {len(self.calls) + 1}: 덤프 목록부터 본다."
                self.last_stats = {"thinking_eval_count": 40, "eval_count": 12, "eval_duration": 5}
                return super().chat(messages, schema)

        with tempfile.TemporaryDirectory() as folder:
            service = capture_service()
            service.config.paths = SimpleNamespace(state=Path(folder))
            agent = InvestigationAgent(service, model_client=ThinkingModel([PREFIX, prefix_answer]))
            agent.state.update(case_id="rs01", run_id=RUN,
                               catalog={"cases": ["rs01"], "runs": [{"run_id": RUN, "status": "complete"}], "pods": {}})
            agent.handle("45로 시작하는 ip")
            trace = agent.handle("/trace")["message"]
            self.assertIn("[방금 질문] 45로 시작하는 ip · 2단계", trace)
            self.assertIn("1. rows view=indicators kind=ip query=45", trace)
            self.assertIn("생각: 생각 1: 덤프 목록부터 본다.", trace)
            self.assertRegex(trace, r"결과: E-[0-9a-f]{16} · indicators")
            self.assertIn("기록 파일: " + str(Path(folder) / "react"), trace)
            self.assertIn("2. answer", trace)
            files = list((Path(folder) / "react").glob("*.jsonl"))
            self.assertEqual(len(files), 1)
            record = json.loads(files[0].read_text(encoding="utf-8").splitlines()[-1])
            self.assertEqual([step["tool"] for step in record["steps"]], ["rows", "answer"])
            self.assertEqual(record["steps"][0]["tokens"], {"thinking_eval_count": 40, "eval_count": 12})
            self.assertEqual(record["outcome"], "ok")

            # A failed model call still leaves the turn's trace.
            agent.model.answers = []
            agent.model.chat = Mock(side_effect=ModelError("Ollama 서버에 연결하지 못했습니다.", code="connection"))
            agent.handle("외부 통신 정보 보여줘")
            self.assertEqual(agent.react.last_trace["outcome"], "error")
            self.assertEqual(len(files[0].read_text(encoding="utf-8").splitlines()), 2)

    def test_trace_needs_the_react_mode(self):
        classic = InvestigationAgent(SimpleNamespace(config=SimpleNamespace(model=SimpleNamespace())),
                                     model_client=ScriptModel([]))
        self.assertIn("ReAct 모드", classic.handle("/trace")["message"])
        agent, _ = agent_with([])
        self.assertIn("아직 기록된 질문이 없습니다", agent.handle("/trace")["message"])

    def test_the_process_tool_confirms_one_process_as_the_current_subject(self):
        def answer(messages):
            return act("answer", text="PID 6189는 노드 node-a의 telemetry-heart입니다.", basis="evidence")
        agent, _ = agent_with([act("process", pid=6189), answer])
        result = agent.handle("pid 6189 뭐야")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(agent.state["memo"]["subject"]["process_key"], "6189:7")

    def test_starting_an_analysis_stops_for_the_analysts_approval(self):
        approval = {"status": "approval_required", "approval": {"id": "ap-1", "action": "start_analysis",
                                                                 "details": {"case_id": "rs01"}}}
        agent, _ = agent_with([act("start_analysis")])
        with patch("agent.cells.analyze.run_selected", return_value=approval):
            result = agent.handle("rs01 분석 시작해")
        self.assertEqual(result["status"], "approval_required")
        self.assertEqual(agent.state["pending"]["id"], "ap-1")

    def test_the_action_schema_and_prompt_offer_every_tool_and_condition(self):
        tools = ACTION_SCHEMA["properties"]["tool"]["enum"]
        for tool in tools:
            self.assertIn(f"- {tool}" if tool not in ("list_dumps", "list_runs", "audit", "select_pod", "select_case")
                          else tool, REACT_SYSTEM)
        # No condition language of our own (12-08): contains search, equal values, then the model picks.
        arguments = ACTION_SCHEMA["properties"]["args"]["properties"]
        for removed in ("sort", "group_by", "limit"):
            self.assertNotIn(removed, arguments)
        self.assertNotIn("45", REACT_SYSTEM)


class ConfigTests(unittest.TestCase):
    def test_react_is_the_default_mode_and_num_ctx_has_room(self):
        import tempfile
        from mcp_server.config import Config
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "c.toml"
            path.write_text("[paths]\n", encoding="utf-8")
            config = Config.load(path)
            self.assertEqual((config.agent.mode, config.model.num_ctx), ("react", 65536))
            path.write_text('[agent]\nmode = "classic"\n', encoding="utf-8")
            self.assertEqual(Config.load(path).agent.mode, "classic")
            path.write_text('[agent]\nmode = "auto"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                Config.load(path)


if __name__ == "__main__":
    unittest.main()

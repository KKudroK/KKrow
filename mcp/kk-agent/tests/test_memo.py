"""Context memo and the resolve step: code between the router and the cells."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from agent import InvestigationAgent
from agent import memo
from agent.presentation import render_result
from agent.resolve import match, resolve
from agent.router import RouteDecision
from agent.state import initial_state

E1 = "E-0123456789abcdef"
DRIFT = {"id": E1, "view": "drift", "truncated": False, "data": [
    {"drift_id": "drift:44", "comm": "networkd-dispat", "pod_namespace": "lab", "pod_name": "report-api"},
    {"drift_id": "drift:51", "comm": "python3", "pod_namespace": "lab", "pod_name": "billing"}]}
PODS = {"id": "E-1111111111111111", "view": "pods", "truncated": False, "data": [
    {"pod_namespace": "lab", "pod_name": "report-api"}, {"pod_namespace": "lab", "pod_name": "billing"}]}


class Service:
    def __init__(self):
        self.calls = []
        self.config = SimpleNamespace(
            model=SimpleNamespace(name="gpt-oss:20b", host="http://127.0.0.1:11434", temperature=0,
                                  num_ctx=8192, confidence_threshold=0.6),
            limits=SimpleNamespace(approval_ttl_s=300),
            sandbox=SimpleNamespace(image="rr-codeact-runner:1", timeout_s=60, max_calls=30,
                                    max_iterations=8, output_bytes=4096))
        self.cases = [{"case_id": "k3s-falco", "available": True}, {"case_id": "worker-a", "available": True}]
        self.pods = [{"uid": "uid-report", "label": "lab/report-api", "state": "active", "dumps": 0, "live": 3},
                     {"uid": "uid-billing", "label": "lab/billing", "state": "active", "dumps": 0, "live": 2}]

    def call(self, name, args):
        self.calls.append((name, args))
        if name == "list_dumps":
            return {"status": "ok", "cases": self.cases}
        if name == "list_runs":
            return {"status": "ok", "runs": [{"run_id": "14101d46-27ba-4ce4-94af-743d767e8bdc", "case_id": "k3s-falco",
                                              "status": "complete"},
                                             {"run_id": "w1-final", "case_id": "worker-a", "status": "complete"}]}
        if name == "list_pods":
            return {"status": "ok", "pods": self.pods}
        if name == "get_result":
            return {"status": "ok", "evidence": PODS if args.get("view") == "pods" else DRIFT}
        if name == "extract_iocs":
            return {"status": "ok", "items": [{"type": "ipv4", "value": "203.0.113.7"},
                                              {"type": "ipv4", "value": "198.51.100.9"}]}
        if name == "lookup_iocs":
            return {"status": "approval_required", "approval": {"id": "i", "action": name, "details": args}}
        if name == "check_case":
            return {"status": "ok", "case_id": args["case_id"], "check": {}}
        if name == "start_analysis":
            return {"status": "approval_required", "approval": {"id": "a", "action": name, "details": args}}
        return {"status": "ok"}

    def approve(self, approval_id, approved):
        return {"status": "started", "run_id": "k3s-falco-2"} if approved else {"status": "denied"}


class Model:
    """Return scripted router and picker JSON, and no usable prose."""
    def __init__(self, *routes):
        self.routes = list(routes)
        self.messages = []

    def chat(self, messages, schema=None):
        self.messages.append(messages)
        if schema is not None:
            return self.routes.pop(0)
        return "답변을 만들지 못했습니다"


def decision(**value):
    base = {"understood": "", "scope": "project", "route": "query", "mode": "fixed", "view": "drift", "action": None,
            "refs": [], "mentions": {}, "filters": {}, "confidence": 0.9, "ask_back": None}
    base.update(value)
    return json.dumps(base, ensure_ascii=False)


class MemoTests(unittest.TestCase):
    def test_items_follow_screen_numbers(self):
        result = {"status": "ok", "runs": [{"run_id": "a-1", "status": "complete"}, {"run_id": "/bad", "status": "x"},
                                           {"run_id": "a-3", "status": "failed"}]}
        text = render_result(result)
        items = memo.screen_items(result)
        self.assertIn("1. a-1: 완료", text)
        self.assertIn("3. a-3: 실패", text)
        self.assertEqual([i["ref"] for i in items], ["#1", "#2", "#3"])
        self.assertEqual(items[2]["target"], {"run": "a-3"})
        self.assertEqual(items[1]["target"], {})  # shown as unknown, never selectable

    def test_model_written_answer_orders_items_by_appearance(self):
        result = {"status": "ok", "evidence": DRIFT}
        items = memo.screen_items(result, "drift:51 python3 프로세스와 drift:44가 보입니다", "model")
        self.assertEqual([i["label"].split()[0] for i in items], ["drift:51", "drift:44"])
        self.assertEqual(items[0]["ref"], "#1")
        self.assertEqual(items[0]["target"], {"evidence_id": E1, "pod": "lab/billing"})

    def test_memo_is_bounded_and_drops_old_questions_first(self):
        state = initial_state()
        state.update(case_id="k3s-falco", run_id="r1")
        state["memo"]["last"] = {"question": "변조 보여 줘", "route": "query", "mode": "fixed", "view": "drift",
                                 "action": None, "status": "ok"}
        state["memo"]["items"] = memo.screen_items({"evidence": DRIFT})
        state["memo"]["history"] = ["가" * 200] * 4
        state["catalog"] = {"cases": ["c" * 40] * 10, "runs": [], "pods": {}}
        text = memo.build(state)
        self.assertLessEqual(len(text.encode("utf-8")), memo.MEMO_BUDGET)
        self.assertIn("[현재 선택] case=k3s-falco run=r1", text)
        self.assertIn("#1 변조 흔적 drift:44 comm=networkd-dispat pod=lab/report-api [" + E1 + "]", text)
        self.assertIn("[되물은 말] 없음", text)
        self.assertNotIn("[이전 질문]", text)  # lowest priority, dropped for the budget

    def test_clarification_keeps_the_last_screen_and_records_the_question(self):
        state = initial_state()
        state["memo"]["items"] = memo.screen_items({"evidence": DRIFT})
        d = SimpleNamespace(route="analyze", mode="fixed", view="none", action="start_analysis")
        memo.update(state, "분석해", d, {"status": "clarification"}, "어느 덤프를 분석할까요?", "cell")
        self.assertEqual(len(state["memo"]["items"]), 2)
        self.assertEqual(state["memo"]["asked"]["action"], "start_analysis")
        self.assertIn("하려던 일: analyze/start_analysis", memo.build(state))
        memo.update(state, "디스크", SimpleNamespace(route="server", mode="fixed", view="none", action="server_status"),
                    {"status": "ok", "disk": {}}, "디스크", "fixed")
        self.assertEqual(state["memo"]["items"], [])
        self.assertIsNone(state["memo"]["asked"])
        self.assertEqual(state["memo"]["history"], ["분석해"])


class MatchTests(unittest.TestCase):
    def test_numbered_dump_names_come_from_the_available_cases(self):
        from agent.resolve import match_case
        names = ["lab014-morning", "lab140", "other14"]
        self.assertEqual(match_case("L14", names), (names[0], [names[0]]))
        self.assertEqual(match_case("lab14", names), (names[0], [names[0]]))
        self.assertEqual(match_case("lab1", names), (None, []))
        self.assertEqual(match_case("lab15", names), (None, []))
        more = names + ["lab014-evening"]
        self.assertEqual(match_case("l14", more), (None, [names[0], more[-1]]))
        self.assertEqual(match_case("l14", more + ["l14"]), ("l14", ["l14"]))

    def test_match_order_and_ambiguity(self):
        names = ["drive-t1190-20261126", "drive-t1190-manual-20261126", "k3s-falco"]
        self.assertEqual(match("k3s-falco", names)[0], "k3s-falco")
        self.assertEqual(match("K3S_FALCO", names)[0], "k3s-falco")
        self.assertEqual(match("manual", names)[0], "drive-t1190-manual-20261126")
        self.assertEqual(match("drive", names), (None, names[:2]))
        self.assertEqual(match("k3", names), (None, ["k3s-falco"]))  # too short to pick by prefix
        self.assertEqual(match("blue", names), (None, []))
        self.assertEqual(match("14101d46", ["14101d46-27ba-4ce4", "w1-final"])[0], "14101d46-27ba-4ce4")


class ResolveTests(unittest.TestCase):
    def agent(self, *routes):
        self.service = Service()
        self.model = Model(*routes)
        return InvestigationAgent(self.service, model_client=self.model)

    def tools(self):
        return [name for name, _ in self.service.calls if name not in ("list_dumps", "list_runs")]

    def test_analysis_binds_typed_dump_when_router_only_identifies_the_action(self):
        agent = self.agent(decision(route="analyze", view="none", action="start_analysis"))
        self.service.cases = [{"case_id": "lab021-evening", "available": True}]
        agent.handle("l21 덤프를 처음부터 살펴봐 주세요")
        self.assertIn(("start_analysis", {"case_id": "lab021-evening", "verify_hashes": False,
                                          "fresh": True}), self.service.calls)

    def test_off_topic_and_general_use_no_tool_and_no_answer_model(self):
        agent = self.agent(decision(scope="off", route="none", view="none"),
                           decision(scope="general", route="none", view="none"))
        off = agent.handle("점심 뭐 먹지?")
        self.assertIn("덤프 분석과 분석 서버 관리만", off["message"])
        general = agent.handle("memfd가 뭐야?")
        self.assertIn("일반 개념 설명은 지원하지 않습니다", general["message"])
        self.assertEqual(self.tools(), [])
        self.assertEqual(len(self.model.messages), 2)  # router only, no answer-writing call

    def test_symbols_only_input_never_reaches_the_router(self):
        agent = self.agent()
        result = agent.handle(";'")
        self.assertEqual(result["status"], "clarification")
        self.assertEqual(self.model.messages, [])

    def test_ref_points_at_the_previous_screen_item(self):
        agent = self.agent(decision(view="drift"), self.plan(),
                           decision(mode="codeact", view="none", refs=["#2"], understood="#2 python3가 한 일"),
                           self.plan("investigate", {"view": "drift"}, {"view": "timeline"}))
        agent.handle("/use w1-final")
        agent.handle("변조 흔적 보여 줘")
        with patch("agent.cells.query_codeact.run") as codeact:
            agent.handle("두 번째 거 왜 그런지 파 봐")
        codeact.assert_not_called()
        self.assertEqual(agent.state["focus"], {})
        self.assertEqual(agent.targets["pod"]["uid"], "uid-billing")
        self.assertEqual(self.service.calls[-1][1]["pod"], "uid-billing")
        self.assertEqual(agent.state["memo"]["last_pod"]["label"], "lab/billing")
        self.assertEqual(agent.targets["evidence_ids"], [E1])
        self.assertEqual(agent.targets["items"][0]["label"].split()[0], "drift:51")
        router_calls = [m for m in self.model.messages if m[-1]["content"].startswith(("[메모]", "[앞 대화]"))]
        second = router_calls[1][-1]["content"]
        self.assertTrue(second.startswith("[앞 대화]\n분석가: 변조 흔적 보여 줘\n"))
        self.assertIn("#2 변조 흔적 drift:51 comm=python3 pod=lab/billing", second)
        self.assertIn("[직전 질문] 변조 흔적 보여 줘", second)
        self.assertTrue(second.endswith("[질문] 두 번째 거 왜 그런지 파 봐"))

    def test_missing_ref_asks_back(self):
        agent = self.agent(decision(refs=["#3"]))
        agent.handle("/use w1-final")
        result = agent.handle("세 번째 거")
        self.assertEqual(result["status"], "clarification")
        self.assertIn("#3 항목이 없습니다", result["message"])
        self.assertEqual(self.tools(), [])

    def test_run_prefix_selects_the_run_and_its_case(self):
        agent = self.agent(decision(view="summary", mentions={"run": "14101d46"}),
                           self.plan("show", {"view": "summary"}))
        result = agent.handle("run 14101d46 요약")
        self.assertEqual(agent.state["run_id"], "14101d46-27ba-4ce4-94af-743d767e8bdc")
        self.assertEqual(agent.state["case_id"], "k3s-falco")
        self.assertIn("이름 확인: '14101d46' → 14101d46-27ba-4ce4-94af-743d767e8bdc", result["message"])

    def test_pod_name_is_matched_against_the_runs_pods(self):
        agent = self.agent(decision(view="between", mentions={"pod": "billing"}), self.plan("show", {"view": "between"}))
        agent.handle("/use w1-final")
        agent.handle("billing 통신 보여 줘")
        self.assertEqual(agent.state["focus"], {})
        self.assertEqual(agent.targets["pod"]["uid"], "uid-billing")
        self.assertEqual(self.service.calls[-1], ("get_result", {"run_id": "w1-final", "view": "between", "limit": 10,
                                                                 "offset": 0, "pod": "uid-billing"}))

    def test_process_owner_mistaken_for_a_pod_is_left_to_the_selected_view(self):
        agent = self.agent()
        agent.handle("/use w1-final")
        routed = RouteDecision.parse(decision(view="open-files", mentions={"pod": "nginx"}))
        agent.state["question"] = "nginx가 연 파일을 보여 줘"
        _, early_result = resolve(agent, routed)
        self.assertIsNone(early_result)
        self.assertNotIn("pod", agent.targets)
        self.assertIn("list_pods", self.tools())

    def test_pod_command_without_a_name_clears_the_pod(self):
        agent = self.agent(decision(view="between", mentions={"pod": "billing"}), self.plan("show", {"view": "between"}))
        agent.handle("/use w1-final")
        self.assertEqual(len(self.model.messages), 0)
        agent.handle("billing 통신 보여 줘")
        self.assertEqual(agent.handle("/pod")["message"], "파드 선택을 풀었습니다. 이제 run 전체를 봅니다.")
        self.assertEqual(len(self.model.messages), 2)
        self.assertEqual(agent.state["focus"], {})
        self.assertNotIn("last_pod", agent.state["memo"])

    def test_same_name_pods_pick_the_one_with_dumps_by_uid(self):
        # 11-29 EC2: t1190-victim was a dead pod and a target pod; the ask-back
        # listed the same name twice and could not be answered.
        agent = self.agent(decision(view="between", mentions={"pod": "t1190-victim"}),
                           self.plan("show", {"view": "between"}))
        self.service.pods = [{"uid": "uid-target", "label": "attack-lab/t1190-victim", "state": "target", "dumps": 3, "live": 2},
                             {"uid": "uid-dead", "label": "attack-lab/t1190-victim", "state": "dead", "dumps": 0, "live": 0}]
        agent.handle("/use w1-final")
        result = agent.handle("t1190-victim 통신 보여 줘")
        self.assertEqual(agent.state["focus"], {})
        self.assertEqual(agent.targets["pod"]["uid"], "uid-target")
        self.assertEqual(self.service.calls[-1][1]["pod"], "uid-target")
        self.assertIn("같은 이름 파드 2개(target, dead) 중 target 파드를 봤습니다", result["message"])
        self.assertNotIn("여러 개입니다", result["message"])

    def test_unknown_name_refreshes_the_list_once_then_asks(self):
        agent = self.agent(decision(route="analyze", view="none", action="start_analysis", mentions={"case": "testbed"}))
        result = agent.handle("testbed 분석해")
        self.assertEqual(result["status"], "clarification")
        self.assertIn("k3s-falco, worker-a", result["message"])
        self.assertEqual([n for n, _ in self.service.calls].count("list_dumps"), 2)
        self.assertEqual(self.tools(), [])

    @staticmethod
    def plan(need="show", *screens):
        return json.dumps({"need": need, "screens": list(screens) or [{"view": "drift"}]}, ensure_ascii=False)

    def tool_choices(self):
        return [m for m in self.model.messages if m[-1]["content"].startswith("[도구 고르기]")]

    def test_query_cell_picks_the_screen_and_its_selectors(self):
        agent = self.agent(decision(view="none"), self.plan("show", {"view": "drift", "kind": "memfd_fileless"}))
        agent.handle("/use w1-final")
        agent.handle("memfd 흔적 있어?")
        self.assertEqual(self.service.calls[-1], ("get_result", {"run_id": "w1-final", "view": "drift", "limit": 10,
                                                                 "offset": 0, "kind": "memfd_fileless"}))
        choices = self.tool_choices()
        self.assertEqual(len(choices), 1)
        self.assertEqual(agent.state["memo"]["last"]["view"], "drift")
        self.assertEqual(agent.query_plan["need"], "show")

    def test_tool_choice_continues_the_router_conversation(self):
        routed = decision(view="none")
        agent = self.agent(routed, self.plan())
        agent.handle("/use w1-final")
        agent.handle("memfd 흔적 있어?")
        router_call = next(m for m in self.model.messages if m[-1]["content"].endswith("[질문] memfd 흔적 있어?"))
        choice = self.tool_choices()[0]
        # Same prefix, memo and question, then the router's answer exactly as written.
        self.assertEqual(choice[:-1], [*router_call, {"role": "assistant", "content": routed}])
        self.assertIn("[현재 선택] run=w1-final pod=없음", choice[-1]["content"])

    def test_selectors_a_screen_does_not_accept_are_dropped(self):
        agent = self.agent(decision(view="none"),
                           self.plan("show", {"view": "pods", "kind": "memfd_fileless", "query": "x", "section": "tree"}))
        agent.handle("/use w1-final")
        agent.handle("파드들 보여 줘")
        self.assertEqual(self.service.calls[-1], ("get_result", {"run_id": "w1-final", "view": "pods", "limit": 10, "offset": 0}))

    def test_show_with_two_screens_reads_both_without_codeact(self):
        agent = self.agent(decision(view="none"), self.plan("show", {"view": "drift"}, {"view": "pods"}))
        agent.handle("/use w1-final")
        with patch("agent.cells.query_codeact.run") as codeact:
            result = agent.handle("변조 흔적이랑 파드 목록 같이 보여 줘")
        self.assertEqual(codeact.call_count, 0)
        self.assertEqual([args["view"] for name, args in self.service.calls if name == "get_result"], ["drift", "pods"])
        self.assertEqual(result["views"], ["drift", "pods"])
        self.assertIn(E1, result["message"])
        self.assertIn("E-1111111111111111", result["message"])
        # Rows of both screens, numbered in screen order.
        self.assertEqual([i["ref"] for i in agent.state["memo"]["items"]], ["#1", "#2", "#3", "#4"])
        self.assertEqual(agent.state["memo"]["last"]["view"], "drift+pods")
        self.assertIn("[직전 처리] query · 고정 · 변조 흔적+파드", memo.build(agent.state))

    def test_multi_screen_investigation_reaches_evidence_stage_before_codeact(self):
        plan = self.plan("investigate", {"view": "drift"}, {"view": "timeline"})
        agent = self.agent(decision(view="none"), plan)
        agent.handle("/use w1-final")
        with (patch("agent.cells.query_codeact.run") as codeact,
              patch("agent.query_answer.respond", return_value={"status": "ok", "message": "조사 근거"}) as respond):
            agent.handle("제일 위험한 게 뭐야?")
        codeact.assert_not_called()
        respond.assert_called_once()
        self.assertTrue(callable(respond.call_args.kwargs["codeact"]))
        self.assertEqual(agent.query_plan["mode"], "evidence")
        self.assertEqual(agent.state["memo"]["last"]["mode"], "evidence")

    def test_invalid_picker_plan_asks_back_without_running_tools_or_codeact(self):
        for plan in ("not JSON", '{"need":"investigate","screens":[{"view":"memory"}]}',
                     '{"need":"investigate","screens":[]}'):
            with self.subTest(plan=plan):
                agent = self.agent(decision(mode="codeact", view="summary"), plan)
                agent.handle("/use w1-final")
                with patch("agent.cells.query_codeact.run") as codeact:
                    result = agent.handle("제일 위험한 게 뭐야?")
                codeact.assert_not_called()
                self.assertEqual(result["status"], "clarification")
                self.assertEqual(len(self.model.messages), 2)
                self.assertEqual(self.tools(), [])

    def test_legacy_query_fields_do_not_skip_picker_or_force_codeact(self):
        agent = self.agent(decision(mode="codeact", view="summary"), self.plan("investigate", {"view": "drift"}))
        agent.handle("/use w1-final")
        with patch("agent.cells.query_codeact.run") as codeact:
            result = agent.handle("변조 흔적 보여 줘")
        codeact.assert_not_called()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(self.tool_choices()), 1)
        self.assertEqual(self.service.calls[-1][1]["view"], "drift")

    def test_screens_reach_codeact_as_its_starting_hint(self):
        from agent.cells.query_codeact import _task
        agent = self.agent()
        agent.state["question"] = "그 memfd 프로세스가 뭘 했는지 파 봐"
        agent.query_plan = json.loads(self.plan("investigate", {"view": "drift", "kind": "memfd_fileless"},
                                                {"view": "pod", "section": "tree"}))
        self.assertIn("먼저 볼 화면: drift(kind=memfd_fileless), pod(section=tree)", _task(agent))
        agent.query_plan = None
        self.assertNotIn("먼저 볼 화면", _task(agent))

    def test_pod_screen_without_a_pod_asks_with_the_real_pods(self):
        agent = self.agent(decision(view="none"), self.plan("show", {"view": "pod", "section": "tree"}))
        agent.handle("/use w1-final")
        result = agent.handle("프로세스 계보 보여 줘")
        self.assertEqual(result["status"], "clarification")
        self.assertIn("lab/report-api, lab/billing", result["message"])
        self.assertNotIn("pod", [args.get("view") for name, args in self.service.calls if name == "get_result"])

    def test_pointed_items_reach_the_tool_choice(self):
        agent = self.agent(decision(view="drift"), self.plan(),
                           decision(view="none", refs=["#2"], understood="#2 python3 상세"),
                           self.plan("show", {"view": "pod", "section": "tree"}))
        agent.handle("/use w1-final")
        agent.handle("변조 흔적 보여 줘")
        agent.handle("두 번째 거 프로세스 계보")
        choice = self.tool_choices()[-1]
        self.assertIn("#2 변조 흔적 drift:51", choice[-3]["content"])  # the memo the router read
        self.assertIn('"refs": ["#2"]', choice[-2]["content"])        # the router's own answer
        self.assertIn("pod=lab/billing", choice[-1]["content"])       # selected by resolve since
        self.assertEqual(self.service.calls[-1][1]["view"], "pod")
        self.assertEqual(self.service.calls[-1][1]["section"], "tree")

    LONG_RUN = "drive-t1190-manual-20261126-20261126T024539Z-62738a"

    def test_long_names_are_written_whole_in_the_memo(self):
        state = initial_state()
        state.update(run_id=self.LONG_RUN, catalog={"cases": [], "pods": {},
                     "runs": [{"run_id": self.LONG_RUN, "case_id": "drive-t1190-manual-20261126", "status": "complete"}]})
        text = memo.build(state)
        self.assertIn(f"run={self.LONG_RUN}(완료)", text)
        self.assertIn(f"[최근 run] {self.LONG_RUN}(완료)", text)
        self.assertNotIn("…", text)

    def test_a_name_the_analyst_did_not_type_is_not_a_mention(self):
        # 2026-11-29 on EC2: the router copied the current run, cut to 40
        # characters by the memo, into mentions.run; every question was asked back.
        cut = self.LONG_RUN[:39] + "…"
        agent = self.agent(decision(view="summary", mentions={"run": cut}), self.plan("show", {"view": "summary"}))
        agent.handle("/use " + self.LONG_RUN)
        result = agent.handle("전체적으로 분석 결과 어때")
        self.assertNotEqual(result["status"], "clarification")
        self.assertEqual(self.service.calls[-1], ("get_result", {"run_id": self.LONG_RUN, "view": "summary",
                                                                 "limit": 10, "offset": 0}))

    def test_a_name_pasted_from_a_shortened_line_matches_by_its_start(self):
        names = [self.LONG_RUN, "drive-t1190-20261126-20261126T015725Z-0d20b3"]
        self.assertEqual(match(self.LONG_RUN[:39] + "…", names)[0], self.LONG_RUN)
        self.assertEqual(match("drive-t1190-manual...", names)[0], self.LONG_RUN)
        self.assertEqual(match("drive-t1190…", names), (None, names))  # still ambiguous: ask

    def test_approval_answer_does_not_repeat_the_question_in_history(self):
        agent = self.agent(decision(route="analyze", view="none", action="start_analysis", mentions={"case": "k3s-falco"}))
        agent.handle("k3s-falco 분석해")
        agent.resume_approval(True)
        self.assertEqual(agent.state["memo"]["history"], [])
        self.assertEqual(agent.state["memo"]["last"]["question"], "k3s-falco 분석해")
        self.assertIn("k3s-falco-2", [row["run_id"] for row in agent.state["catalog"]["runs"]])


if __name__ == "__main__":
    unittest.main()

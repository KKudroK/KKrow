"""[앞 대화] (12-08): the router and the answer model see the last turns whole.

The memo keeps what code resolves (#번호, the current subject, the selection);
the dialogue keeps what was said. 12-08 cases: "이미 완료됐다고?" answered the
previous reply, which the router could not see, and "그중에 …" follow-ups
lost the earlier list.
"""
import unittest
from types import SimpleNamespace

from agent import memo
from agent.cells.query import _shown_text, ground, parse_plan
from agent.router import RouteDecision, Router, set_local_roots
from agent.state import initial_state

E1 = "E-0123456789abcdef"
RUN = "example-run"


def indicators(total, query="45"):
    return {"id": E1, "view": "indicators", "selector": {"kind": "ip", "query": query},
            "digest": {"total": total}, "data": []}


def turn(state, question, answer, result=None, decision=None, **kw):
    result = {"status": "ok", "answer_lead": answer, **(result or {})}
    memo.note_turn(state, question, result, answer + "\n\n■ 지표 …", decision, **kw)


def executed(view, selector, *, run_id=RUN, total=0, **extra):
    return {"id": E1, "run_id": run_id, "view": view, "selector": selector,
            "digest": {"total": total}, "data": [] if not total else [{"observed": True}], **extra}


class DialogueTests(unittest.TestCase):
    def test_a_turn_keeps_the_question_the_whole_answer_and_what_was_read(self):
        state = initial_state()
        answer = "45로 시작하는 IP는 두 개입니다.\n- 45.33.32.156 (sessions)\n- 45.9.20.1 (sockets)"
        turn(state, "45로 시작하는 ip 알려줘", answer, {"evidence": [indicators(18)]})
        text = memo.dialogue_text(state)
        self.assertEqual(text, "분석가: 45로 시작하는 ip 알려줘\n답: " + answer + "\n조회: 지표(kind=ip, query=45) → 18건")

    def test_the_last_four_turns_stay_oldest_first_and_commands_are_not_turns(self):
        state = initial_state()
        for n in range(6):
            turn(state, f"질문 {n}", f"답 {n}")
        memo.note_turn(state, "/list", {"status": "ok", "command": True}, "rs01")
        text = memo.dialogue_text(state)
        self.assertNotIn("질문 1", text)
        self.assertLess(text.index("질문 2"), text.index("질문 5"))
        self.assertNotIn("/list", text)
        self.assertEqual(text.count("---"), 3)

    def test_an_approval_answer_finishes_the_same_turn(self):
        state = initial_state()
        turn(state, "rs01 분석해", "rs01을 분석할까요? (y/N)", {"status": "approval_required"},
             RouteDecision("analyze", action="start_analysis"))
        turn(state, "rs01 분석해", "rs01 분석을 시작했습니다.", same_turn=True)
        self.assertEqual(len(state["memo"]["dialogue"]), 1)
        self.assertIn("rs01 분석을 시작했습니다.", memo.dialogue_text(state))
        self.assertIn("analyze/start_analysis", memo.dialogue_text(state))

    def test_a_lookup_that_failed_or_was_cut_says_so(self):
        state = initial_state()
        cut = dict(indicators(2048), digest={"total": 2048, "partial": True})
        turn(state, "ioc 보여줘", "지표 2048건 이상입니다.", {"evidence": [cut]})
        turn(state, "소켓", "조회하지 못했습니다.", {"status": "error"})
        text = memo.dialogue_text(state)
        self.assertIn("→ 2048건(끝까지 읽지 못함)", text)
        self.assertIn("조회: 오류", text)

    def test_applied_scope_and_verified_references_remain_in_dialogue(self):
        state = initial_state()
        selector = {"scope": "public", "destination_scope": "public", "value_match": "prefix", "query": "45"}
        env = dict(indicators(3), selector=selector)
        turn(state, "공인 45 대역 지표를 보여 줘", "확인한 지표는 3건입니다.",
             {"evidence": [env], "answer_refs": [{"evidence_id": E1, "path": "/digest/total"}]})
        dialogue = memo.dialogue_text(state)
        for key, value in selector.items():
            self.assertIn(f"{key}={value}", dialogue)
        self.assertIn(f"근거: {E1}", dialogue)
        self.assertEqual(memo._plan_screens([{"view": "indicators", **selector}]),
                         [{"view": "indicators", **selector}])

    def test_paths_and_urls_from_the_dump_stay_and_local_folders_do_not(self):
        set_local_roots(["/home/analyst/kkrow/data"])
        try:
            state = initial_state()
            turn(state, "드롭된 파일?", "/tmp/.perfcc/miner가 http://45.9.20.1:8080/x 에서 받았습니다. "
                                      "원본은 /home/analyst/kkrow/data/runs/r1 에 있습니다.")
            text = memo.dialogue_text(state)
        finally:
            set_local_roots(())
        self.assertIn("/tmp/.perfcc/miner", text)
        self.assertIn("http://45.9.20.1:8080/x", text)
        self.assertNotIn("/home/analyst", text)
        self.assertNotIn("[PATH]", text)

    def test_a_very_long_answer_is_cut_with_a_note(self):
        state = initial_state()
        turn(state, "q", "가" * (memo.DIALOGUE_ANSWER_CHARS + 50))
        self.assertTrue(memo.dialogue_text(state).splitlines()[1].endswith(" …(이하 생략)"))

    def test_the_router_reads_the_dialogue_before_the_memo_and_the_question_last(self):
        state = initial_state()
        turn(state, "분석할 수 있는 덤프 있어?", "등록된 덤프는 rs01 하나입니다.")
        content = Router.messages("이미 완료됐다고?", state)[-1]["content"]
        self.assertTrue(content.startswith("[앞 대화]\n분석가: 분석할 수 있는 덤프 있어?\n답: 등록된 덤프는 rs01 하나입니다."))
        self.assertLess(content.index("[앞 대화]"), content.index("[메모]"))
        self.assertTrue(content.endswith("[질문] 이미 완료됐다고?"))
        # The fixed prefix is unchanged, so the model server keeps it cached.
        self.assertEqual(Router.messages("q", state)[:-1], Router.prefix())

    def test_a_search_word_from_an_earlier_answer_is_kept_for_a_follow_up(self):
        state = initial_state()
        turn(state, "45로 시작하는 ip 알려줘", "45.33.32.156과 45.9.20.1 두 개입니다.", {"evidence": [indicators(18)]})
        agent = SimpleNamespace(state=state, targets={})
        plan = parse_plan('{"need": "show", "screens": [{"view": "sockets", "query": "45.9.20.1"}]}', combined=True)
        grounded = ground(plan, "그중에 소켓에 나온 거 보여 줘", basis=_shown_text(agent))
        self.assertEqual(grounded["screens"], [{"view": "sockets", "query": "45.9.20.1"}])
        # Without that turn the search word has no basis and goes (no false "없음" from an invented word).
        bare = ground(plan, "그중에 소켓에 나온 거 보여 줘", basis="")
        self.assertEqual(bare["screens"], [{"view": "sockets"}])

    def test_only_numbered_current_run_reads_are_reusable(self):
        state = dict(initial_state(), run_id=RUN)
        turn(state, "이전 텍스트", "지표 18건", {"evidence": [indicators(18)]})
        selector = {"kind": "ip", "query": "45.", "value_match": "prefix", "scope": "public", "distinct": True,
                    "pod": "private-pod", "node": "node-a", "pid": 42, "limit": 10, "offset": 0, "detail": False,
                    "where": {"host_pid": 42}, "fields": ["indicator_value"]}
        unrelated = executed("sockets", {}, run_id="earlier-run")
        turn(state, "공인 주소", "확인된 지표 없음", {"evidence": [unrelated, executed("indicators", selector)]})
        self.assertIsNone(memo.executed_read(state, 1, 1))  # Legacy string summary, no executed record.
        self.assertIsNone(memo.executed_read(state, 2, 1))  # Foreign run, original index stays occupied.
        chosen = memo.executed_read(state, 2, 2)
        self.assertEqual(chosen, {"run_id": RUN, "view": "indicators",
                                "selector": {"kind": "ip", "query": "45.", "value_match": "prefix", "scope": "public",
                                             "node": "node-a", "pid": 42, "option": ["distinct"]}})
        self.assertIn("턴 2의 실제 조회: 조회 2=indicators", memo.dialogue_text(state))
        chosen["selector"]["option"].append("public")
        self.assertEqual(memo.executed_read(state, 2, 2)["selector"]["option"], ["distinct"])
        self.assertIsNone(memo.executed_read(state, True, 1))
        self.assertIsNone(memo.executed_read(state, 2, 0))

    def test_successful_complete_scope_and_known_total_only(self):
        state = dict(initial_state(), run_id=RUN)
        connection = executed("conntrack", {"destination_scope": "public"}, total=200,
                              digest={"total": 200, "partial": True, "known_total": True})
        turn(state, "공인 연결", "200건", {"evidence": connection})
        self.assertEqual(memo.executed_read(state, 1, 1),
                         {"run_id": RUN, "view": "conntrack", "selector": {"destination_scope": "public"}})
        cases = (
            {"status": "error", "evidence": connection},
            {"status": "limited", "evidence": connection},
            {"answer_state": "mismatch", "evidence": connection},
            {"evidence": {**connection, "scope": {"unscoped_pod": "selected"}}},
            {"evidence": {**connection, "digest": {"total": 1, "partial": True}}},
            {"evidence": executed("conntrack", {"destination_scope": "unknown"})},
            {"evidence": executed("conntrack", {"destination_scope": "public", "pid": 42})},
            {"evidence": executed("indicators", {"query": "[REDACTED]"})},
        )
        for outcome in cases:
            with self.subTest(outcome=outcome):
                bad_state = dict(initial_state(), run_id=RUN)
                turn(bad_state, "확인해 줘", "화면 출력", outcome)
                self.assertIsNone(memo.executed_read(bad_state, 1, 1))

    def test_turn_indices_track_retention_and_run_changes_clear_the_sources(self):
        state = dict(initial_state(), run_id=RUN)
        for i in range(memo.DIALOGUE_TURNS + 1):
            turn(state, f"질문 {i}", f"답 {i}", {"evidence": executed("indicators", {"query": str(i)})})
        self.assertEqual(memo.executed_read(state, 1, 1)["selector"], {"query": "1"})
        self.assertIn("턴 4의 실제 조회: 조회 1=indicators(query=4)", memo.dialogue_text(state))
        state["run_id"] = "other-run"
        self.assertIsNone(memo.executed_read(state, 4, 1))
        self.assertNotIn("실제 조회:", memo.dialogue_text(state))
        memo.reset_screen(state)
        state["run_id"] = RUN
        self.assertIsNone(memo.executed_read(state, 4, 1))
        self.assertIn("분석가: 질문 4", memo.dialogue_text(state))

    def test_refinable_read_preserves_all_applied_match_fields_and_same_run(self):
        state = dict(initial_state(), run_id=RUN)
        semantic = {"kind": "tcp", "destination_scope": "public", "destination_ip": "45.",
                    "destination_match": "prefix", "node": "node-a"}
        envelope = executed("conntrack", {**semantic, "limit": 10, "offset": 2, "detail": False,
                                          "destination_counts": True, "where": {}})
        turn(state, "목적지 주소 보여 줘", "확인된 연결 없음", {"evidence": [envelope]})
        self.assertEqual(memo.refinable_read(state, 1, 1), {"run_id": RUN, "view": "conntrack", "selector": semantic})
        self.assertIn("좁혀 조회 가능", memo.dialogue_text(state))
        state["run_id"] = "run-next"
        self.assertIsNone(memo.refinable_read(state, 1, 1))

    def test_refinement_cannot_drop_a_previously_applied_constraint(self):
        cases = (
            ({"where": {"orig_src_ip": "192.0.2.1"}}, {}),
            ({"pod": "selected-pod"}, {}),
            ({"run_id": "earlier-run"}, {}),
            ({"view": "sockets"}, {}),
            ({}, {"pod": "selected-pod"}),
            ({}, {"pinned": True}),
            ({"future_constraint": "bound"}, {}),
            ({"destination_match": "prefix"}, {}),
        )
        for extra, scope in cases:
            with self.subTest(extra=extra, scope=scope):
                state = dict(initial_state(), run_id=RUN)
                selector = {"destination_scope": "public", **extra}
                turn(state, "공인 연결", "확인된 항목 없음", {"evidence": executed("conntrack", selector, scope=scope)})
                self.assertIsNotNone(memo.executed_read(state, 1, 1))  # The older projected reference still works.
                self.assertIsNone(memo.refinable_read(state, 1, 1))
                self.assertIn("원래 조건 재사용 불가", memo.dialogue_text(state))

    def test_legacy_executed_reference_is_not_assumed_complete(self):
        state = dict(initial_state(), run_id=RUN)
        record = {"run_id": RUN, "view": "conntrack", "selector": {"destination_scope": "public"}}
        state["memo"]["dialogue"] = [{"executed_reads": [record]}]
        self.assertEqual(memo.executed_read(state, 1, 1), record)
        self.assertIsNone(memo.refinable_read(state, 1, 1))


if __name__ == "__main__":
    unittest.main()

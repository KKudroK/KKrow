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


def indicators(total, query="45"):
    return {"id": E1, "view": "indicators", "selector": {"kind": "ip", "query": query},
            "digest": {"total": total}, "data": []}


def turn(state, question, answer, result=None, decision=None, **kw):
    result = {"status": "ok", "answer_lead": answer, **(result or {})}
    memo.note_turn(state, question, result, answer + "\n\n■ 지표 …", decision, **kw)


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


if __name__ == "__main__":
    unittest.main()

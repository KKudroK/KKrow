"""12-03: the model plans by meaning; code checks the plan, it does not replace it."""
import unittest
from types import SimpleNamespace

from agent.answer import first_line
from agent.cells.query import _bind_request, ground, parse_plan
from agent.memo import _plan_screens
from agent.query_answer import _unexplained


def plan(*screens, **extra):
    import json
    return parse_plan(json.dumps({"need": "show", "screens": list(screens), **extra}), combined=True)


class KeepTheModelPlanTests(unittest.TestCase):
    def test_the_wording_binds_no_pid_the_target_does(self):
        # 12-08: "pid 6189" and "PID 6189" took different paths when code read
        # the PID from the sentence. The model's target carries it now.
        screens = [{"view": "processes", "query": "6189"}]
        bound, _ = _bind_request(screens, "PID 6189 어떤 프로세스야?", [])
        self.assertEqual(bound, screens)
        from agent.subject import _apply
        chosen = plan({"view": "processes", "query": "6189"}, target={"from": "question", "pid": 6189})
        _apply(SimpleNamespace(targets={}), chosen, {"run_id": "r", "node": "n1", "pid": 6189, "process_key": "k"})
        self.assertEqual(chosen["screens"], [{"view": "processes", "pid": 6189, "node": "n1"}])

    def test_widening_the_request_drops_unasked_show_filters(self):
        old = {"view": "indicators", "option": ["public", "distinct", "with_reputation"]}
        self.assertEqual(ground(plan(old), "전체 지표 목록을 보여 줘", previous=[old])["screens"], [{"view": "indicators"}])
        screen = {"view": "files", "exclude_namespace": ["kube", "kube-system", "invented"], "option": ["target_only"]}
        self.assertEqual(ground(plan(screen), "kube-system을 제외한 파일 목록")["screens"],
                         [{"view": "files", "exclude_namespace": ["kube-system"]}])
        self.assertEqual(ground(plan(screen), "kube-system의 파일 목록")["screens"], [{"view": "files"}])

    def test_stored_reputation_option_is_grounded_only_for_the_indicator_question(self):
        screen = {"view": "indicators", "option": ["with_reputation"]}
        for question in ("저장된 IoC 평판을 보여 줘", "악성 지표가 있어?"):
            with self.subTest(question=question):
                self.assertEqual(ground(plan(screen), question)["screens"], [screen])
        self.assertEqual(ground(plan(screen), "전체 지표 목록을 보여 줘", previous=[screen])["screens"],
                         [{"view": "indicators"}])
        self.assertEqual(plan({**screen, "view": "sockets"})["screens"], [{"view": "sockets"}])

    def test_typed_predicates_survive_rephrasing_and_a_followup(self):
        prefix = {"view": "indicators", "kind": "ip", "query": "74.", "value_match": "prefix",
                  "option": ["distinct"]}
        self.assertEqual(ground(plan(prefix), "74로 시작하는 IP 목록 보여 줘")["screens"], [prefix])
        self.assertEqual(ground(plan(prefix), "그중에서 이어서 보여 줘",
                                basis="지표(kind=ip, query=74., value_match=prefix)")["screens"], [prefix])
        self.assertEqual(ground(plan({"view": "indicators"}), "이번에는 전체 지표", previous=[prefix])["screens"],
                         [{"view": "indicators"}])
        for screen, question in (({"view": "indicators", "scope": "public"}, "외부 IoC 목록 보여 줘"),
                                 ({"view": "conntrack", "destination_scope": "public"}, "외부 통신 흔적 보여 줘")):
            with self.subTest(question=question):
                self.assertEqual(ground(plan(screen), question)["screens"], [screen])

    def test_invalid_typed_predicates_never_widen_a_read(self):
        for screen in ({"view": "indicators", "value_match": "eq"},
                       {"view": "indicators", "query": "api", "value_match": "fuzzy"},
                       {"view": "indicators", "destination_scope": "public"},
                       {"view": "sockets", "scope": "public"}):
            with self.subTest(screen=screen), self.assertRaises(ValueError):
                plan(screen)
        screen = {"view": "indicators", "kind": "ip", "query": "91.", "value_match": "prefix"}
        with self.assertRaises(ValueError):
            ground(plan(screen), "특정 파드 통신 목록")

    def test_model_makes_address_scope_explicit_for_indicator_and_conntrack_reads(self):
        from jsonschema import Draft202012Validator
        from agent.cells.query import schema
        validator = Draft202012Validator(schema()["oneOf"][0]["properties"]["screens"]["items"])
        for view, field in (("indicators", "scope"), ("conntrack", "destination_scope")):
            with self.subTest(view=view):
                self.assertFalse(validator.is_valid({"view": view}))
                self.assertFalse(validator.is_valid({"view": view, "inherit": None, field: "public"}))
                self.assertTrue(validator.is_valid({"view": view, "inherit": None, field: "public", "scope_text": "공인"}))
                self.assertTrue(validator.is_valid({"view": view, "inherit": None, field: "all"}))
                self.assertEqual(plan({"view": view, field: "all"})["screens"], [{"view": view}])

    def test_grouped_indicator_reference_names_the_value_without_inheriting_a_pod(self):
        from agent.screens import row_target
        row = {"indicator_value": "74.1.2.3", "pod_uid": "first-observation", "occurrence_count": 7}
        self.assertEqual(row_target("indicators", "indicators", row), {"ioc": "74.1.2.3"})

    def test_a_kind_said_in_other_words_stays(self):
        grounded = ground(plan({"view": "processes", "kind": "exited_slab"}), "이미 죽은 프로세스들 보여줘")
        self.assertEqual(grounded["screens"], [{"view": "processes", "kind": "exited_slab"}])
        grounded = ground(plan({"view": "sockets", "option": ["filters"]}), "패킷 필터 걸린 소켓 있어?")
        self.assertEqual(grounded["screens"], [{"view": "sockets", "option": ["filters"]}])

    def test_a_condition_carried_from_the_previous_question_is_dropped(self):
        previous = [{"view": "drift", "kind": "memfd_fileless"}]
        grounded = ground(plan({"view": "drift", "kind": "memfd_fileless"}), "변조 흔적 보여 줘", previous=previous)
        self.assertEqual(grounded["screens"], [{"view": "drift"}])
        self.assertIn("직전 질문의 조건", grounded["adjusted"][0])
        # The same kind asked again in this question stays.
        grounded = ground(plan({"view": "drift", "kind": "memfd_fileless"}), "memfd 흔적 다시 보여 줘", previous=previous)
        self.assertEqual(grounded["screens"], [{"view": "drift", "kind": "memfd_fileless"}])
        previous = [{"view": "secrets", "option": ["cross_pod"]}]
        grounded = ground(plan({"view": "secrets", "option": ["cross_pod"]}), "비밀정보 보여 줘", previous=previous)
        self.assertEqual(grounded["screens"], [{"view": "secrets"}])

    def test_the_whole_list_drops_an_unnamed_kind(self):
        grounded = ground(plan({"view": "drift", "kind": "memfd_fileless"}), "변조 흔적 전체 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "drift"}])

    def test_an_invented_search_word_or_process_is_dropped(self):
        grounded = ground(plan({"view": "activities", "kind": "send", "query": "10.9.9.9"}), "누가 데이터를 보냈어?")
        self.assertEqual(grounded["screens"], [{"view": "activities", "kind": "send"}])
        # A process name is checked against the run's rows, not the wording (12-08: "ioc").
        grounded = ground(plan({"view": "open-files", "process": "pkt-observer"}), "pkt-observer가 열어둔 fd 목록")
        self.assertEqual(grounded["screens"], [{"view": "open-files", "process_comm": "pkt-observer"}])

    def test_a_port_in_other_words_and_a_pid_are_told_apart(self):
        self.assertEqual(ground(plan({"view": "sockets", "query": "3306"}), "mysql 포트(3306) 연결 보여줘")["screens"],
                         [{"view": "sockets", "query": "3306"}])
        self.assertEqual(ground(plan({"view": "sockets", "query": "4042"}, target={"from": "question", "pid": 4042}),
                                "PID 4042 소켓 보여 줘")["screens"], [{"view": "sockets"}])

    def test_ask_and_compare_are_parsed(self):
        parsed = plan({"view": "sessions"}, ask="count", compare="S0")
        self.assertEqual((parsed["ask"], parsed["compare"]), ("count", "S0"))
        with self.assertRaises(ValueError):
            plan({"view": "sessions"}, compare="../S0")

    def test_the_memo_keeps_only_the_conditions(self):
        kept = _plan_screens([{"view": "drift", "kind": "memfd_fileless", "query": "/tmp", "option": ["unlinked"],
                               "where": {"x": 1}}, "bad"])
        self.assertEqual(kept, [{"view": "drift", "kind": "memfd_fileless", "query": "/tmp", "option": ["unlinked"]}])


class FirstLineTests(unittest.TestCase):
    def env(self, total, rows=(), view="processes", **digest):
        return {"id": "E-0123456789abcdef", "view": view, "data": list(rows),
                "digest": {"total": total, "shown": len(rows), **digest}}

    def test_existence_and_count(self):
        rows = [{"host_pid": 11, "comm": "helper", "lifecycle": "exited_slab"}]
        result = {"status": "ok", "evidence": self.env(1, rows)}
        text = first_line("helper 프로세스 있어?", {"ask": "exists"}, result)
        self.assertTrue(text.startswith("네, 프로세스 1건 있습니다."))
        self.assertIn("helper", text)
        self.assertIn("종료됨", text)
        self.assertEqual(first_line("프로세스 몇 개야?", None, {"status": "ok", "evidence": self.env(2)}),
                         "프로세스 2건입니다.")
        self.assertEqual(first_line("nginx 있어?", {"ask": "exists"}, {"status": "ok", "evidence": self.env(0)}),
                         "아니요, 이 조건으로 확인된 항목이 없습니다.")

    def test_a_partial_result_is_not_an_absence(self):
        text = first_line("nginx 있어?", {"ask": "exists"},
                          {"status": "limited", "evidence": self.env(0, partial=True)})
        self.assertIn("단정할 수 없습니다", text)
        self.assertEqual(first_line("몇 개야?", {"ask": "count"}, {"status": "ok", "evidence": self.env(7, partial=True)}),
                         "프로세스 7건 이상입니다.")

    def test_no_line_for_lists_or_a_model_conclusion(self):
        self.assertIsNone(first_line("프로세스 보여 줘", {"ask": "list"}, {"status": "ok", "evidence": self.env(2)}))
        self.assertIsNone(first_line("있어?", {"ask": "exists"},
                                     {"status": "ok", "evidence": self.env(2), "grounded_conclusion": "네"}))


class QuestionTextTests(unittest.TestCase):
    def test_the_word_bearer_is_not_a_secret(self):
        from agent.router import safe_text
        self.assertEqual(safe_text("Bearer 토큰 있어?"), "Bearer 토큰 있어?")
        self.assertNotIn("eyJhbGciOi", safe_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.e30.abc"))
        self.assertIn("[REDACTED]", safe_text("password=hunter2"))


class ExplanationNoteTests(unittest.TestCase):
    def test_a_dropped_explanation_is_said(self):
        result = _unexplained({"status": "ok", "notes": ["a"]}, "rejected")
        self.assertEqual(result["explanation"], "rejected")
        self.assertEqual(result["notes"][0], "a")
        self.assertIn("근거 값과 맞지 않아", result["notes"][1])


class KairosVerbTests(unittest.TestCase):
    """rrudrok 62873ad keeps 9 activity verbs (KAIROS); a 27204e2 verb maps to the verb for the same act."""

    def test_an_old_verb_becomes_the_kairos_verb(self):
        for old, new in (("spawn", "clone"), ("execute", "exec"), ("accept", "receive"), ("load", "open")):
            grounded = ground(plan({"view": "activities", "kind": old}), "기록 보여 줘")
            self.assertEqual(grounded["screens"], [{"view": "activities", "kind": new}], old)

    def test_an_address_someone_connected_to_keeps_the_address_without_a_verb(self):
        grounded = ground(plan({"view": "activities", "kind": "connect", "query": "147.75.47.199"}),
                          "147.75.47.199에 접속한 프로세스 누구야?")
        self.assertEqual(grounded["screens"], [{"view": "activities", "query": "147.75.47.199"}])

    def test_the_planner_offers_only_the_nine_verbs(self):
        from agent.manual import KINDS
        self.assertEqual(KINDS["activities"],
                         ("start", "close", "clone", "open", "exec", "read", "write", "send", "receive"))


class CompareRunTests(unittest.TestCase):
    """compare=S0 names a stage; with one stage analyzed twice the same batch wins (12-04)."""

    def compare(self, current, runs):
        from unittest import mock
        from types import SimpleNamespace
        from agent.cells import lookup, query_fixed
        agent = SimpleNamespace(state={"run_id": current})
        catalog = {"runs": [{"run_id": name, "status": "complete"} for name in runs]}
        seen = []
        def run(agent, decision, run_id=None, **kwargs):
            seen.append(run_id)
            return {"status": "ok", "summary": run_id, "answer_checks": []}
        with mock.patch.object(lookup.memo, "load_catalog", return_value=catalog), \
                mock.patch.object(query_fixed, "run", side_effect=run):
            result = lookup.compare_runs(agent, "S0", {"view": "between", "option": ["cross_node"]})
        return result, seen

    def test_the_same_batch_wins_when_a_stage_was_analyzed_twice(self):
        current = "rs01-s2-20261204-62873ad"
        runs = [current, "rs01-s0-20261202-import-c25daac", "rs01-s0-20261204-62873ad", "rs07-s0-20261204-62873ad"]
        result, seen = self.compare(current, runs)
        self.assertEqual(seen, ["rs01-s0-20261204-62873ad", current])

    def test_two_runs_of_the_stage_from_other_batches_still_ask(self):
        current = "rs01-s2-20261205-abc"
        runs = [current, "rs01-s0-20261202-import-c25daac", "rs01-s0-20261204-62873ad"]
        result, seen = self.compare(current, runs)
        self.assertEqual(result["status"], "clarification")
        self.assertEqual(seen, [])


class BackReferenceTests(unittest.TestCase):
    """12-04 EC2: "그 프로세스가 열고 있는 소켓" kept telemetry-heart from the previous screen."""

    def agent(self, labels, subject=None):
        memo = {"items": [{"label": label} for label in labels]}
        if subject:
            memo["subject"] = subject
        return SimpleNamespace(targets={}, state={"run_id": "r", "memo": memo})

    def test_what_the_model_was_shown_is_a_basis_whatever_the_wording(self):
        # 12-08: only 그·이·해당 counted, so "얘"/"이거" lost the values they pointed at.
        from agent.cells.query import _shown_text
        agent = self.agent(["pid 4434 telemetry-heart · /tmp/telemetry-heartbeat · 실행 중"])
        for question in ("그 프로세스가 열고 있는 소켓 보여 줘", "얘가 열고 있는 소켓 보여 줘"):
            with self.subTest(question=question):
                grounded = ground(plan({"view": "sockets", "query": "/tmp/telemetry-heartbeat"}), question,
                                  basis=_shown_text(agent))
                self.assertEqual(grounded["screens"], [{"view": "sockets", "query": "/tmp/telemetry-heartbeat"}])

    def test_the_current_subject_is_part_of_what_was_shown(self):
        from agent.cells.query import _shown_text
        subject = {"run_id": "r", "node": "n1", "pid": 6189, "name": "telemetry-heart"}
        self.assertIn("telemetry-heart", _shown_text(self.agent([], subject)))
        self.assertNotIn("telemetry-heart", _shown_text(self.agent([], {**subject, "run_id": "other"})))


class ComparedStageTests(unittest.TestCase):
    def test_the_other_stage_in_a_comparison_question(self):
        from agent.cells.query import compared_stage
        run = "rs01-s2-20261204-62873ad"
        self.assertEqual(compared_stage("S0이랑 비교해서 노드끼리 통신 관계 어떻게 달라졌어?", run), "S0")
        self.assertEqual(compared_stage("T+60과 차이 보여 줘", "rs01-tplus300-20261204-62873ad"), "T+60")
        self.assertIsNone(compared_stage("S0 파드 목록 보여 줘", run))
        self.assertIsNone(compared_stage("S2랑 비교해 줘", run))


class CodeQueryTests(unittest.TestCase):
    def test_the_function_the_question_names_is_the_code_search(self):
        grounded = ground(plan({"view": "code", "query": "compute-worker"}), "compute-worker의 main.main 의사코드 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "code", "query": "main.main"}])


if __name__ == "__main__":
    unittest.main()

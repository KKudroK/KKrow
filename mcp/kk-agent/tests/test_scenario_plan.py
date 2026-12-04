import unittest
from collections import Counter

from scripts.scenario_plan import _check, evaluate, integrated_capabilities


class OfflineScenarioPlans(unittest.TestCase):
    def test_wave7_questions_keep_their_filters_through_to_argv(self):
        cases = [
            ("저장된 평판이 있는 공인 IP 지표를 중복 없이 보여 줘",
             {"view": "indicators", "option": ["public", "distinct", "with_reputation"]},
             ["indicators", "--scope", "public", "--distinct", "--with-reputation"]),
            ("worker 프로세스 이름으로 obj42 바인딩 보여 줘",
             {"view": "bindings", "comm": "worker", "query": "obj42"}, ["bindings", "--comm", "worker", "--object", "obj42"]),
        ]
        for view, label in (("timeline", "타임라인"), ("activities", "행위 기록"), ("processes", "프로세스 목록"), ("files", "파일 목록")):
            cases.append((f"kube-system과 monitoring을 제외하고 수집 대상 파드의 {label} 보여 줘",
                          {"view": view, "option": ["target_only"], "exclude_namespace": ["kube-system", "monitoring"]},
                          [view, "--target-only", "--exclude-namespace", "kube-system", "--exclude-namespace", "monitoring"]))
        catalog = integrated_capabilities()
        for question, screen, argv in cases:
            with self.subTest(view=screen["view"]):
                result = _check({"question": question, "model": screen, "expect": [argv]}, catalog)
                self.assertTrue(result["passed"], result)

    def test_83_questions_send_the_expected_read_only_argv(self):
        report = evaluate()
        self.assertEqual(Counter(row["set"] for row in report["rows"]), {"rs01": 29, "rs07": 27, "rs09": 27})
        failures = [(row["set"], row["n"], row["checks"]) for row in report["rows"] if not row["passed"]]
        self.assertFalse(failures)

    def test_45_rephrased_questions_keep_the_planned_conditions(self):
        # 12-03: the same intents in other words. Before, code dropped a correct
        # kind or option the model chose in 24 of these 45 questions.
        report = evaluate(rephrased=True)
        self.assertEqual(report["total"], 45)
        failures = [(row["set"], row["n"], row["question"], row["checks"][0]["displayed_commands"])
                    for row in report["rows"] if not row["passed"]]
        self.assertFalse(failures)

    def test_baseline_replay_is_one_question_and_three_command_checks(self):
        report = evaluate("rs07", only=[4])
        self.assertEqual((report["passed"], report["total"]), (1, 1))
        self.assertEqual(len(report["rows"][0]["checks"]), 3)


if __name__ == "__main__":
    unittest.main()

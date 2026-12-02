import unittest
from collections import Counter

from scripts.scenario_plan import evaluate


class OfflineScenarioPlans(unittest.TestCase):
    def test_83_questions_send_the_expected_read_only_argv(self):
        report = evaluate()
        self.assertEqual(Counter(row["set"] for row in report["rows"]), {"rs01": 29, "rs07": 27, "rs09": 27})
        failures = [(row["set"], row["n"], row["checks"]) for row in report["rows"] if not row["passed"]]
        self.assertFalse(failures)

    def test_baseline_replay_is_one_question_and_three_command_checks(self):
        report = evaluate("rs07", only=[4])
        self.assertEqual((report["passed"], report["total"]), (1, 1))
        self.assertEqual(len(report["rows"][0]["checks"]), 3)


if __name__ == "__main__":
    unittest.main()

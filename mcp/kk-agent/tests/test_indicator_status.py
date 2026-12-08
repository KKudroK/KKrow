import unittest
from unittest.mock import Mock

from agent.answer import AnswerNode
from agent.cells.indicator_status import run


class StatusAgent:
    def __init__(self, *replies):
        self.state = {"run_id": "saved", "focus": {"pod": "pod-one", "pod_label": "web"}}
        self.targets = {}
        self.calls = []
        self.replies = iter(replies)
        self.model = Mock()

    def call(self, name, args):
        self.calls.append((name, args))
        reply = next(self.replies)
        status = reply.get("status", "ok")
        if "total" not in reply:
            return {"status": status}
        return {"status": status, "evidence": {
            "id": f"E-{len(self.calls):016x}", "run_id": args["run_id"], "view": "indicators",
            "selector": {**args, **reply.get("selector", {})}, "data": [],
            "digest": {"total": reply["total"], **reply.get("digest", {})},
        }}


class IndicatorStatusTests(unittest.TestCase):
    def test_status_uses_distinct_and_same_filtered_scope_for_both_counts(self):
        agent = StatusAgent({"total": 4, "digest": {"partial": True, "known_total": True}}, {"total": 0})
        screen = {"view": "indicators", "kind": "ip", "scope": "public", "pid": 9, "node": "worker-a",
                  "option": ["distinct", "with_reputation"]}
        result = run(agent, [screen])
        self.assertEqual(result["indicator_status"], {"observed": 4, "with_reputation": 0, "distinct": True})
        self.assertEqual([name for name, _ in agent.calls], ["get_result", "get_result"])
        first, second = (args for _, args in agent.calls)
        self.assertEqual(second, {**first, "option": ["distinct", "with_reputation"]})
        self.assertEqual({key: first[key] for key in ("pod", "pid", "node", "scope", "option")},
                         {"pod": "pod-one", "pid": 9, "node": "worker-a", "scope": "public", "option": ["distinct"]})
        self.assertEqual(len(result["evidence"]), 2)
        self.assertEqual(screen["option"], ["distinct", "with_reputation"])
        answer, _ = AnswerNode(agent).compose("평판 저장 현황", result)
        self.assertIn("고유 지표 4개", answer)
        self.assertIn("저장된 평판이 있는 고유 지표 0개", answer)
        agent.model.chat.assert_not_called()

    def test_empty_plan_reads_whole_run(self):
        agent = StatusAgent({"total": 8}, {"total": 3})
        result = run(agent, [])
        self.assertEqual(result["indicator_status"], {"observed": 8, "with_reputation": 3, "distinct": False})
        self.assertTrue(all("pod" not in args for _, args in agent.calls))

    def test_partial_zero_and_failed_read_do_not_mean_absence(self):
        for stored in ({"total": 0, "digest": {"partial": True}}, {"status": "error"}):
            with self.subTest(stored=stored):
                agent = StatusAgent({"total": 12}, stored)
                result = run(agent, [{"view": "indicators"}])
                self.assertEqual(result["status"], "limited")
                self.assertEqual(result["indicator_status"]["observed"], 12)
                self.assertIsNone(result["indicator_status"]["with_reputation"])
                self.assertIn("저장된 평판이 있는 지표 관측 수 미확인", result["checked_lead"])

    def test_invalid_scope_or_larger_subset_cannot_contribute_to_status(self):
        for stored in ({"total": 1, "selector": {"pod": "other"}}, {"total": 3}):
            with self.subTest(stored=stored):
                agent = StatusAgent({"total": 2}, stored)
                result = run(agent, [{"view": "indicators"}])
                self.assertEqual(result["status"], "limited")
                self.assertIsNone(result["indicator_status"]["with_reputation"])
                self.assertEqual(len(result["evidence"]), 1)

    def test_no_evidence_produces_a_fixed_unknown_reply(self):
        agent = StatusAgent({"status": "error"}, {"status": "error"})
        result = run(agent, [])
        self.assertEqual(result["status"], "limited")
        self.assertIsNone(result["indicator_status"]["observed"])
        self.assertIsNone(result["indicator_status"]["with_reputation"])
        self.assertTrue(result["checked_response"])
        self.assertIn("수 미확인", result["message"])

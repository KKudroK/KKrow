import unittest

from agent.network_scope import SCOPE_QUESTION, resolve


class NetworkScopeTests(unittest.TestCase):
    def test_an_unqualified_plan_keeps_its_existing_selectors(self):
        plan = {"screens": [{"view": "conntrack", "destination_scope": "private"}]}
        self.assertIsNone(resolve(plan))
        self.assertEqual(plan["screens"], [{"view": "conntrack", "destination_scope": "private"}])

    def test_public_destination_preserves_other_filters(self):
        screen = {"view": "conntrack", "node": "worker-1", "kind": "tcp",
                  "where": {"orig_dst_ip": "8.8.8.8"}}
        plan = {"network_scope": "public_destination", "screens": [screen]}
        self.assertIsNone(resolve(plan))
        self.assertEqual(plan["screens"], [{**screen, "destination_scope": "public"}])

    def test_unspecified_external_scope_asks_without_querying(self):
        plan = {"network_scope": "external_unspecified", "screens": [{"view": "conntrack"}]}
        reply = resolve(plan)
        self.assertEqual(reply["status"], "clarification")
        self.assertEqual(reply["clarification_kind"], "network_scope")
        self.assertEqual(reply["message"], SCOPE_QUESTION)
        self.assertTrue(reply["checked_response"])
        self.assertNotIn("destination_scope", plan["screens"][0])

    def test_explicit_cluster_boundary_reports_saved_evidence_limit(self):
        plan = {"network_scope": "cluster_boundary", "screens": [{"view": "conntrack"}]}
        reply = resolve(plan)
        self.assertEqual(reply["status"], "limited")
        self.assertIn("네트워크 경계", reply["message"])
        self.assertTrue(reply["checked_response"])
        self.assertNotIn("destination_scope", plan["screens"][0])

    def test_public_scope_cannot_be_silently_ignored_or_overridden(self):
        plans = [
            {"screens": [{"view": "conntrack"}, {"view": "sockets"}]},
            {"intent": "network_delivery", "screens": [{"view": "conntrack"}]},
            {"screens": [{"view": "conntrack", "destination_scope": "private"}]},
        ]
        for plan in plans:
            with self.subTest(plan=plan):
                plan["network_scope"] = "public_destination"
                reply = resolve(plan)
                self.assertEqual(reply["status"], "clarification")
                self.assertTrue(reply["checked_response"])

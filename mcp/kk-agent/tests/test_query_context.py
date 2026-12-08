import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from agent import query_context
from agent.cells.query import _parse_plan, ground, run
from agent.router import RouteDecision


class QueryContextTests(unittest.TestCase):
    def setUp(self):
        self.state = {"run_id": "rs"}
        self.lookup = {"run_id": "rs", "view": "indicators", "selector": {
            "kind": "ip", "query": "74.", "value_match": "prefix", "scope": "public", "option": ["distinct"],
        }}

    def choose(self, screen, question):
        plan = _parse_plan({"need": "show", "screens": [screen]}, combined=True)
        return ground(plan, question, state=self.state)["screens"][0]

    def test_independent_search_does_not_copy_previous_address_scope(self):
        screen = {"view": "indicators", "query": "81.", "kind": "ip", "value_match": "prefix", "scope": "public"}
        self.assertEqual(self.choose(screen, "81로 시작하는 IP 보여 줘"),
                         {"view": "indicators", "query": "81.", "value_match": "prefix", "kind": "ip"})

    def test_current_address_scope_uses_the_quoted_request(self):
        screen = {"view": "indicators", "kind": "ip", "scope": "public", "scope_text": "공인 IP"}
        self.assertEqual(self.choose(screen, "공인 IP 지표도 보여 줘"),
                         {"view": "indicators", "kind": "ip", "scope": "public"})
        with self.assertRaises(ValueError):
            self.choose(screen, "지표 다시 보여 줘")

    def test_model_can_inherit_scope_without_inheriting_prior_operand_or_pod(self):
        screen = {"view": "indicators", "kind": "ip", "query": "81.", "value_match": "prefix",
                  "inherit": {"turn": 2, "read": 1, "fields": ["scope"]}}
        with patch("agent.memo.executed_read", return_value=self.lookup) as executed_read:
            self.assertEqual(self.choose(screen, "그중 81로 시작하는 IP"),
                             {"view": "indicators", "kind": "ip", "query": "81.",
                              "scope": "public", "value_match": "prefix"})
            executed_read.assert_called_once_with(self.state, 2, 1)

    def test_new_match_can_reuse_the_old_operand_from_a_verified_read(self):
        screen = {"view": "indicators", "kind": "ip", "value_match": "contains",
                  "inherit": {"turn": 2, "read": 1, "fields": ["query"]}}
        with patch("agent.memo.executed_read", return_value=self.lookup):
            self.assertEqual(self.choose(screen, "같은 문자열을 포함하는 값도 보여 줘"),
                             {"view": "indicators", "kind": "ip", "query": "74.", "value_match": "contains"})

    def test_missing_filter_or_invalid_source_does_not_run_a_broader_lookup(self):
        screen = {"view": "indicators", "inherit": {"turn": 1, "read": 1, "fields": ["destination_scope"]}}
        for record in (None, self.lookup, {**self.lookup, "view": "conntrack"}):
            with self.subTest(record=record), patch("agent.memo.executed_read", return_value=record):
                with self.assertRaises(ValueError):
                    self.choose(screen, "그 범위에서")

    def test_pod_scope_is_not_a_copyable_filter(self):
        screen = {"view": "indicators", "inherit": {"turn": 1, "read": 1, "fields": ["pod"]}}
        with self.assertRaises(ValueError):
            self.choose(screen, "그중 지표도")

    def test_ambiguous_boundary_stops_before_any_tool_call(self):
        agent = SimpleNamespace(offline=False, state={"run_id": "rs", "question": "외부 통신 흔적 보여줘"})
        plan = {"need": "show", "screens": [{"view": "conntrack", "destination_scope": "external_unspecified"}]}
        answer = run(agent, RouteDecision("query", plan=plan))
        self.assertEqual(answer["status"], "clarification")
        self.assertIn("공인 목적지만", answer["message"])

    def test_explicit_cluster_boundary_preserves_the_evidence_limitation(self):
        agent = SimpleNamespace(offline=False, state={"run_id": "rs", "question": "클러스터 밖 사설망도"})
        plan = {"need": "show", "screens": [{"view": "conntrack", "destination_scope": "cluster_boundary"}]}
        answer = run(agent, RouteDecision("query", plan=plan))
        self.assertEqual(answer["status"], "limited")
        self.assertIn("경계가 기록되어 있지 않습니다", answer["message"])

    def test_one_repair_can_pick_a_real_reference_or_discard_a_stale_scope(self):
        screen = {"view": "indicators", "scope": "public", "scope_text": "공인 IP", "query": "81."}
        for choice, expected in (("new", {}),
                                 ("2.1", {"inherit": {"turn": 2, "read": 1, "fields": ["scope"]}})):
            model = Mock()
            model.chat.return_value = '{"0":"' + choice + '"}'
            agent = SimpleNamespace(state=self.state, model=model)
            with self.subTest(choice=choice), patch("agent.memo.executed_read",
                    side_effect=lambda state, turn, read: self.lookup if (turn, read) == (2, 1) else None):
                self.assertEqual(query_context.repair_scopes(agent, [screen], "81로 시작하는 IP"),
                                 [{"view": "indicators", "query": "81.", **expected}])
            model.chat.assert_called_once()

    def test_refine_keeps_the_executed_selector_and_reads_once(self):
        agent = SimpleNamespace(offline=False, call=Mock(return_value={"status": "ok"}),
                                state={"run_id": "rs", "question": "이중에서 45로 시작하는 IP만"})
        screen = {"refine": {"turn": 2, "read": 1, "filter": {
            "field": "orig_dst_ip", "match": "prefix", "value": "45.",
        }}}
        old = {"run_id": "rs", "view": "conntrack", "selector": {"destination_scope": "public", "node": "n1"}}
        with patch("agent.memo.refinable_read", return_value=old) as reference:
            result = run(agent, RouteDecision("query", plan=screen))
        self.assertEqual(result["status"], "ok")
        reference.assert_called_once_with(agent.state, 2, 1)
        agent.call.assert_called_once_with("get_result", {
            "run_id": "rs", "view": "conntrack", "limit": 10, "offset": 0,
            "node": "n1", "destination_scope": "public", "destination_ip": "45.",
            "destination_match": "prefix", "destination_counts": True,
        })

    def test_refinement_refuses_unknown_values_and_wider_prefixes(self):
        query = {"turn": 1, "read": 1, "filter": {"field": "orig_dst_ip", "match": "prefix", "value": "45."}}
        old = {"run_id": "rs", "view": "conntrack", "selector": {
            "destination_scope": "public", "destination_ip": "45.9.", "destination_match": "prefix",
        }}
        with patch("agent.memo.refinable_read", return_value=old):
            with self.assertRaisesRegex(query_context.RefinementError, "주소나 접두사"):
                query_context.refine(self.state, query, "그중 54로 시작하는 주소")
            with self.assertRaisesRegex(query_context.RefinementError, "함께 적용"):
                query_context.refine(self.state, query, "그중 45.로 시작하는 주소")
            exact = {**query, "filter": {**query["filter"], "match": "eq", "value": "45.9.0.10"}}
            self.assertEqual(query_context.refine(self.state, exact, "그중 45.9.0.10만")["destination_match"], "eq")

    def test_missing_reference_never_runs_a_wider_lookup(self):
        agent = SimpleNamespace(offline=False, call=Mock(),
                                state={"run_id": "other", "question": "그중 45로 시작하는 주소"})
        screen = {"refine": {"turn": 2, "read": 1, "filter": {
            "field": "orig_dst_ip", "match": "prefix", "value": "45.",
        }}}
        result = run(agent, RouteDecision("query", plan=screen))
        self.assertEqual(result["status"], "clarification")
        self.assertIn("목록을 다시 열어", result["message"])
        agent.call.assert_not_called()

    def test_an_ambiguous_quote_cannot_select_a_public_destination(self):
        agent = SimpleNamespace(offline=False, call=Mock(),
                                state={"run_id": "rs", "question": "외부 통신 흔적 보여줘"})
        screen = {"view": "conntrack", "destination_scope": "public", "scope_text": "외부 통신 흔적"}
        result = run(agent, RouteDecision("query", plan={"need": "show", "screens": [screen]}))
        self.assertEqual(result["status"], "clarification")
        self.assertIn("공인 목적지만", result["message"])
        agent.call.assert_not_called()

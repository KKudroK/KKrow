import json
import unittest

from agent.screens import render_screen
from mcp_server.digest import order, summarize
from mcp_server.shaping import shape


class ScenarioEvidenceScreens(unittest.TestCase):
    def test_filter_group_totals_precede_page_and_keep_owner(self):
        normal = [{"filter_kind": "classic", "insn_count": 8, "node_id": "edge"} for _ in range(48)]
        rare = [
            {"filter_kind": "classic", "insn_count": 30, "node_id": node, "sock_addr": "0x1234",
             "summary": "Observed filter", "owners": [{"comm": "pkt-observer", "host_pid": pid}]}
            for node, pid in (("edge", 4042), ("app", 4173))
        ]
        rows, selector = normal + rare, {"option": ["filters"], "limit": 1}
        table = summarize("sockets", rows, selector)
        self.assertEqual(table["filter_lengths"][0], {"instructions": 30, "count": 2, "nodes": ["app", "edge"]})
        envelope = shape("demo", "sockets", order("sockets", rows)[:1], 1500,
                         selector=selector, summary=table, raw=rows)
        text, displayed = render_screen(envelope)
        self.assertIn("소켓 필터 50개", text)
        self.assertIn("명령어 30개인 필터 2개", text)
        self.assertIn("pkt-observer pid 4042", text)
        self.assertEqual(displayed, 1)

    def test_nested_filters_are_retained_when_rows_are_compacted(self):
        selector = {"option": ["filters"], "query": "3306"}
        rows = [
            {"protocol": "tcp", "src_ip": "192.0.2.1", "dst_ip": "192.0.2.2",
             "dst_port": 3306, "detail_json": "x" * 600,
             "filters": [{"filter_kind": "classic", "insn_count": 30, "summary": "captured"}]}
            for _ in range(10)
        ]
        table = summarize("sockets", rows, selector)
        envelope = shape("demo", "sockets", rows, 1800, selector=selector, summary=table)
        self.assertEqual(table["total"], 10)
        self.assertEqual(table["filter_total"], 10)
        self.assertTrue(envelope["data"][0]["filters"])
        self.assertIn("이 소켓들의 필터 10개", render_screen(envelope)[0])

    def test_cross_pod_sightings_keep_provenance_without_preview(self):
        row = {"secret_kind": "bearer_token", "cross_pod_spread": True, "sighting_count": 2,
               "raw_value": "unstructured-sensitive-marker",
               "sightings": [{"pod_name": pod, "context_preview": "unstructured-sensitive-marker"}
                             for pod in ("runner", "ledger")]}
        selector = {"option": ["cross_pod", "sightings"]}
        envelope = shape("demo", "secrets", [row], 1800, selector=selector,
                         summary=summarize("secrets", [row], selector))
        self.assertNotIn("unstructured-sensitive-marker", json.dumps(envelope))
        self.assertIn("관측 위치 runner, ledger", render_screen(envelope)[0])

    def test_buffers_carved_objects_keep_only_structured_metadata(self):
        for view, fields in (
            ("buffers", {"buffer_kind": "wire", "byte_length": 400}),
            ("carved", {"artifact_kind": "http", "carve_id": "artifact-3"}),
            ("objects", {"object_kind": "struct", "type_name": "net.Conn"}),
        ):
            with self.subTest(view=view):
                row = {**fields, "preview_text": "unstructured-sensitive-marker",
                       "fields_json": {"anything": "unstructured-sensitive-marker"},
                       "detail_json.token": "unstructured-sensitive-marker",
                       "summary_text": "unstructured-sensitive-marker",
                       "other": "unstructured-sensitive-marker"}
                envelope = shape("demo", view, [row], 2000)
                self.assertEqual(envelope["data"], [fields])
                self.assertNotIn("unstructured-sensitive-marker", render_screen(envelope)[0])

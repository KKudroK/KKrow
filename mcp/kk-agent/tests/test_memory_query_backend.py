from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from mcp_server.rrudrok_cli import CLITimeout, RrudrokCLI
from mcp_server.service import PAGE_ROWS, Service


class PagedCLI:
    def __init__(self, rows):
        self.rows = rows
        self.pages = []
        self.detail = None

    def show_page(self, path, view, *, offset, limit, **selectors):
        self.pages.append((view, offset, limit, selectors))
        items = self.rows[offset:offset + limit]
        return {"items": items, "total": len(self.rows), "offset": offset,
                "has_more": offset + len(items) < len(self.rows)}

    def code_unit(self, path, unit, **scope):
        self.detail = (unit, scope)
        return {"unit": next(r for r in self.rows if r["unit_id"] == unit), "flow": {}}


def make_service(cli):
    service = Service.__new__(Service)
    service.config = SimpleNamespace(limits=SimpleNamespace(max_rows=50, result_bytes=12000))
    service.cli = cli
    service.roots = []
    service.audit = Mock()
    service.get_status = lambda run_id: {"status": "complete"}
    service._run = lambda run_id: Path("unused")
    return service


class MemoryQueryBackendTests(unittest.TestCase):
    def test_native_page_keeps_exact_total_without_fetching_all_rows(self):
        cli = PagedCLI([{"sock_addr": hex(n)} for n in range(PAGE_ROWS + 9)])
        result = make_service(cli).get_result("run", "sockets", limit=3, offset=PAGE_ROWS + 4)
        evidence = result["evidence"]
        self.assertEqual(evidence["digest"]["total"], PAGE_ROWS + 9)
        self.assertEqual(evidence["digest"]["digest_rows"], PAGE_ROWS)
        self.assertTrue(evidence["digest"]["known_total"])
        self.assertEqual(evidence["data"][0]["sock_addr"], hex(PAGE_ROWS + 4))
        self.assertEqual([(offset, limit) for _, offset, limit, _ in cli.pages],
                         [(0, PAGE_ROWS), (PAGE_ROWS + 4, 3)])

    def test_saved_indicator_reputation_preserves_native_rank_before_limits(self):
        rows = [
            {"indicator_kind": "ip", "indicator_value": "203.0.113.7",
             "reputation": {"last_analysis_stats": {"malicious": 19}}},
            {"indicator_kind": "url", "indicator_value": "https://example.test/",
             "reputation": {"last_analysis_stats": {"malicious": 1}}},
        ]
        service = make_service(PagedCLI(rows))
        options = ["with_reputation", "distinct"]
        top = service.get_result("run", "indicators", option=options, limit=1)["evidence"]
        next_row = service.get_result("run", "indicators", option=options, limit=1, offset=1)["evidence"]
        filtered = service.find_rows("run", "indicators", where={"indicator_kind": ["ip", "url"]},
                                     fields=["indicator_value"], option=options, limit=1)
        ordinary = service.get_result("run", "indicators", limit=1)["evidence"]
        self.assertEqual(top["data"][0]["indicator_value"], "203.0.113.7")
        self.assertEqual(next_row["data"][0]["indicator_value"], "https://example.test/")
        self.assertEqual(filtered["evidence"]["data"], [{"indicator_value": "203.0.113.7"}])
        self.assertEqual(ordinary["data"][0]["indicator_kind"], "url")

    def test_saved_reputation_zero_skips_generic_filtered_comparison(self):
        cli = PagedCLI([])
        service = make_service(cli)
        options = ["with_reputation", "distinct"]
        ranked = service.get_result("run", "indicators", kind="ip", scope="public", option=options)["evidence"]
        self.assertEqual(ranked["digest"]["total"], 0)
        self.assertNotIn("unfiltered_total", ranked["digest"])
        self.assertEqual(cli.pages, [("indicators", 0, PAGE_ROWS,
                                      {"kind": "ip", "scope": "public", "option": options})])

        ordinary = service.get_result("run", "indicators", kind="ip")["evidence"]
        self.assertEqual(ordinary["digest"]["unfiltered_total"], 0)
        self.assertEqual(cli.pages[-1], ("indicators", 0, 1, {}))

    def test_socket_ip_is_exact_and_ip_is_not_a_socket_address(self):
        cli = PagedCLI([{"dst_ip": "192.0.2.10"}, {"dst_ip": "192.0.2.101"},
                        {"src_ip": "192.0.2.10", "dst_ip": "192.0.2.11"},
                        {"dst_ip": "2001:0db8:0:0:0:0:0:1"}])
        service = make_service(cli)
        result = service.find_rows("run", "sockets", where={"dst_ip": "192.0.2.10"})
        self.assertEqual(result["matched"], 1)
        self.assertEqual(cli.pages[-1][3]["query"], "192.0.2.10")
        result = service.find_rows("run", "sockets", where={"dst_ip": "2001:db8::1"})
        self.assertEqual(result["matched"], 1)
        self.assertNotIn("query", cli.pages[-1][3])
        for invalid in ({"destination_ip": "192.0.2.10"}, {"sock_addr": "192.0.2.10"}):
            with self.assertRaises(ValueError):
                service.find_rows("run", "sockets", where=invalid)

    def test_sessions_match_normalized_endpoint_and_exact_path_and_direction(self):
        cli = PagedCLI([
            {"remote_endpoint": "[2001:0db8::1]:443", "path_or_uri": "https://example.test/upload?x=y",
             "direction": "outbound", "preview_text": "opaque-secret-value"},
            {"remote_endpoint": "[2001:db8::1]:443", "path_or_uri": "/uploading", "direction": "outbound"},
            {"remote_endpoint": "[2001:db8::1]:443", "path_or_uri": "/upload", "direction": "not-outbound"},
        ])
        result = make_service(cli).find_rows("run", "sessions", where={"remote_ip": "2001:db8::1",
                                            "path_or_uri": "/upload", "direction": ["outbound", "sent"]})
        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["evidence"]["data"][0]["remote_endpoint"], "[2001:0db8::1]:443")
        self.assertNotIn("preview_text", result["evidence"]["data"][0])

    def test_scans_read_every_page_and_a_timed_out_page_stays_partial(self):
        # 12-08: no page count or overall clock; 40 pages are read to the end.
        rows = [{"comm": "ordinary", "host_pid": pid} for pid in range(1, PAGE_ROWS * 40 + 1)]
        cli = PagedCLI(rows + [{"comm": "target", "host_pid": PAGE_ROWS * 40 + 1}])
        service = make_service(cli)
        result = service.find_rows("run", "processes", where={"comm": "target"})
        self.assertEqual((result["status"], result["complete"], result["matched"]), ("ok", True, 1))
        self.assertEqual(result["scanned"], PAGE_ROWS * 40 + 1)
        original = cli.show_page

        def second_page_times_out(path, view, *, offset, limit, **selectors):
            if offset:
                raise CLITimeout("rrudrok query timed out")
            return original(path, view, offset=offset, limit=limit, **selectors)
        cli.show_page = second_page_times_out
        partial = service.find_rows("run", "processes", where={"comm": "target"})
        self.assertEqual((partial["status"], partial["complete"], partial["scanned"]), ("limited", False, PAGE_ROWS))

    def test_typed_paths_preserve_exact_directory_and_basename_semantics(self):
        cli = PagedCLI([{"path": "/tmp/agent.conf", "cached_bytes": 0},
                        {"path": "/tmp2/agent.conf"}, {"path": "/TMP/agent.conf"},
                        {"path": "/tmp/agent.conf.bak"}])
        service = make_service(cli)
        specific = service.find_rows("run", "files", where={"path": {"op": "eq", "value": "/tmp/agent.conf"}})
        self.assertEqual(specific["evidence"]["data"], [{"path": "/tmp/agent.conf", "cached_bytes": 0}])
        self.assertEqual(cli.pages[-1][3]["query"], "/tmp/agent.conf")
        below = service.find_rows("run", "files", where={"path": {"op": "under", "value": "/tmp/"}})
        self.assertEqual(below["matched"], 2)
        self.assertEqual(cli.pages[-1][3]["query"], "/tmp")
        name = service.find_rows("run", "files", where={"path": {"op": "basename", "value": "agent.conf"}})
        self.assertEqual(name["matched"], 3)
        self.assertEqual(service.find_rows("run", "files", where={"path": "agent.conf"})["matched"], 4)
        with self.assertRaises(ValueError):
            service.find_rows("run", "files", where={"node_id": {"op": "under", "value": "/tmp"}})

    def test_owner_constraints_are_exact_and_correlated_within_one_owner(self):
        cli = PagedCLI([
            {"sock_addr": "0x1", "owners": [{"host_pid": 12, "process_key": "12:9"}, {"host_pid": 13, "process_key": "12:8"}]},
            {"sock_addr": "0x2", "owners": [{"host_pid": 12, "process_key": "112:8"}]},
            {"sock_addr": "0x3", "owners": [{"host_pid": 12, "process_key": "12:8"}]},
        ])
        result = make_service(cli).find_rows("run", "sockets", where={"owners.host_pid": 12,
                                                "owners.process_key": {"op": "eq", "value": "12:8"}})
        self.assertEqual([row["sock_addr"] for row in result["evidence"]["data"]], ["0x3"])

    def test_send_endpoint_operator_does_not_match_similar_addresses_or_text(self):
        cli = PagedCLI([{"object_label": "tcp:192.0.2.21:443"}, {"object_label": "tcp:192.0.2.210:443"},
                        {"object_label": "config:/tmp/192.0.2.21"}])
        result = make_service(cli).find_rows("run", "activities", kind="send",
                                             where={"object_label": {"op": "endpoint_ip", "value": "192.0.2.21"}})
        self.assertEqual(result["evidence"]["data"], [{"object_label": "tcp:192.0.2.21:443"}])

    def test_native_scan_budget_includes_first_read_and_reports_timeout_as_partial(self):
        cli = RrudrokCLI(timeout_s=60)
        service = make_service(cli)
        service._check_view = Mock()
        with patch.object(cli, "run_json", side_effect=CLITimeout("rrudrok query timed out")) as run:
            result = service.find_rows("run", "sockets", where={"dst_ip": "192.0.2.5"})
        self.assertEqual((result["status"], result["complete"], result["scanned"]), ("limited", False, 0))
        self.assertNotIn("timeout_s", run.call_args.kwargs)  # the CLI's own timeout (60 s), no shared clock

    def test_code_process_is_filtered_before_paging_and_detail_keeps_node(self):
        rows = [{"name": "main.main", "comm": "other", "unit_id": "other"}] * PAGE_ROWS
        rows += [{"name": "main.main", "comm": "chosen", "unit_id": "wanted", "node_id": "node-b", "host_pid": 31}]
        cli = PagedCLI(rows)
        result = make_service(cli).get_result("run", "code", limit=1, query="main.main", process_comm="chosen")
        self.assertEqual(result["evidence"]["data"]["unit"]["node_id"], "node-b")
        self.assertEqual(cli.detail, ("wanted", {"view": "pseudocode", "pid": 31, "pod": None, "node": "node-b"}))

    def test_wrapper_switches_only_paged_calls_to_default_profile(self):
        cli = RrudrokCLI()
        with patch.object(cli, "run_json") as run:
            cli.show_page(Path("unused"), "sockets", query="192.0.2.10", limit=3)
            self.assertEqual(run.call_args.kwargs, {"profile": False})
            self.assertNotIn("--all", run.call_args.args[0])
            cli.show(Path("unused"), "pods", all=True)
            self.assertEqual(run.call_args.kwargs, {})


if __name__ == "__main__":
    unittest.main()

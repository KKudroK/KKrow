import json
import os
from pathlib import Path
import unittest
from unittest.mock import Mock, call, patch

from agent.presentation import render_iocs
from mcp_server.ioc import IOCClient, extract_iocs
from mcp_server.rrudrok_cli import CLIError, RrudrokCLI


def page(rows, offset=0, total=None):
    total = len(rows) if total is None else total
    return {"schema": "indicators/v1", "items": rows, "total": total, "offset": offset,
            "limit": 200, "has_more": offset + len(rows) < total}


class IOCTests(unittest.TestCase):
    def test_extract_public_evidence_without_metadata_or_secrets(self):
        data = [{"id": "D-3", "sha256": "f" * 64, "data": {
            "sha256": "a" * 64, "remote": "8.8.8.8:443", "ipv6": "2001:4860:4860::8888",
            "private": ["10.1.2.3", "127.0.0.1", "203.0.113.7", "169.254.169.254", "::1", "100.64.0.1"],
            "url": "https://user:password@evil-domain.net/path?token=keep-local",
            "domain": "service.ns.svc.cluster.local", "token": "1.1.1.1", "filename": "analysis.db"}}]
        items = extract_iocs(data)
        values = {item["value"] for item in items}
        self.assertEqual(values, {"8.8.8.8", "2001:4860:4860::8888", "evil-domain.net", "a" * 64})
        self.assertTrue(all(item["evidence_ids"] == ["D-3"] for item in items))
        self.assertNotIn("password", json.dumps(items))

    def test_duplicates_merge_evidence_ids(self):
        result = extract_iocs([{"id": "A-1", "data": {"ip": "8.8.8.8"}}, {"id": "B-1", "data": {"ip": "8.8.8.8"}}])
        self.assertEqual(result, [{"type": "ip", "value": "8.8.8.8", "evidence_ids": ["A-1", "B-1"]}])

    def test_url_credentials_query_and_fragment_remain_local(self):
        result = extract_iocs([{"id": "D-3", "data": {"url": "https://1.1.1.1:pass@evil-domain.net/8.8.8.8?token=9.9.9.9#4.2.2.2"}}])
        self.assertEqual(result, [{"type": "domain", "value": "evil-domain.net", "evidence_ids": ["D-3"]}])

    def test_extract_native_indicator_rows_and_only_url_hosts(self):
        rows = [
            {"indicator_kind": "ip", "indicator_value": "::ffff:8.8.8.8"},
            {"indicator_kind": "domain", "indicator_value": "Docs.Rust-Lang.org."},
            {"indicator_kind": "sha256", "indicator_value": "F0" * 32},
            {"indicator_kind": "url", "indicator_value": "https://BÜCHER.de/path",
             "lookup_target": {"kind": "domain", "value": "xn--bcher-kva.de"}},
            {"indicator_kind": "url", "indicator_value": "https://user:pass@kernel.org/9.9.9.9?q=8.8.4.4"},
            {"indicator_kind": "ip", "indicator_value": "::ffff:10.0.0.1", "source_key": "1.1.1.1"},
        ]
        items = extract_iocs([{"id": "E-1", "data": page(rows)}])
        self.assertEqual({(item["type"], item["value"]) for item in items}, {
            ("ip", "8.8.8.8"), ("domain", "docs.rust-lang.org"), ("domain", "kernel.org"),
            ("domain", "xn--bcher-kva.de"), ("sha256", "f0" * 32)})
        self.assertTrue(all(item["evidence_ids"] == ["E-1"] for item in items))


class StoredReputationTests(unittest.TestCase):
    def setUp(self):
        self.cli = Mock(spec=RrudrokCLI)
        self.run_dir = Path("runs/current")
        self.client = IOCClient(self.cli, self.run_dir)

    def test_paged_lookup_uses_stored_counts_and_aggregates_observations_once(self):
        target = {"kind": "domain", "value": "docs.rust-lang.org"}
        stats = {"malicious": 2, "suspicious": 1, "harmless": 0, "undetected": 5, "timeout": 3, "failure": 1}
        observed = {"indicator_kind": "domain", "indicator_value": "DOCS.RUST-LANG.ORG.",
                    "lookup_target": target, "node_id": "n2", "pod_uid": "p1"}
        url = {"indicator_kind": "url", "indicator_value": "https://docs.rust-lang.org/path?q=9.9.9.9",
               "lookup_target": target, "node_id": "n1", "pod_uid": "p2",
               "reputation": {"last_analysis_stats": stats, "last_analysis_date": 100, "fetched_at": 200}}
        ip_url = {"indicator_kind": "url", "indicator_value": "https://[::ffff:8.8.8.8]/",
                  "lookup_target": {"kind": "ip", "value": "8.8.8.8"},
                  "reputation": {"last_analysis_stats": {"malicious": 0}, "last_analysis_date": None, "fetched_at": 1}}
        filler = {"indicator_kind": "domain", "indicator_value": "other.rust-lang.org"}
        self.cli.show_page.side_effect = [page([observed] + [filler] * 199, total=203),
                                          page([url, dict(url, pod_uid=None), ip_url], offset=200, total=203)]
        requested = [{"kind": "ip", "value": "::FFFF:0808:0808"}, {"type": "domain", "value": "Docs.Rust-Lang.org."}]
        ip, domain = self.client.lookup(requested)
        self.assertEqual(self.cli.show_page.call_args_list, [
            call(self.run_dir, "indicators", limit=200, offset=0), call(self.run_dir, "indicators", limit=200, offset=200)])
        self.assertEqual(domain, {
            **target, "item": {"type": "domain", "value": target["value"]}, "status": "ok", "provider": "virustotal",
            "source": "show_indicators", "data": {
                "last_analysis_stats": stats, "last_analysis_date": 100, "fetched_at": 200, "lookup_target": target,
                "malicious": 2, "suspicious": 1, "harmless": 0, "undetected": 5, "timeout": 3,
                "indicator_count": 3, "nodes": ["n1", "n2"], "pods": ["p1", "p2"]}})
        self.assertEqual((ip["status"], ip["value"]), ("ok", "8.8.8.8"))
        self.assertIsNone(ip["data"]["last_analysis_date"])
        self.assertNotIn("suspicious", ip["data"])
        self.assertIn("docs.rust-lang.org (도메인) · VirusTotal: 악성 2 · 의심 1 · 정상 0 · 미탐지 5", render_iocs([domain]))

    def test_missing_reputation_and_exact_matches_without_lookup_target(self):
        self.cli.show_page.return_value = page([
            {"indicator_kind": "domain", "indicator_value": "CDN.Kernel.org."},
            {"indicator_kind": "ip", "indicator_value": "2606:4700:0:0:0:0:0:1111"},
            {"indicator_kind": "sha256", "indicator_value": "AB" * 32, "reputation": None},
            {"indicator_kind": "url", "indicator_value": "https://cdn.kernel.org/1.1.1.1",
             "lookup_target": {"kind": "domain", "value": "cdn.kernel.org"}}])
        items = [{"kind": "domain", "value": "cdn.kernel.org"}, {"kind": "ip", "value": "2606:4700::1111"},
                 {"kind": "sha256", "value": "ab" * 32}, {"kind": "domain", "value": "kernel.org"},
                 {"kind": "ip", "value": "1.1.1.1"}]
        results = self.client.lookup(items)
        self.assertEqual([r["data"]["indicator_count"] for r in results[:3]], [2, 1, 1])
        for row in results[:3]:
            self.assertEqual((row["provider"], row["status"], row["reason"]),
                             ("show_indicators", "unavailable", "reputation_not_stored"))
            self.assertIn("analysis.db", row["error"])
            self.assertIn("kkrow ioc search", row["error"])
            self.assertNotIn("malicious", row["data"])
        for row in results[3:]:
            self.assertEqual((row["status"], row["reason"]), ("not_found", "not_in_indicators"))

    def test_all_api_keys_set_still_makes_zero_http_requests(self):
        keys = dict.fromkeys(("VIRUSTOTAL_API_KEY", "ABUSEIPDB_API_KEY", "MALWAREBAZAAR_AUTH_KEY",
                              "MALWAREBAZAAR_API_KEY"), "synthetic-key")
        self.cli.show_page.return_value = page([{"indicator_kind": "ip", "indicator_value": "1.1.1.1",
                                                 "reputation": {"last_analysis_stats": {}, "fetched_at": 10}}])
        items = [{"type": "ip", "value": "1.1.1.1"}, {"kind": "sha256", "value": "0" * 64}]
        with (patch.dict(os.environ, keys),
              patch("urllib.request.urlopen", side_effect=AssertionError) as urlopen,
              patch("http.client.HTTPConnection.request", side_effect=AssertionError) as http,
              patch("socket.socket.connect", side_effect=AssertionError) as connect):
            self.assertEqual([r["status"] for r in self.client.lookup(items)], ["ok", "not_found"])
            for client in (IOCClient(), IOCClient(cli=self.cli), IOCClient(run_dir=self.run_dir)):
                result = client.lookup(items)
                self.assertTrue(all(row["status"] == "unavailable" and row["reason"] == "missing_run_context"
                                    and row["error"] for row in result))
            urlopen.assert_not_called()
            http.assert_not_called()
            connect.assert_not_called()

    def test_validates_entire_request_before_reading_pages(self):
        with self.assertRaises(ValueError):
            self.client.lookup([{"kind": "ip", "value": "8.8.8.8"}, {"kind": "ip", "value": "10.1.1.1"}])
        with self.assertRaises(ValueError):
            self.client.lookup([{"kind": "ip", "value": "8.8.8.8"}] * 101)
        self.assertEqual(self.client.lookup([]), [])
        self.cli.show_page.assert_not_called()

    def test_failure_on_later_page_returns_cli_error_for_every_item(self):
        self.cli.show_page.side_effect = [page([{"indicator_kind": "ip", "indicator_value": "8.8.8.8"}], total=2),
                                          CLIError("rrudrok exited 2: could not read analysis.db")]
        rows = self.client.lookup([{"kind": "ip", "value": "8.8.8.8"}, {"kind": "ip", "value": "1.1.1.1"}])
        self.assertEqual(len(rows), 2)
        for row in rows:
            self.assertEqual((row["provider"], row["status"], row["error"]),
                             ("show_indicators", "error", "rrudrok exited 2: could not read analysis.db"))

    def test_nonadvancing_pages_return_an_error(self):
        row = {"indicator_kind": "domain", "indicator_value": "kernel.org"}
        for pages in ([page([], total=1)], [page([row], total=2), page([row], total=2)]):
            with self.subTest(pages=pages):
                self.cli.show_page.side_effect = pages
                result, = self.client.lookup([{"kind": "domain", "value": "kernel.org"}])
                self.assertEqual(result["status"], "error")
                self.assertIn("pagination", result["error"])


if __name__ == "__main__":
    unittest.main()

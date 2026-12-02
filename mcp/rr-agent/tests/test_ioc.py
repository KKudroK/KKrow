import io
import json
import unittest
import urllib.error

from mcp_server.ioc import IOCClient, extract_iocs


class FakeOpener:
    def __init__(self, data):
        self.data = data
        self.requests = []

    def open(self, request, timeout):
        self.requests.append(request)
        return io.BytesIO(json.dumps(self.data).encode())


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

    def test_missing_key_makes_no_network_request(self):
        opener = FakeOpener({})
        response = IOCClient({}, opener=opener).lookup([{"type": "ip", "value": "8.8.8.8"}])
        self.assertEqual(response[0]["status"], "unavailable")
        self.assertEqual(opener.requests, [])

    def test_url_credentials_query_and_fragment_remain_local(self):
        result = extract_iocs([{"id": "D-3", "data": {"url": "https://1.1.1.1:pass@evil-domain.net/8.8.8.8?token=9.9.9.9#4.2.2.2"}}])
        self.assertEqual(result, [{"type": "domain", "value": "evil-domain.net", "evidence_ids": ["D-3"]}])

    def test_all_indicators_validated_before_any_network(self):
        opener = FakeOpener({})
        client = IOCClient({"VIRUSTOTAL_API_KEY": "private-key"}, opener=opener)
        with self.assertRaises(ValueError):
            client.lookup([{"type": "ip", "value": "8.8.8.8"}, {"type": "ip", "value": "10.1.1.1"}])
        self.assertEqual(opener.requests, [])

    def test_vt_get_query_excludes_unrelated_payload(self):
        opener = FakeOpener({"data": {"attributes": {"last_analysis_stats": {"malicious": 2}, "secret": "do not return"}}})
        result = IOCClient({"VIRUSTOTAL_API_KEY": "private-key"}, opener=opener).lookup([{"type": "ip", "value": "8.8.8.8"}])
        request = opener.requests[0]
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.full_url, "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8")
        self.assertEqual(request.get_header("X-apikey"), "private-key")
        self.assertEqual(result[0]["data"], {"last_analysis_stats": {"malicious": 2}})
        self.assertNotIn("private-key", json.dumps(result))

    def test_abuse_check_and_malwarebazaar_query_only(self):
        opener = FakeOpener({"data": {"abuseConfidenceScore": 75}})
        client = IOCClient({"ABUSEIPDB_API_KEY": "a"}, opener=opener)
        result = client.lookup([{"type": "ip", "value": "8.8.8.8"}], ["abuseipdb"])
        self.assertEqual(result[0]["data"]["abuseConfidenceScore"], 75)
        self.assertEqual(opener.requests[0].get_method(), "GET")
        self.assertIn("ipAddress=8.8.8.8", opener.requests[0].full_url)
        opener = FakeOpener({"query_status": "hash_not_found"})
        result = IOCClient({"MALWAREBAZAAR_API_KEY": "b"}, opener=opener).lookup([{"type": "sha256", "value": "a" * 64}], ["malwarebazaar"])
        self.assertEqual(result[0]["status"], "not_found")
        request = opener.requests[0]
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.data, ("query=get_info&hash=" + "a" * 64).encode())
        self.assertNotIn(b"file", request.data)

    def test_failed_request_does_not_leak_credentials(self):
        class Failing:
            def open(self, request, timeout):
                raise OSError("sensitive-key in an error")
        result = IOCClient({"VIRUSTOTAL_API_KEY": "sensitive-key"}, opener=Failing()).lookup([{"type": "domain", "value": "evil-domain.net"}])
        self.assertEqual(result[0]["status"], "error")
        self.assertNotIn("sensitive-key", json.dumps(result))


if __name__ == "__main__":
    unittest.main()

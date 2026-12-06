import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp_server.report import ReportBuilder, validate_summary


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.builder = ReportBuilder(Path(self.directory.name))
        self.evidence = [{"id": "D-3", "run_id": "worker-a-001", "view": "drift", "sha256": "a" * 64, "data": {"verdict": "memfd 프로세스가 발견되었습니다.", "token": "sensitive-token", "process": "<script>alert('x')</script>"}}]

    def test_summary_must_cite_known_evidence(self):
        self.assertEqual(validate_summary("근거가 없습니다.", {"D-3"}), (False, "missing_evidence_reference"))
        self.assertEqual(validate_summary("확인 [D-9]", {"D-3"}), (False, "unknown_evidence_reference"))

    def test_html_preserves_verdict_escapes_and_redacts(self):
        summary = "memfd 프로세스가 발견되었습니다. [D-3]"
        result = self.builder.build("worker-a-001", self.evidence, summary, "html", audit=[{"api_key": "never-in-report"}])
        content = Path(result["path"]).read_text(encoding="utf-8")
        self.assertIn("memfd 프로세스가 발견되었습니다.", content)
        self.assertIn("[D-3]", content)
        self.assertNotIn("<script>", content)
        self.assertIn("&lt;script&gt;", content)
        self.assertNotIn("sensitive-token", content)
        self.assertNotIn("never-in-report", content)
        self.assertFalse(result["summary_omitted"])
        self.assertEqual(result["sha256"], hashlib.sha256(Path(result["path"]).read_bytes()).hexdigest())

    def test_valid_id_cannot_support_invented_claim(self):
        result = self.builder.build("worker-a-001", self.evidence, "모든 파드가 악성코드에 감염되었습니다. [D-3]", "html")
        self.assertTrue(result["summary_omitted"])
        self.assertEqual(result["summary_reason"], "summary_not_extractive")
        self.assertNotIn("모든 파드", Path(result["path"]).read_text(encoding="utf-8"))

    def test_html_reports_explain_missing_stored_reputation(self):
        iocs = [{"value": "8.8.8.8", "status": "unavailable", "reason": "reputation_not_stored"}]
        result = self.builder.build("worker-a-001", self.evidence, format="html", iocs=iocs)
        text = Path(result["path"]).read_text(encoding="utf-8")
        self.assertIn("<h2>kkrow 근거</h2>", text)
        self.assertIn("<h2>저장된 IoC 평판 조회 (kkrow show indicators)</h2>", text)
        self.assertIn("저장된 IoC 평판이 없습니다 (kkrow ioc search 실행 후 다시 조회하세요)", text)
        self.assertIn("8.8.8.8", text)

    def test_cross_run_and_path_traversal_rejected(self):
        for run_id in ("../worker", "worker/a", "x;touch a"):
            with self.assertRaises(ValueError):
                self.builder.build(run_id, self.evidence, format="html")
        with self.assertRaises(ValueError):
            self.builder.build("worker-b-001", self.evidence, format="html")
        self.assertEqual(list(Path(self.directory.name).iterdir()), [])

    def test_pdf_with_korean_and_long_payload(self):
        try:
            import reportlab
            from pypdf import PdfReader
        except ImportError:
            self.skipTest("Report dependencies are not installed")
        self.evidence[0]["data"]["long"] = "분석 근거를 확인합니다. " * 250
        self.evidence[0]["data"]["unbroken"] = "a" * 700
        result = self.builder.build("worker-a-001", self.evidence, "memfd 프로세스가 발견되었습니다. [D-3]",
                                    iocs=[{"status": "unavailable", "reason": "reputation_not_stored"}])
        path = Path(result["path"])
        self.assertTrue(path.read_bytes().startswith(b"%PDF"))
        text = "\n".join(page.extract_text() for page in PdfReader(path).pages)
        self.assertIn("memfd", text)
        self.assertIn("kkrow 근거", text)
        self.assertIn("저장된 IoC 평판 조회 (kkrow show indicators)", text)
        self.assertIn("kkrow ioc search", text)
        self.assertIn("프로세스가 발견되었습니다.", text)
        self.assertNotIn("sensitive-token", text)


RUN = "rs01-s3-20261204-62873ad"
POD_UID = "uid-payment"


def rs01_evidence():
    """Rows shaped like kkrow show processes/sockets/activities (RS01 S3 values from the 12-04 run)."""
    processes = {"id": "E-1000000000000001", "run_id": RUN, "view": "processes", "sha256": "1" * 64,
                 "selector": {"pod": "payment-dispatcher"}, "digest": {"total": 3},
                 "data": [{"host_pid": 2458, "ppid": 1, "comm": "payment-dispat", "exe_path": "/usr/local/bin/payment-dispatcher",
                           "pod_uid": POD_UID, "pod_name": "payment-dispatcher"},
                          {"host_pid": 8408, "ppid": 2458, "comm": "telemetry-heart", "exe_path": "/tmp/telemetry-heartbeat",
                           "pod_uid": POD_UID, "pod_name": "payment-dispatcher"},
                          {"host_pid": 8409, "ppid": 2458, "comm": "compute-worker", "exe_path": "/tmp/compute-worker",
                           "pod_uid": POD_UID, "pod_name": "payment-dispatcher"}]}
    sockets = {"id": "E-2000000000000002", "run_id": RUN, "view": "sockets", "sha256": "2" * 64,
               "selector": {"pid": [8408, 8409]}, "digest": {"total": 3},
               "data": [{"state": "ESTABLISHED", "src_ip": "10.244.3.4", "src_port": 36194, "dst_ip": "123.245.9.147", "dst_port": 6667,
                         "is_timewait": False, "owners": [{"host_pid": 8408, "comm": "telemetry-heart", "pod_name": "payment-dispatcher", "pod_uid": POD_UID}]},
                        {"state": "ESTABLISHED", "src_ip": "10.244.3.4", "src_port": 39976, "dst_ip": "198.51.100.77", "dst_port": 3333,
                         "is_timewait": False, "owners": [{"host_pid": 8409, "comm": "compute-worker", "pod_name": "payment-dispatcher", "pod_uid": POD_UID}]},
                        {"state": "ESTABLISHED", "src_ip": "10.244.3.4", "src_port": 40000, "dst_ip": "10.96.0.1", "dst_port": 443,
                         "is_timewait": False, "owners": [{"host_pid": 2458, "comm": "payment-dispat", "pod_name": "payment-dispatcher"}]}]}
    timewait = {"id": "E-3000000000000003", "run_id": RUN, "view": "sockets", "sha256": "3" * 64,
                "selector": {"query": "169.254.169.254"}, "digest": {"total": 1},
                "data": [{"state": "TIME_WAIT", "src_ip": "10.244.3.4", "src_port": 51000, "dst_ip": "169.254.169.254", "dst_port": 80,
                          "is_timewait": True, "attributed_pod_uid": POD_UID, "owners": []}]}
    empty = {"id": "E-4000000000000004", "run_id": RUN, "view": "activities", "sha256": "4" * 64,
             "selector": {"verb": "read", "query": "gateway-config.json"}, "digest": {"total": 0}, "data": []}
    return [processes, sockets, timewait, empty]


class ReadableReportTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.builder = ReportBuilder(Path(self.directory.name))
        self.turns = [{"question": "payment-dispatcher 파드가 연 외부 소켓 <b>보여</b> 줘",
                       "answer": "외부 연결은 2건입니다.", "evidence_ids": ["E-2000000000000002", "E-9999999999999999"]},
                      {"question": "gateway-config.json 읽은 기록 있어?", "answer": "", "evidence_ids": ["E-4000000000000004"]}]
        self.overview = {"overall_status": "complete", "total_nodes": 4, "unique_pods": 99, "total_processes": 1200,
                         "tool_version": "rrudrok 62873ad", "finished_at": "2026-12-04T03:11:00Z"}

    def html(self, **options):
        result = self.builder.build(RUN, rs01_evidence(), format="html", turns=self.turns, overview=self.overview, **options)
        return result, Path(result["path"]).read_text(encoding="utf-8")

    def test_finding_first_from_fixed_frames(self):
        result, text = self.html()
        self.assertIn("payment-dispatcher 파드에서 /tmp 실행 파일 2개가 외부 채굴(Stratum)·IRC 포트에 연결돼 있었습니다", text)
        self.assertIn("수집 당시 열려 있던 외부 연결 2건은 모두 payment-dispatcher 파드의 프로세스였습니다.", text)
        self.assertIn("클라우드 메타데이터 주소로 간 연결도 끝난 상태(TIME_WAIT)로 남아 있었습니다.", text)
        self.assertIn("노드 4 · 파드 99 · 프로세스 1200", text)
        self.assertEqual(result["question_count"], 2)

    def test_flow_and_outside_addresses_keep_cluster_addresses_out(self):
        _, text = self.html()
        for value in ("pid 2458", "/usr/local/bin/payment-dispatcher", "pid 8408", "/tmp/telemetry-heartbeat",
                      "123.245.9.147:6667", "198.51.100.77:3333", "169.254.169.254:80", "IRC에 흔히 쓰는 포트",
                      "클라우드 메타데이터 주소", "남아 있지 않음"):
            self.assertIn(value, text)
        self.assertNotIn("10.96.0.1:443", text.split("<h2>kkrow 근거</h2>")[0])
        self.assertIn("클러스터 밖 주소 3곳 중 2곳은 수집 순간에도 연결돼 있었습니다", text)

    def test_question_record_zero_results_and_cautions(self):
        _, text = self.html()
        self.assertIn("payment-dispatcher 파드가 연 외부 소켓 &lt;b&gt;보여&lt;/b&gt; 줘", text)
        self.assertIn("외부 연결은 2건입니다.", text)
        self.assertNotIn("E-9999999999999999", text)  # a cited ID that is not stored evidence is dropped
        self.assertIn("행위 <span class=\"mono\">--verb read --query gateway-config.json</span> — 0건", text)
        self.assertIn("TIME_WAIT 연결은 소유 프로세스가 이미 끝나 주체를 파드 주소로만 알 수 있습니다.", text)
        self.assertIn("노드를 차례로 수집했기 때문에", text)

    def test_no_outside_connection_still_reads(self):
        evidence = [rs01_evidence()[3]]
        result = self.builder.build(RUN, evidence, format="html", turns=self.turns[1:])
        text = Path(result["path"]).read_text(encoding="utf-8")
        self.assertIn("질문 1개로 근거 1건을 확인했습니다", text)
        self.assertNotIn("연결 흐름", text)

    def test_pdf_has_the_same_sections(self):
        try:
            from pypdf import PdfReader
        except ImportError:
            self.skipTest("Report dependencies are not installed")
        result = self.builder.build(RUN, rs01_evidence(), turns=self.turns, overview=self.overview)
        text = "\n".join(page.extract_text() for page in PdfReader(result["path"]).pages)
        for value in ("연결 흐름", "123.245.9.147:6667", "조사 기록", "조회했지만 나오지 않은 것", "kkrow 근거"):
            self.assertIn(value, text)

    def test_rows_as_kkrow_returns_them_in_a_real_session(self):
        """Send rows label endpoints as tcp:IP:PORT and are usually retained; clone rows carry parentage."""
        uid = "e24c4d10-addb-4918-a49b-c487b5cb34bb"
        clone = {"id": "E-5000000000000005", "run_id": RUN, "view": "activities", "sha256": "5" * 64, "selector": {"kind": "clone"},
                 "data": [{"verb": "clone", "subject_kind": "process", "object_kind": "process", "temporal_state": "retained",
                           "subject_label": "payment-dispatc (pid=2458, pod=payment-dispatcher-668cc8974f-9zms9)",
                           "object_label": "compute-worker (pid=8409, pod=payment-dispatcher-668cc8974f-9zms9)",
                           "detail_json": {"child_exe_path": "/tmp/compute-worker"}}]}
        send = {"id": "E-6000000000000006", "run_id": RUN, "view": "activities", "sha256": "6" * 64, "selector": {"kind": "send"},
                "data": [{"verb": "send", "subject_kind": "process", "object_kind": "endpoint", "temporal_state": "retained",
                          "subject_label": "compute-worker (pid=8409, pod=payment-dispatcher-668cc8974f-9zms9)", "subject_pod_uid": uid,
                          "object_label": "tcp:198.51.100.77:3333"},
                         {"verb": "send", "subject_kind": "process", "object_kind": "endpoint", "temporal_state": "residual",
                          "subject_label": "storefront-gate (pid=2303, pod=storefront-gateway-6dc6bf7df8-mpbfp)",
                          "object_label": "tcp:45.9.150.36:80", "basis": "conntrack"},
                         {"verb": "send", "subject_kind": "process", "object_kind": "endpoint", "temporal_state": "retained",
                          "subject_label": "event-collector (pid=2605, pod=event-collector-6c5474cb96-4rdrw)",
                          "object_label": "tcp:10.110.190.138:5432"}]}
        result = self.builder.build(RUN, [clone, send], format="html")
        text = Path(result["path"]).read_text(encoding="utf-8")
        self.assertIn("payment-dispatcher-668cc8974f-9zms9 파드에서 /tmp 실행 파일 1개가 외부 주소 198.51.100.77:3333에 연결돼 있었습니다", text)
        self.assertIn("pid 2458", text)  # the parent comes from the clone row
        self.assertIn("수집 시점에 남아 있음", text)
        self.assertIn("끝난 뒤 남은 흔적 · conntrack", text)
        self.assertNotIn("10.110.190.138", text.split("<h2>kkrow 근거</h2>")[0])

    def test_audit_store_keeps_question_records(self):
        from mcp_server.audit import AuditStore
        store = AuditStore(Path(self.directory.name) / "audit.db")
        store.save_turn(RUN, "  외부 IP 목록  ", "답입니다.", ["E-1000000000000001", 7])
        store.save_turn("other-run", "다른 run", "", [])
        self.assertEqual([(t["question"], t["answer"], t["evidence_ids"]) for t in store.turns(RUN)],
                         [("외부 IP 목록", "답입니다.", ["E-1000000000000001"])])
        with self.assertRaises(ValueError):
            store.save_turn(RUN, " ", "", [])


if __name__ == "__main__":
    unittest.main()

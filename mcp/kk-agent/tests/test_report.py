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

    def test_html_reports_explain_missing_stored_reputation_with_or_without_jinja(self):
        iocs = [{"value": "8.8.8.8", "status": "unavailable", "reason": "reputation_not_stored"}]
        for fallback in (False, True):
            with self.subTest(fallback=fallback), patch.dict("sys.modules", {"jinja2": None} if fallback else {}):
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


if __name__ == "__main__":
    unittest.main()

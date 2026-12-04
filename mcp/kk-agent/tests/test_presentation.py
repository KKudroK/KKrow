import copy
import unittest

from agent.presentation import render_evidence, render_result


class PresentationTests(unittest.TestCase):
    def test_disk_numbers_are_rendered_without_json_or_missing_memory_claim(self):
        result = {"status": "ok", "disk": {"total": 60 * 1024**3, "free": 20 * 1024**3, "used": 40 * 1024**3},
                  "memory": None, "jobs": [{"status": "running"}, {"status": "complete"}],
                  "rrudrok": {"schema_version": 13, "commands": 43}}
        before = copy.deepcopy(result)
        text = render_result(result)
        self.assertIn("남은 공간 20.00 GiB / 전체 60.00 GiB", text)
        self.assertIn("진행 중인 분석 작업: 1건", text)
        self.assertIn("kkrow: 스키마 v13 · show 화면 43개", text)
        self.assertIn("메모리 사용량은 이번 조회에서 확인할 수 없습니다", text)
        self.assertNotIn('{"', text)
        self.assertEqual(result, before)

    def test_empty_inventory_is_not_a_failed_lookup(self):
        self.assertIn("덤프 목록이 비어", render_result({"status": "ok", "cases": []}))
        self.assertIn("조회 실패", render_result({"status": "error", "cases": [], "error": "/data/private/password"}))
        self.assertIsNone(render_result({"cases": []}))

    def test_registered_case_shows_its_recorded_check_and_runs(self):
        # 11-29 EC2: every dump said "원본 입력 검사 전", whatever had happened.
        text = render_result({"status": "ok", "cases": [{"case_id": "lab", "available": True, "nodes": 1, "pod_dumps": 3}]})
        self.assertNotIn("검사 전", text)
        self.assertIn("Pod 덤프 3개", text)
        text = render_result({"status": "ok", "cases": [
            {"case_id": "lab", "available": True, "nodes": 1, "pod_dumps": 3, "check": {"at": 0, "passed": True},
             "runs": 2, "latest_run": {"run_id": "lab-2", "status": "complete"}},
            {"case_id": "new", "available": True, "nodes": 1, "pod_dumps": 0, "check": None, "runs": 0, "latest_run": None}]})
        self.assertIn("lab: 등록됨 · 입력 검사 통과(01-01 09:00) · 분석 2건(최근: 완료)", text)
        self.assertIn("new: 등록됨 · 입력 검사 기록 없음 · 분석 기록 없음", text)

    def test_failed_case_and_untrusted_names_do_not_leak_paths(self):
        text = render_result({"status": "ok", "cases": [{"case_id": "/data/private", "available": False, "reason": "password=abc"}]})
        self.assertIn("입력 구성을 확인할 수 없음", text)
        self.assertNotIn("/data/private", text)
        self.assertNotIn("abc", text)

    def test_run_statuses_and_report_names_are_human_readable(self):
        text = render_result({"status": "ok", "runs": [{"run_id": "lab-1", "status": "complete"}, {"run_id": "lab-2", "status": "failed"}]})
        self.assertIn("lab-1: 완료", text)
        self.assertIn("lab-2: 실패", text)
        self.assertIn("결과 선택: /use RUN_ID", text)
        self.assertEqual(render_result({"status": "ok", "reports": []}), "저장된 보고서가 없습니다.")
        text = render_result({"status": "ok", "report_id": "a", "filename": "lab.pdf", "path": "/data/private/lab.pdf", "summary_omitted": True})
        self.assertIn("lab.pdf", text)
        self.assertNotIn("/data", text)
        self.assertIn("제외", text)

    def test_existing_messages_approvals_and_unknown_payloads_are_untouched(self):
        for result in ({"status": "ok", "message": "already handled"},
                       {"status": "approval_required", "approval": {"id": "private"}},
                       {"status": "ok", "other": []}):
            self.assertIsNone(render_result(result))

    def test_audit_and_input_check_are_fixed_text(self):
        self.assertEqual(render_result({"status": "ok", "records": []}), "감사 기록이 없습니다.")
        text = render_result({"status": "ok", "truncated": False, "records": [
            {"at": 1795673000.0, "tool": "get_result", "status": "ok", "run_id": "lab-1",
             "arguments": '{"path":"/data/private"}', "code": "print(1)"},
            {"at": None, "tool": "human_approval", "status": "denied", "run_id": None}]})
        self.assertIn("감사 기록: 최근 2건", text)
        self.assertIn("결과 조회: 성공 · lab-1", text)
        self.assertIn("시각 확인 불가 사람 승인: 거절", text)
        text = render_result({"status": "ok", "records": [
            {"at": 1795673000.0, "tool": "get_result", "status": "ok", "run_id": "lab-1", "elapsed_ms": 1530,
             "arguments": '{"run_id":"lab-1","view":"pod","pod":"uid-1","section":"net","limit":10}'}]})
        self.assertIn("결과 조회 (파드 상세 · section=net · 파드 지정): 성공 · 1.5초 · lab-1", text)
        self.assertNotIn("/data/private", text)
        self.assertNotIn("print(1)", text)
        text = render_result({"status": "ok", "case_id": "lab-a", "check": {"warnings": []}})
        self.assertIn("lab-a 덤프의 입력 검사가 오류 없이 끝났습니다", text)

    def evidence(self, data, **changes):
        return {"id": "E-0123456789abcdef", "view": "sessions", "data": data, "truncated": False, **changes}

    def test_evidence_scalars_lists_and_numbers_remain_observed_values(self):
        result = self.evidence([{"session_id": "sess:20:core", "host_pid": 1624,
                                 "confidence": "MEDIUM", "wire": "unobserved", "pod_name": None}])
        before = copy.deepcopy(result)
        text = render_evidence(result)
        self.assertIn("session_id: \"sess:20:core\"", text)
        self.assertIn("host_pid: 1624", text)
        self.assertIn('confidence: "MEDIUM"', text)
        self.assertIn('wire: "unobserved"', text)
        self.assertIn("미기록(null)", text)
        self.assertIn("[E-0123456789abcdef]", text)
        self.assertIn("인과관계를 별도로 입증하지 않습니다", text)
        self.assertEqual(result, before)
        self.assertIn("값: 0", render_evidence(self.evidence(0)))

    def test_empty_truncated_and_omitted_rows_are_distinct(self):
        self.assertIn("반환된 항목은 0건", render_evidence(self.evidence([])))
        truncated = render_evidence(self.evidence([], truncated=True))
        self.assertNotIn("항목은 0건", truncated)
        self.assertIn("결과가 잘려", truncated)
        text = render_evidence(self.evidence([{"host_pid": n} for n in range(7)]), max_rows=2)
        self.assertIn("반환된 7건 중 최대 2건", text)
        self.assertIn("나머지 반환 항목은 생략", text)

    def test_evidence_never_displays_raw_paths_or_secret_fields(self):
        from agent.router import set_local_roots
        set_local_roots(["/data/private"])
        try:
            text = render_evidence(self.evidence([{"path": "/data/private/core", "api_key": "SYNTHETIC_SECRET_VALUE",
                                                  "preview_utf8": "private value", "process_key": "1624:5721",
                                                  "exe_path": "/usr/bin/python3.12", "comm": "evil\x1b[31m",
                                                  "unlinked": "/tmp/.perfcc"}]))
        finally:
            set_local_roots(())
        self.assertNotIn("/data/private", text)  # this server's folder
        self.assertIn("/tmp/.perfcc", text)      # a path inside the dump is the evidence
        self.assertNotIn("SYNTHETIC_SECRET_VALUE", text)
        self.assertNotIn("private value", text)
        self.assertIn("process_key", text)
        self.assertIn("/usr/bin/python3.12", text)
        self.assertNotIn("\x1b", text)

    def test_evidence_dict_is_not_reduced_to_keys(self):
        text = render_evidence(self.evidence({"counts": {"pods": 3, "sessions": 0}, "coverage": "partial"}))
        self.assertIn("counts.pods: 3", text)
        self.assertIn("counts.sessions: 0", text)
        self.assertIn('coverage: "partial"', text)
        partial = render_evidence(self.evidence({"partial_json_preview": "SECRET", "bytes_total": 999}, truncated=True))
        self.assertNotIn("SECRET", partial)
        self.assertIn("부분 결과", partial)

    def test_long_evidence_is_bounded_and_preserves_limitations(self):
        evidence = self.evidence([{"field" + str(i): "가" * 200 for i in range(20)} for _ in range(7)], truncated=True)
        result = {"status": "ok", "evidence": evidence}
        before = copy.deepcopy(result)
        text = render_result(result)
        self.assertLessEqual(len(text.encode("utf-8")), 10000)
        self.assertIn("생략", text)
        self.assertIn("원본 도구 응답이 잘렸습니다", text)
        self.assertIn("인과관계를 별도로 입증하지 않습니다", text)
        self.assertEqual(result, before)


if __name__ == "__main__":
    unittest.main()

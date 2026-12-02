import hashlib
import io
import json
import sys
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sandbox import CodeActSandbox


CODE = "print('analysis')"


def done(code=CODE, status="ok"):
    return b"@@DONE " + json.dumps({
        "status": status,
        "code_sha256": hashlib.sha256(code.encode()).hexdigest(),
    }).encode() + b"\n"


def tool(name="get_result", arguments=None, request_id=1):
    return b"@@TOOL " + json.dumps({
        "name": name, "arguments": arguments or {}, "id": request_id,
    }).encode() + b"\n"


class CapturedInput(io.BytesIO):
    def close(self):
        self.saved = self.getvalue()
        super().close()


class FakeProcess:
    def __init__(self, stdout=b"", stderr=b"", returncode=0):
        self.stdin = CapturedInput()
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self.returncode = returncode
        self.killed = False

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


class SandboxTests(unittest.TestCase):
    def execute(self, stdout, callback=None, sandbox=None, stderr=b"", returncode=0):
        process = FakeProcess(stdout, stderr, returncode)
        calls = []

        def default_callback(name, arguments):
            calls.append((name, arguments))
            return {"rows": [1, 2]}

        with patch("sandbox.host.subprocess.Popen", return_value=process) as popen, \
                patch("sandbox.host.subprocess.run") as cleanup:
            result = (sandbox or CodeActSandbox()).execute(
                CODE, "run-current", callback or default_callback)
        return result, calls, process, popen, cleanup

    def test_hardened_docker_and_scoped_relay(self):
        result, calls, process, popen, cleanup = self.execute(
            tool(arguments={"view": "summary"}) + b"analysis\n" + done())
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["output"], "analysis\n")
        self.assertEqual(calls, [("get_result", {
            "view": "summary", "run_id": "run-current"})])
        self.assertEqual(len(result["tool_calls"]), 1)
        self.assertEqual(len(result["code_sha256"]), 64)
        self.assertEqual(len(result["result_sha256"]), 64)
        replies = [json.loads(line) for line in process.stdin.saved.splitlines()]
        self.assertEqual(replies[0], {"code": CODE, "run_id": "run-current"})
        self.assertEqual(replies[1]["result"], {"rows": [1, 2]})
        args = popen.call_args.args[0]
        for flag in ("--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
                     "--security-opt=no-new-privileges:true", "--memory=512m",
                     "--cpus=1", "--pids-limit=64"):
            self.assertIn(flag, args)
        self.assertEqual(args[args.index("--user") + 1], "65534:65534")
        self.assertEqual(args[args.index("--tmpfs") + 1],
                         "/tmp:rw,noexec,nosuid,size=64m")
        self.assertNotIn("--volume", args)
        self.assertNotIn("--mount", args)
        self.assertFalse(popen.call_args.kwargs["shell"])
        cleanup.assert_not_called()

    def test_cross_run_access_is_denied_before_callback(self):
        result, calls, _, _, cleanup = self.execute(
            tool(arguments={"run_id": "other-run"}) + done())
        self.assertEqual(result["status"], "denied")
        self.assertEqual(calls, [])
        self.assertIn("Cross-run", result["error"])
        cleanup.assert_called_once()

    def test_unallowlisted_tool_is_denied(self):
        result, calls, _, _, _ = self.execute(tool("execute_shell") + done())
        self.assertEqual(result["status"], "denied")
        self.assertEqual(calls, [])

    def test_call_budget_and_duplicate_ids(self):
        result, calls, _, _, _ = self.execute(
            tool() + done(), sandbox=CodeActSandbox(max_calls=0))
        self.assertEqual(result["status"], "denied")
        self.assertEqual(calls, [])
        result, calls, _, _, _ = self.execute(tool() + tool() + done())
        self.assertEqual(result["status"], "denied")
        self.assertEqual(len(calls), 1)

    def test_output_is_bounded_and_stderr_captured(self):
        result, _, _, _, _ = self.execute(
            b"abcdefghijk\n" + done(), sandbox=CodeActSandbox(output_bytes=8),
            stderr=b"diagnostic\n")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(len(result["output"].encode()), 8)
        self.assertTrue(result["output_truncated"])

    def test_oversized_protocol_line_is_denied(self):
        result, calls, _, _, _ = self.execute(b"x" * (65536 + 1) + b"\n" + done())
        self.assertEqual(result["status"], "denied")
        self.assertEqual(calls, [])

    def test_oversized_result_is_denied(self):
        result, _, _, _, _ = self.execute(
            tool() + done(), callback=lambda *_: {"data": "x" * (1024 * 1024)})
        self.assertEqual(result["status"], "denied")
        self.assertIn("1 MiB", result["error"])

    def test_callback_wait_is_bounded_and_container_removed(self):
        def slow_callback(*_):
            time.sleep(0.15)
            return {}

        started = time.monotonic()
        result, _, _, _, cleanup = self.execute(
            tool() + done(), callback=slow_callback,
            sandbox=CodeActSandbox(timeout_s=0.025))
        self.assertLess(time.monotonic() - started, 0.13)
        self.assertEqual(result["status"], "timeout")
        cleanup.assert_called_once()

    def test_invalid_completion_and_exit_are_errors(self):
        result, _, _, _, _ = self.execute(b"plain output\n")
        self.assertEqual(result["status"], "error")
        result, _, _, _, _ = self.execute(done(), returncode=125)
        self.assertEqual(result["status"], "error")
        result, _, _, _, _ = self.execute(done(code="different source"))
        self.assertEqual(result["status"], "denied")

    def test_tool_exception_cleans_up(self):
        def failing_callback(*_):
            raise RuntimeError("sensitive-tool-value")

        result, _, _, _, cleanup = self.execute(tool(), callback=failing_callback)
        self.assertEqual(result["status"], "error")
        self.assertNotIn("sensitive-tool-value", json.dumps(result))
        cleanup.assert_called_once()

    def test_docker_absent_has_no_fallback(self):
        with patch("sandbox.host.subprocess.Popen", side_effect=FileNotFoundError), \
                patch("sandbox.host.subprocess.run") as cleanup:
            result = CodeActSandbox().execute(
                "raise AssertionError('must never run on host')", "run-current", lambda *_: {})
        self.assertEqual(result["status"], "unavailable")
        self.assertIn("no host fallback", result["error"])
        cleanup.assert_not_called()

    def test_source_size_is_checked_before_starting_docker(self):
        with patch("sandbox.host.subprocess.Popen") as popen:
            with self.assertRaises(ValueError):
                CodeActSandbox().execute("x" * 65537, "run-current", lambda *_: {})
        popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()

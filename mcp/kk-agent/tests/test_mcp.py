import asyncio
from contextlib import asynccontextmanager
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from mcp_server.client import MCPClientService, decode_result
from mcp_server.config import Config
from mcp_server.server import create_server
from mcp_server.service import TOOL_ARGUMENTS


class FakeFastMCP:
    def __init__(self, *args, **kwargs):
        self.tools = {}

    def tool(self):
        def register(function):
            self.tools[function.__name__] = function
            return function
        return register


class FakeService:
    def __init__(self):
        self.calls, self.approvals, self.records = [], [], []
        self.audit = SimpleNamespace(record=lambda *a, **kw: self.records.append((a, kw)))

    def call(self, name, arguments):
        self.calls.append((name, arguments))
        return {"status": "ok", "tool": name}

    def approve(self, identifier, approved):
        self.approvals.append((identifier, approved))
        return {"status": "denied" if not approved else "ok"}


class MCPServerTests(unittest.TestCase):
    def setUp(self):
        self.service = FakeService()
        with patch("mcp_server.server._load_fastmcp", return_value=FakeFastMCP):
            self.server = create_server(self.service, capability="c" * 48)

    def test_public_tools_match_service_and_preserve_arguments(self):
        public = {name for name in self.server.tools if not name.startswith("_app_")}
        self.assertEqual(public, set(TOOL_ARGUMENTS))
        self.server.tools["get_result"]("run-1", "drift", pod="ns/pod", limit=12)
        name, arguments = self.service.calls[-1]
        self.assertEqual(name, "get_result")
        self.assertEqual(arguments["pod"], "ns/pod")
        self.assertEqual(arguments["limit"], 12)
        self.assertLessEqual(set(arguments), TOOL_ARGUMENTS[name])

    def test_get_result_and_find_rows_preserve_typed_options(self):
        for name in ("get_result", "find_rows"):
            self.server.tools[name]("run-1", "sockets", option=["filters"], pid=4042, node="edge")
            self.assertEqual(self.service.calls[-1][1]["option"], ["filters"])
            self.assertEqual(self.service.calls[-1][1]["pid"], 4042)
            self.assertEqual(self.service.calls[-1][1]["node"], "edge")

    def test_fragment_preview_requires_app_capability_and_passes_only_typed_fields(self):
        reader = self.server.tools["_app_process_session_fragments"]
        self.assertEqual(reader("run-1", pid=6189, preview=True), {"status": "denied"})
        self.assertEqual(self.service.calls, [])
        self.assertEqual(reader("run-1", capability="c" * 48, pid=6189, preview=True)["status"], "ok")
        self.assertEqual(self.service.calls, [("process_session_fragments", {"run_id": "run-1", "pid": 6189, "preview": True})])

    def test_role_evidence_requires_the_app_capability(self):
        reader = self.server.tools["_app_process_behavior"]
        owners = [{"node_id": "node-a", "process_key": "42:100"}]
        self.assertEqual(reader("run-1", owners), {"status": "denied"})
        self.assertEqual(self.service.calls, [])
        self.assertEqual(reader("run-1", owners, capability="c" * 48)["status"], "ok")
        self.assertEqual(self.service.calls, [("process_behavior", {"run_id": "run-1", "owners": owners})])

    def test_show_filters_reach_both_public_mcp_tools(self):
        for tool in ("get_result", "find_rows"):
            for view, filters in (("indicators", {"scope": "private", "distinct": True}),
                                  ("processes", {"exec_layer": "overlay_upper"}),
                                  ("activities", {"target_only": True, "exclude_namespace": ["infra", "ops"]}),
                                  ("bindings", {"query": "obj:1", "comm": "worker"})):
                with self.subTest(tool=tool, view=view):
                    self.server.tools[tool]("run-1", view, **filters)
                    args = self.service.calls[-1][1]
                    self.assertEqual({k: args[k] for k in filters}, filters)

    def test_approval_requires_unpublished_capability(self):
        approve = self.server.tools["_app_approve"]
        for capability in ("", "wrong", "d" * 48):
            self.assertEqual(approve("approval-1", True, capability)["status"], "error")
        self.assertEqual(self.service.approvals, [])
        self.assertEqual(approve("approval-1", False, "c" * 48)["status"], "denied")
        self.assertEqual(self.service.approvals, [("approval-1", False)])

    def test_code_audit_never_records_capability(self):
        record = self.server.tools["_app_record_code"]
        self.assertEqual(record("codeact", {"run_id": "run-1"}, {}, code="print(1)")["status"], "error")
        self.assertEqual(record("codeact", {"run_id": "run-1"}, {}, capability="c" * 48, code="print(1)")["status"], "ok")
        self.assertNotIn("c" * 48, repr(self.service.records))

    def test_rejected_answer_is_recorded_without_code(self):
        # 12-01 RS04: a rejected CodeAct final answer has no code; the server
        # used to refuse it and the CLI process exited.
        record = self.server.tools["_app_record_code"]
        self.assertEqual(record("codeact", {"run_id": "run-1", "phase": "final_validation"}, {"reason": "x"},
                                capability="c" * 48, status="rejected")["status"], "ok")
        # Code is still required for a step that ran code.
        self.assertEqual(record("codeact", {"run_id": "run-1"}, {}, capability="c" * 48)["status"], "error")

    def test_server_removes_environment_capability(self):
        with patch.dict(os.environ, {"RR_AGENT_APP_CAPABILITY": "c" * 48}):
            with patch("mcp_server.server._load_fastmcp", return_value=FakeFastMCP):
                server = create_server(self.service)
            self.assertNotIn("RR_AGENT_APP_CAPABILITY", os.environ)
            self.assertEqual(server.tools["_app_approve"]("a", False, "c" * 48)["status"], "denied")


class MCPResultTests(unittest.TestCase):
    def test_structured_and_text_json(self):
        value = {"status": "ok", "cases": []}
        self.assertEqual(decode_result(SimpleNamespace(structuredContent=value, content=[])), value)
        self.assertEqual(decode_result({"content": [{"type": "text", "text": json.dumps(value)}]}), value)
        failed = decode_result({"isError": True, "content": [{"type": "text", "text": "private-key"}]})
        self.assertEqual(failed["status"], "error")
        self.assertNotIn("private-key", json.dumps(failed))
        self.assertEqual(decode_result({"content": [{"type": "text", "text": "not JSON"}]})["status"], "error")


class MCPClientTests(unittest.TestCase):
    def config(self, directory):
        path = Path(directory) / "config.toml"
        path.write_text('[paths]\nrrudrok="unavailable-for-test"\n', encoding="utf-8")
        return Config.load(path)

    def test_fragment_read_uses_the_private_transport(self):
        client = object.__new__(MCPClientService)
        client._capability = "c" * 48
        client._submit = lambda name, arguments: (name, arguments)
        args = {"run_id": "run-a", "process_name": "example", "preview": True}
        self.assertEqual(client.call("process_session_fragments", args),
                         ("_app_process_session_fragments", {**args, "capability": "c" * 48}))
        self.assertEqual(client.call("process_session_fragments", {**args, "raw_body": True})["status"], "error")

    def test_fake_transport_thread_lifecycle_and_private_filter(self):
        events, calls, parameters = [], [], []

        @asynccontextmanager
        async def stdio(params):
            parameters.append(params)
            owner = asyncio.current_task()
            events.append("transport-enter")
            yield (None, None)
            self.assertIs(asyncio.current_task(), owner)
            events.append("transport-exit")

        class Session:
            def __init__(inner, *args):
                pass

            async def __aenter__(inner):
                inner.owner = asyncio.current_task()
                events.append("session-enter")
                return inner

            async def __aexit__(inner, *args):
                self.assertIs(asyncio.current_task(), inner.owner)
                events.append("session-exit")

            async def initialize(inner):
                events.append("initialize")

            async def list_tools(inner):
                names = ["list_dumps", "_app_approve", "_app_record_code"]
                return SimpleNamespace(tools=[{"name": name} for name in names])

            async def call_tool(inner, name, arguments):
                calls.append((name, arguments))
                return {"structuredContent": {"status": "ok"}}

        with tempfile.TemporaryDirectory() as directory:
            with patch("mcp_server.client._load_sdk", return_value=(Session, SimpleNamespace, stdio)):
                with MCPClientService(self.config(directory)) as client:
                    self.assertEqual(client.list_tools(), [{"name": "list_dumps"}])
                    self.assertEqual(client.call("list_dumps")["status"], "ok")
                    self.assertEqual(client.call("_app_approve", {})["status"], "error")
                    self.assertEqual(client.approve("approval-1", False)["status"], "ok")
                    self.assertEqual(calls[-1][0], "_app_approve")
                    self.assertEqual(calls[-1][1]["capability"], parameters[0].env["RR_AGENT_APP_CAPABILITY"])
                    self.assertEqual(parameters[0].args[:2], ["-m", "mcp_server.server"])
                self.assertFalse(client._thread.is_alive())
        self.assertEqual(events[-2:], ["session-exit", "transport-exit"])

    @unittest.skipUnless(importlib.util.find_spec("mcp"), "MCP SDK is not installed")
    def test_real_stdio_approvals_audit_and_close(self):
        with tempfile.TemporaryDirectory() as directory:
            with MCPClientService(self.config(directory)) as client:
                self.assertEqual({tool["name"] for tool in client.list_tools()}, set(TOOL_ARGUMENTS))
                self.assertEqual(client.call("list_dumps"), {"status": "ok", "cases": []})
                case = Path(directory) / "case.json"
                case.write_text(json.dumps({"version": 1, "nodes": [{}]}), encoding="utf-8")
                self.assertEqual(client.call("_app_select_case_file", {"path": str(case)})["status"], "error")
                self.assertEqual(client._submit("_app_select_case_file", {"path": str(case)})["status"], "denied")
                selected = client.select_case_file(case)
                self.assertEqual(selected["status"], "ok")
                self.assertNotEqual(client.select_case_file(case)["case_id"], selected["case_id"])
                self.assertNotIn(str(case), json.dumps(selected))
                result = client.call("cleanup", {"target": "reports", "dry_run": False})
                self.assertEqual(result["status"], "approval_required")
                approval = result["approval"]["id"]
                self.assertEqual(client.approve(approval, False)["status"], "denied")
                self.assertEqual(client.approve(approval, True)["status"], "error")
                client.audit.record("codeact", {"run_id": "run-1"}, {"status": "ok"}, code="print('audit-test')")
                records = client.call("get_audit", {"run_id": "run-1"})["records"]
                self.assertEqual(records[0]["code"], "print('audit-test')")
                self.assertNotIn(client._capability, json.dumps(records))
            self.assertFalse(client._thread.is_alive())


if __name__ == "__main__":
    unittest.main()

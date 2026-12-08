"""Synchronous Service-compatible facade over a persistent local MCP session."""
from __future__ import annotations

import asyncio
import concurrent.futures
import json
import os
from pathlib import Path
import secrets
import sys
import threading
from typing import Any

from .config import Config
from .service import APP_READ_ARGUMENTS, TOOL_ARGUMENTS


def _load_sdk():
    try:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
    except ImportError as exc:
        raise RuntimeError("MCP transport requires the MCP 1.x SDK; install 'mcp>=1.20,<2'") from exc
    return ClientSession, StdioServerParameters, stdio_client


def _field(value: Any, name: str, default=None):
    return value.get(name, default) if isinstance(value, dict) else getattr(value, name, default)


def decode_result(result: Any) -> dict:
    """Accept both SDK structuredContent and legacy JSON TextContent results."""
    if _field(result, "isError", False):
        return {"status": "error", "error": "MCP tool execution failed"}
    structured = _field(result, "structuredContent")
    if isinstance(structured, dict):
        return structured
    for block in _field(result, "content", []) or []:
        if _field(block, "type") != "text":
            continue
        try:
            value = json.loads(_field(block, "text", ""))
        except (TypeError, ValueError):
            continue
        if isinstance(value, dict):
            return value
    return {"status": "error", "error": "MCP server returned no JSON object"}


class _RemoteAudit:
    def __init__(self, client):
        self._client = client

    def record(self, tool: str, arguments: dict, result, *, status="ok", code=None):
        if tool != "codeact":
            raise ValueError("Only generated code records use the app audit channel")
        response = self._client._trusted_call("_app_record_code", {"tool": tool, "arguments": arguments, "result": result, "status": status, "code": code})
        if response.get("status") != "ok":
            raise RuntimeError("Unable to store generated code audit")

    def save_turn(self, run_id, question, answer, evidence_ids):
        response = self._client._trusted_call("_app_record_turn", {"run_id": run_id, "question": question,
                                                                   "answer": answer or "", "evidence_ids": list(evidence_ids or ())})
        if response.get("status") != "ok":
            raise RuntimeError("Unable to store the question record")


class MCPClientService:
    """Own one child server and preserve pending approvals across calls.

    An owner coroutine enters and exits both SDK contexts in the same task;
    this matters because the stdio transport uses AnyIO cancel scopes.
    """

    def __init__(self, config: Config, *, startup_timeout: float = 20):
        self.config = config
        self._sdk = _load_sdk()
        self._capability = secrets.token_urlsafe(48)
        self._ready = threading.Event()
        self._closed = False
        self._startup_error = None
        self._loop = None
        self._queue = None
        self._task = None
        self._tools: list[dict] = []
        self._timeout = config.limits.query_timeout_s + 30
        self.audit = _RemoteAudit(self)
        self._thread = threading.Thread(target=self._thread_main, name="rr-agent-mcp", daemon=True)
        self._thread.start()
        if not self._ready.wait(startup_timeout):
            self.close()
            raise RuntimeError("Local MCP server initialization timed out")
        if self._startup_error:
            self.close()
            raise RuntimeError("Unable to initialize the local MCP server") from self._startup_error

    @classmethod
    def from_config(cls, path):
        return cls(Config.load(path))

    def _thread_main(self):
        try:
            asyncio.run(self._run())
        except BaseException as exc:
            if not self._ready.is_set():
                self._startup_error = exc
            self._ready.set()

    async def _run(self):
        self._loop = asyncio.get_running_loop()
        self._task = asyncio.current_task()
        self._queue = asyncio.Queue()
        ClientSession, StdioServerParameters, stdio_client = self._sdk
        env = os.environ.copy()
        env["RR_AGENT_APP_CAPABILITY"] = self._capability
        env["PYTHONUNBUFFERED"] = "1"
        parameters = StdioServerParameters(command=sys.executable, args=["-m", "mcp_server.server", "--config", str(self.config.source)], env=env, cwd=str(Path(__file__).resolve().parents[1]))
        current = None
        try:
            async with stdio_client(parameters) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    listing = await session.list_tools()
                    self._tools = []
                    for tool in _field(listing, "tools", []):
                        if _field(tool, "name") not in TOOL_ARGUMENTS:
                            continue
                        if isinstance(tool, dict):
                            self._tools.append(dict(tool))
                        elif hasattr(tool, "model_dump"):
                            self._tools.append(tool.model_dump(exclude_none=True))
                        else:
                            self._tools.append({"name": tool.name, "description": _field(tool, "description", ""), "inputSchema": _field(tool, "inputSchema", {})})
                    self._ready.set()
                    while True:
                        request = await self._queue.get()
                        if request is None:
                            break
                        name, arguments, current = request
                        if current.cancelled():
                            current = None
                            continue
                        try:
                            result = decode_result(await session.call_tool(name, arguments=arguments))
                            if not current.done():
                                current.set_result(result)
                        except Exception:
                            if not current.done():
                                current.set_result({"status": "error", "error": "Local MCP request failed"})
                        finally:
                            current = None
        finally:
            failure = {"status": "error", "error": "Local MCP transport closed"}
            if current is not None and not current.done():
                current.set_result(failure)
            while not self._queue.empty():
                pending = self._queue.get_nowait()
                if pending is not None and not pending[2].done():
                    pending[2].set_result(failure)

    def _submit(self, name: str, arguments: dict) -> dict:
        if self._closed or not self._thread.is_alive() or self._loop is None or self._queue is None:
            return {"status": "error", "error": "Local MCP transport is closed"}
        future = concurrent.futures.Future()
        try:
            self._loop.call_soon_threadsafe(self._queue.put_nowait, (name, arguments, future))
            return future.result(timeout=self._timeout)
        except (concurrent.futures.TimeoutError, RuntimeError):
            future.cancel()
            return {"status": "error", "error": "Local MCP request timed out or disconnected"}

    def call(self, name: str, arguments: dict | None = None):
        arguments = {} if arguments is None else arguments
        allowed = TOOL_ARGUMENTS.get(name, APP_READ_ARGUMENTS.get(name))
        if allowed is None or not isinstance(arguments, dict) or set(arguments) - allowed:
            return {"status": "error", "error": "Unknown tool or unsupported arguments"}
        if name in APP_READ_ARGUMENTS:
            return self._trusted_call("_app_" + name, arguments)
        return self._submit(name, arguments)

    def _trusted_call(self, name: str, arguments: dict):
        if (name not in {"_app_approve", "_app_record_code", "_app_record_turn", "_app_select_case_file", "_app_select_run_dir"}
                and not (name.startswith("_app_") and name.removeprefix("_app_") in APP_READ_ARGUMENTS)):
            raise ValueError("Unknown app operation")
        return self._submit(name, {**arguments, "capability": self._capability})

    def approve(self, approval_id: str, approved: bool):
        if type(approved) is not bool:
            raise ValueError("Approval must be a human boolean")
        return self._trusted_call("_app_approve", {"approval_id": approval_id, "approved": approved})

    def select_case_file(self, path):
        return self._trusted_call("_app_select_case_file", {"path": str(path)})

    def select_run_dir(self, path):
        return self._trusted_call("_app_select_run_dir", {"path": str(path)})

    def list_tools(self) -> list[dict]:
        return list(self._tools)

    def close(self):
        if self._closed:
            return
        self._closed = True
        if self._loop is not None and self._queue is not None:
            try:
                self._loop.call_soon_threadsafe(self._queue.put_nowait, None)
            except RuntimeError:
                pass
        if threading.current_thread() is not self._thread:
            self._thread.join(timeout=10)
            if self._thread.is_alive() and self._loop is not None and self._task is not None:
                try:
                    self._loop.call_soon_threadsafe(self._task.cancel)
                except RuntimeError:
                    pass
                self._thread.join(timeout=5)
        self._capability = ""

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()

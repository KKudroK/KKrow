"""Local stdio MCP transport for the trusted rr-agent service.

No HTTP listener is created. App-only operations require an unguessable
capability inherited from the launching app, never an LLM approval claim.
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
from typing import Any

from .service import APP_READ_ARGUMENTS, Service, TOOL_ARGUMENTS


def _load_fastmcp():
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError("MCP transport requires the MCP 1.x SDK; install 'mcp>=1.20,<2'") from exc
    return FastMCP


def create_server(service: Service, *, capability: str | None = None):
    FastMCP = _load_fastmcp()
    server = FastMCP("rr-agent", log_level="WARNING", instructions="Use opaque case and run IDs. Analysis, cleanup and external lookups require application approval.")
    # Remove the capability from the process environment so analysis workers
    # spawned later cannot inherit authority over this MCP session.
    expected = os.environ.pop("RR_AGENT_APP_CAPABILITY", "") if capability is None else capability

    def trusted(candidate: str) -> bool:
        return isinstance(expected, str) and len(expected) >= 32 and isinstance(candidate, str) and secrets.compare_digest(expected.encode(), candidate.encode())

    def invoke(name: str, arguments: dict | None = None) -> dict:
        return service.call(name, arguments or {})

    @server.tool()
    def list_dumps() -> dict:
        """List available opaque case names without filesystem paths."""
        return invoke("list_dumps")

    @server.tool()
    def list_runs() -> dict:
        """List analysis runs and their current status."""
        return invoke("list_runs")

    @server.tool()
    def server_status() -> dict:
        """Read local disk, memory and job status."""
        return invoke("server_status")

    @server.tool()
    def check_case(case_id: str) -> dict:
        """Validate a registered case with rrudrok without starting analysis."""
        return invoke("check_case", {"case_id": case_id})

    @server.tool()
    def start_analysis(case_id: str, verify_hashes: bool = False, fresh: bool = False) -> dict:
        """Check inputs and request approval. With fresh=True only an overlapping run is reused."""
        return invoke("start_analysis", {"case_id": case_id, "verify_hashes": verify_hashes, "fresh": fresh})

    @server.tool()
    def get_status(run_id: str) -> dict:
        """Read analysis completion state and a bounded, redacted log tail."""
        return invoke("get_status", {"run_id": run_id})

    @server.tool()
    def list_pods(run_id: str) -> dict:
        """List every pod of a finished run with its UID, state and dump count."""
        return invoke("list_pods", {"run_id": run_id})

    @server.tool()
    def get_result(run_id: str, view: str = "summary", pod: str | None = None, kind: str | None = None,
                   query: str | None = None, section: str | None = None, limit: int = 30, offset: int = 0,
                   pid: int | None = None, node: str | None = None, left: str | None = None, right: str | None = None,
                   namespace: str | None = None, detail: bool = False, option: list[str] | None = None,
                   unit: str | None = None, process_comm: str | None = None, scope: str | None = None,
                   distinct: bool | None = None, target_only: bool | None = None,
                   exclude_namespace: list[str] | str | None = None, comm: str | None = None,
                   budget: int | None = None, value_match: str | None = None,
                   destination_scope: str | None = None, destination_ip: str | None = None,
                   destination_match: str | None = None, destination_counts: bool | None = None,
                   exec_layer: str | None = None) -> dict:
        """Read a bounded kkrow view. Indicator value_match is prefix, contains or eq.
        Indicator scope and conntrack destination_scope accept public, private, link_local, loopback or other.
        Conntrack destination_ip matches the original destination. destination_counts adds a grouped summary.
        On processes, exec_layer matches the executable's backing layer exactly, ignoring case.
        budget (bytes) allows a page of up to 1000 rows in that size."""
        arguments = {key: value for key, value in locals().items() if key in TOOL_ARGUMENTS["get_result"] and value is not None}
        return invoke("get_result", arguments)

    @server.tool()
    def find_rows(run_id: str, view: str, where: dict[str, Any] | None = None, fields: list[str] | None = None,
                  limit: int = 20, pod: str | None = None, kind: str | None = None, query: str | None = None,
                  section: str | None = None, option: list[str] | None = None, pid: int | None = None,
                  node: str | None = None, scope: str | None = None, distinct: bool | None = None,
                  target_only: bool | None = None, exclude_namespace: list[str] | str | None = None,
                  comm: str | None = None, offset: int | None = None, budget: int | None = None,
                  value_match: str | None = None, destination_scope: str | None = None,
                  destination_ip: str | None = None, destination_match: str | None = None,
                  exec_layer: str | None = None) -> dict:
        """Search every page with the same show filters as get_result. Check complete before using counts.
        offset skips matches; budget (bytes) is the size of rows handed back."""
        arguments = {key: value for key, value in locals().items() if key in TOOL_ARGUMENTS["find_rows"] and value is not None}
        return invoke("find_rows", arguments)

    @server.tool()
    def get_audit(run_id: str | None = None, limit: int = 100) -> dict:
        """Read redacted tool audit records for a run."""
        return invoke("get_audit", {"run_id": run_id, "limit": limit})

    @server.tool()
    def _app_process_session_fragments(run_id: str, capability: str = "", pid: int | None = None,
                                       process_name: str | None = None, node: str | None = None,
                                       process_key: str | None = None, pod: str | None = None, preview: bool = False) -> dict:
        """Read process-owned memory fragments through the trusted analyst interface."""
        if not trusted(capability):
            return {"status": "denied"}
        arguments = {key: value for key, value in locals().items()
                     if key in APP_READ_ARGUMENTS["process_session_fragments"] and value is not None}
        return invoke("process_session_fragments", arguments)

    @server.tool()
    def _app_process_behavior(run_id: str, owners: list[dict[str, str]], capability: str = "") -> dict:
        """Read evidence belonging to the analyst interface's resolved process owners."""
        if not trusted(capability):
            return {"status": "denied"}
        return invoke("process_behavior", {"run_id": run_id, "owners": owners})

    @server.tool()
    def cleanup(target: str, dry_run: bool = True) -> dict:
        """Preview logs or reports to clean; execution requires app approval."""
        return invoke("cleanup", {"target": target, "dry_run": dry_run})

    @server.tool()
    def extract_iocs(run_id: str) -> dict:
        """Extract observed public indicators locally; sends nothing outside."""
        return invoke("extract_iocs", {"run_id": run_id})

    @server.tool()
    def lookup_iocs(run_id: str, items: list[dict[str, Any]]) -> dict:
        """Request application approval for the exact observed public indicators."""
        return invoke("lookup_iocs", {"run_id": run_id, "items": items})

    @server.tool()
    def get_evidence(run_id: str, evidence_id: str | None = None) -> dict:
        """Read stored redacted evidence and its IDs."""
        return invoke("get_evidence", {"run_id": run_id, "evidence_id": evidence_id})

    @server.tool()
    def build_report(run_id: str, format: str = "pdf", summary_text: str = "") -> dict:
        """Build a local report from verified evidence and cited source excerpts."""
        return invoke("build_report", {"run_id": run_id, "format": format, "summary_text": summary_text})

    @server.tool()
    def list_reports(run_id: str) -> dict:
        """List generated report names and hashes."""
        return invoke("list_reports", {"run_id": run_id})

    @server.tool()
    def _app_select_case_file(path: str, capability: str = "") -> dict:
        if not trusted(capability):
            return {"status": "denied"}
        try:
            return service.select_case_file(path)
        except (OSError, ValueError) as exc:
            return {"status": "error", "error": str(exc)}

    @server.tool()
    def _app_select_run_dir(path: str, capability: str = "") -> dict:
        if not trusted(capability):
            return {"status": "denied"}
        try:
            return service.select_run_dir(path)
        except (OSError, ValueError) as exc:
            return {"status": "error", "error": str(exc)}

    @server.tool()
    def _app_approve(approval_id: str, approved: bool, capability: str = "") -> dict:
        """Private application channel; never expose this operation to a model."""
        if not trusted(capability):
            return {"status": "error", "error": "Application capability required"}
        return service.approve(approval_id, approved)

    @server.tool()
    def _app_record_code(tool: str, arguments: dict[str, Any], result: Any, capability: str = "", status: str = "ok", code: str | None = None) -> dict:
        """Private application code audit channel; never expose to a model."""
        if not trusted(capability):
            return {"status": "error", "error": "Application capability required"}
        # A rejected final answer is recorded without code: no code ran in that
        # step. Before 12-01 this returned an error and the CLI process exited.
        if code is None and status == "rejected":
            code = ""
        if tool != "codeact" or not isinstance(code, str) or len(code.encode("utf-8")) > 1024 * 1024:
            return {"status": "error", "error": "Invalid code audit record"}
        # The capability is deliberately excluded from all audit arguments.
        service.audit.record(tool, arguments, result, status=status, code=code)
        return {"status": "ok"}

    @server.tool()
    def _app_record_turn(run_id: str, question: str, answer: str = "", evidence_ids: list[str] | None = None, capability: str = "") -> dict:
        """Private application channel for the report's question record; never expose to a model."""
        if not trusted(capability):
            return {"status": "error", "error": "Application capability required"}
        if len(question.encode("utf-8")) > 8192 or len(answer.encode("utf-8")) > 65536 or len(evidence_ids or ()) > 200:
            return {"status": "error", "error": "Invalid question record"}
        try:
            service.audit.save_turn(run_id, question, answer, evidence_ids or [])
        except ValueError:
            return {"status": "error", "error": "Invalid question record"}
        return {"status": "ok"}

    return server


def main(argv=None):
    parser = argparse.ArgumentParser(description="rr-agent local stdio MCP server")
    parser.add_argument("--config", default="config.toml")
    args = parser.parse_args(argv)
    try:
        server = create_server(Service.from_config(args.config))
        server.run(transport="stdio")
    except (OSError, ValueError, RuntimeError) as exc:
        # Configuration errors go to stderr; stdout is reserved for MCP.
        print(f"rr-agent MCP: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()

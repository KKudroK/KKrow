#!/usr/bin/env python3
"""Live local integration verification; never captures dumps or starts analysis.

Use the installed project venv. --run selects an EXISTING opaque run ID.
The JSON preserves actual model responses and incomplete/failed outcomes.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.request
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent.graph import InvestigationAgent
from agent.cells.query import parse_plan
from agent.router import OllamaClient, RouteDecision, safe_text
from agent.cells import query_codeact
from mcp_server.client import MCPClientService
from mcp_server.config import Config, confined, identifier
from sandbox import host as sandbox_host


class RecordingModel:
    def __init__(self, config):
        self.client = OllamaClient(config)
        self.calls = []
        self.phase = None

    def chat(self, messages, schema=None):
        started = time.monotonic()
        entry = {"phase": self.phase, "schema": schema, "message_count": len(messages)}
        self.calls.append(entry)
        try:
            # The real Ollama HTTP request is used without replacement responses.
            entry["response"] = self.client.chat(messages, schema)
            return entry["response"]
        except Exception as exc:
            entry["error"] = safe_text(str(exc))
            raise
        finally:
            entry["elapsed_s"] = round(time.monotonic() - started, 3)


class GuardedService:
    """Even an incorrect model route cannot acquire analysis/IOC authority."""
    allowed = frozenset({"server_status", "list_runs", "list_dumps", "get_status",
                         "get_result", "get_evidence", "get_audit", "extract_iocs",
                         "build_report", "list_reports"})

    def __init__(self, client, run_id=None):
        self.client, self.config, self.audit = client, client.config, client.audit
        self.run_id = run_id
        self.calls = []

    def call(self, name, arguments=None):
        args = arguments or {}
        if name not in self.allowed or ("run_id" in args and args["run_id"] != self.run_id):
            self.calls.append({"tool": name, "arguments": args, "blocked": True})
            return {"status": "denied", "error": "Operation excluded from live verification"}
        result = self.client.call(name, args)
        self.calls.append({"tool": name, "arguments": args, "status": result.get("status")})
        return result

    def approve(self, *args, **kwargs):
        raise ValueError("Live verification cannot approve any operation")


def api_get(config, endpoint):
    client = OllamaClient(config)
    with client.opener.open(client.url.removesuffix("/api/chat") + endpoint, timeout=8) as response:
        body = response.read(1024 * 1024 + 1)
    if len(body) > 1024 * 1024:
        raise ValueError("Ollama API inventory exceeded 1 MiB")
    return json.loads(body)


def observed_sandbox(config, run_id, code, relay):
    """Observe a real docker run/inspect; never substitute process/tool results."""
    original_popen = subprocess.Popen
    observed = {}

    def capture(argv, *args, **kwargs):
        process = original_popen(argv, *args, **kwargs)
        if isinstance(argv, list) and argv[:2] == ["docker", "run"]:
            observed["argv"] = argv
            name = argv[argv.index("--name") + 1]
            # Runner is waiting for its stdin request during this observation.
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                try:
                    check = subprocess.run(["docker", "inspect", name], capture_output=True,
                                           text=True, timeout=3, check=False)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    observed["inspection_error"] = type(exc).__name__
                    break
                if check.returncode == 0:
                    item = json.loads(check.stdout)[0]
                    host, container = item["HostConfig"], item["Config"]
                    observed["inspect"] = {
                        "image": container.get("Image"), "user": container.get("User"),
                        **{key: host.get(key) for key in ("NetworkMode", "ReadonlyRootfs", "Privileged",
                           "CapDrop", "SecurityOpt", "Memory", "NanoCpus", "PidsLimit", "Tmpfs", "Binds")},
                        "mount_count": len(item.get("Mounts", [])),
                    }
                    break
                time.sleep(0.1)
        return process

    cfg = config.sandbox
    sandbox = sandbox_host.CodeActSandbox(image=cfg.image, timeout_s=cfg.timeout_s,
                                          max_calls=cfg.max_calls, output_bytes=cfg.output_bytes)
    with patch.object(sandbox_host.subprocess, "Popen", side_effect=capture):
        result = sandbox.execute(code, run_id, relay)
    actual = observed.get("inspect", {})
    secure = (actual.get("image") == cfg.image and actual.get("user") == "65534:65534"
              and actual.get("NetworkMode") == "none" and actual.get("ReadonlyRootfs") is True
              and actual.get("Privileged") is False and "ALL" in (actual.get("CapDrop") or [])
              and any("no-new-privileges" in x for x in (actual.get("SecurityOpt") or []))
              and actual.get("Memory") == 512 * 1024**2 and actual.get("NanoCpus") == 10**9
              and actual.get("PidsLimit") == 64 and not actual.get("Binds")
              and actual.get("mount_count") == 0
              and all(flag in actual.get("Tmpfs", {}).get("/tmp", "") for flag in ("noexec", "nosuid")))
    return {"result": result, "docker_observation": observed, "hardening_verified": secure}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True)
    parser.add_argument("--run", help="Existing opaque run ID; never creates an analysis")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--codeact-iterations", type=int, default=2, choices=range(1, 9))
    args = parser.parse_args()
    os.umask(0o077)
    config = Config.load(args.config)
    if args.run:
        identifier(args.run)
    report = {"started_at": datetime.now(timezone.utc).isoformat(), "run_id": args.run,
              "model": config.model.name, "offline": False,
              "codeact_iteration_budget": args.codeact_iterations, "stages": {},
              "scope": "Local model, MCP stdio, bounded existing-result queries, Docker and local reports only"}
    model = RecordingModel(config.model)
    client = None

    def stage(name, function, check):
        started = time.monotonic()
        model.phase = name
        try:
            value = function()
            entry = {"passed": bool(check(value)), "actual": value}
        except Exception as exc:
            entry = {"passed": False, "error_type": type(exc).__name__, "error": safe_text(str(exc))}
        entry["elapsed_s"] = round(time.monotonic() - started, 3)
        report["stages"][name] = entry
        print(json.dumps({"stage": name, "passed": entry["passed"], "elapsed_s": entry["elapsed_s"]}), flush=True)
        return entry.get("actual")

    try:
        stage("ollama_version", lambda: api_get(config.model, "/api/version"),
              lambda value: isinstance(value.get("version"), str))
        stage("ollama_models", lambda: api_get(config.model, "/api/tags"),
              lambda value: any(row.get("name") == config.model.name for row in value.get("models", [])))
        client = MCPClientService.from_config(args.config)
        guarded = GuardedService(client, args.run)
        guarded.config.sandbox.max_iterations = args.codeact_iterations
        stage("mcp_stdio_tools", client.list_tools,
              lambda value: {"server_status", "get_result", "build_report"} <= {row["name"] for row in value})
        stage("mcp_server_status", lambda: guarded.call("server_status"), lambda value: value.get("status") == "ok")
        stage("mcp_list_runs", lambda: guarded.call("list_runs"), lambda value: value.get("status") == "ok")

        def ask(question):
            agent = InvestigationAgent(guarded, model_client=model)
            if args.run:
                agent.handle("/use " + args.run)
            before = len(model.calls)
            result = agent.handle(question)
            decisions, plans = [], []
            for call in model.calls[before:]:
                properties = (call.get("schema") or {}).get("properties", {})
                try:
                    if properties.get("route"):
                        decisions.append(asdict(RouteDecision.parse(call["response"])))
                    elif properties.get("need"):  # the query cell's tool choice (need + screens)
                        plans.append(parse_plan(call["response"]))
                except (KeyError, ValueError, TypeError):
                    pass
            return {"question": question, "langgraph_active": agent._graph is not None,
                    "decisions": decisions, "plans": plans, "result": result}

        stage("korean_server_question", lambda: ask("현재 서버의 메모리와 디스크 사용 상태를 보여줘."),
              lambda value: value["langgraph_active"] and value["result"].get("status") == "ok"
              and bool(value["decisions"]) and value["decisions"][0]["route"] == "server")

        if not args.run:
            code = "import json,os,sys\nprint(json.dumps({'uid':os.getuid(),'python':sys.version.split()[0]}))"
            stage("docker_infrastructure", lambda: observed_sandbox(config, "infra-probe", code,
                  lambda *_: (_ for _ in ()).throw(ValueError("No result relay in infrastructure mode"))),
                  lambda value: value["hardening_verified"] and value["result"]["status"] == "ok")
            report["run_checks"] = "skipped: --run was not supplied"
        else:
            stage("existing_run_status", lambda: guarded.call("get_status", {"run_id": args.run}),
                  lambda value: value.get("status") == "complete")
            for view in ("summary", "pods"):
                stage("query_" + view, lambda view=view: guarded.call("get_result", {"run_id": args.run, "view": view, "limit": 5}),
                      lambda value: value.get("status") == "ok" and bool(value.get("evidence", {}).get("id")))
            stage("korean_fixed_query", lambda: ask("선택한 분석 결과의 전체 요약(summary)을 보여줘."),
                  lambda value: value["result"].get("status") == "ok" and bool(value["decisions"])
                  and value["decisions"][0]["route"] == "query" and bool(value["plans"])
                  and value["plans"][0]["mode"] == "fixed")

            code = ("import json,os\nsummary=get_result(view='summary',limit=2)\npods=get_result(view='pods',limit=2)\n"
                    "print(json.dumps({'uid':os.getuid(),'run_id':run_id,'summary_status':summary.get('status'),"
                    "'pods_status':pods.get('status'),'evidence_ids':[summary.get('evidence',{}).get('id'),"
                    "pods.get('evidence',{}).get('id')]}))")
            def deterministic_relay():
                value = observed_sandbox(config, args.run, code, guarded.call)
                try:
                    value["parsed_output"] = json.loads(value["result"]["output"].strip())
                except ValueError:
                    value["parsed_output"] = None
                return value
            stage("deterministic_docker_result_relay", deterministic_relay,
                  lambda value: value["hardening_verified"] and value["result"]["status"] == "ok"
                  and len(value["result"]["tool_calls"]) == 2 and bool(value["parsed_output"])
                  and value["parsed_output"]["run_id"] == args.run
                  and value["parsed_output"]["summary_status"] == value["parsed_output"]["pods_status"] == "ok"
                  and all(value["parsed_output"]["evidence_ids"]))

            question = "선택한 분석 결과의 pods와 summary를 조합해 관측된 Pod와 남은 증거 범위를 CodeAct로 조사해줘. 근거 ID를 함께 제시해줘."
            custom = stage("korean_codeact_question", lambda: ask(question),
                           lambda value: value["result"].get("status") == "ok" and bool(value["decisions"])
                           and value["decisions"][0]["route"] == "query" and bool(value["plans"])
                           and value["plans"][0]["mode"] == "codeact")
            if not custom or not any(p["mode"] == "codeact" for p in custom.get("plans", [])):
                # Keep router failure above. Independently exercise the actual
                # model-driven CodeAct cell, explicitly labelled as a direct call.
                def direct_codeact():
                    agent = InvestigationAgent(guarded, model_client=model)
                    agent.handle("/use " + args.run)
                    agent.state["question"] = question
                    return query_codeact.run(agent, RouteDecision("query", "codeact"))
                stage("direct_llm_codeact_cell_after_router_miss", direct_codeact,
                      lambda value: value.get("status") == "ok")

            for format_name in ("html", "pdf"):
                def build_and_check(format_name=format_name):
                    value = guarded.call("build_report", {"run_id": args.run, "format": format_name, "summary_text": ""})
                    if value.get("status") != "ok":
                        return {"result": value, "artifact_verified": False}
                    filename = value.get("filename", "")
                    if not filename or Path(filename).name != filename:
                        raise ValueError("Unexpected report filename")
                    target = confined(config.paths.reports, config.paths.reports / filename, must_exist=True)
                    content = target.read_bytes()
                    digest = hashlib.sha256(content).hexdigest()
                    magic = (content.startswith(b"%PDF-") and b"%%EOF" in content[-1024:]) if format_name == "pdf" else b"<!doctype html" in content[:200].lower()
                    return {"result": value, "file_bytes": len(content), "computed_sha256": digest,
                            "artifact_verified": magic and digest == value.get("sha256") and value.get("evidence_count", 0) > 0}
                stage("report_" + format_name, build_and_check, lambda value: value["artifact_verified"])
            stage("list_reports", lambda: guarded.call("list_reports", {"run_id": args.run}),
                  lambda value: value.get("status") == "ok" and len(value.get("reports", [])) >= 2)
            stage("audit", lambda: guarded.call("get_audit", {"run_id": args.run, "limit": 100}),
                  lambda value: value.get("status") == "ok")
        report["tool_calls"] = guarded.calls
    except Exception as exc:
        report["fatal_error"] = {"type": type(exc).__name__, "message": safe_text(str(exc))}
    finally:
        if client is not None:
            client.close()
        report["model_calls"] = model.calls
        report["finished_at"] = datetime.now(timezone.utc).isoformat()
        report["passed"] = bool(report["stages"]) and not report.get("fatal_error") and all(row["passed"] for row in report["stages"].values())
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.output.with_name(args.output.name + ".tmp-" + str(os.getpid()))
        temporary.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.chmod(0o600)
        temporary.replace(args.output)
        print(json.dumps({"output": str(args.output), "passed": report["passed"]}), flush=True)
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())

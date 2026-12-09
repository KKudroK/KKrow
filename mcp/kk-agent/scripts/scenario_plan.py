"""Check staged scenario questions from a supplied model plan to rrudrok argv."""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from agent.cells import query, query_fixed
from mcp_server.rrudrok_cli import RrudrokCLI
from mcp_server.service import Service


ROOT = Path(__file__).resolve().parents[1]
FIXTURE = Path(__file__).with_name("scenario_plan_cases.json")
# The same intents asked in other words (12-03), with the plan the router should
# return. Every expected command must be sent; code may add a screen the
# question names next to the model's own (cells/query.py ground).
REPHRASED = Path(__file__).with_name("scenario_rephrased_cases.json")
CAPABILITIES = ROOT / "tests" / "fixtures" / "rrudrok_capabilities_27204e2.json"
RUN_ID = "offline-scenario"
_GLOBAL_VALUES = {"--out", "--limit", "--offset", "--node", "--pod", "--pid"}
_SKIP_GLOBALS = {"--out", "--limit", "--offset", "--all"}


def _argv_command(argv):
    """Remove pagination/path and move global scope after the view for comparison."""
    if argv[0] != "show":
        raise AssertionError(f"Unexpected command: {argv[0]}")
    index = 1
    scopes = []
    while argv[index].startswith("--"):
        flag = argv[index]
        end = index + (2 if flag in _GLOBAL_VALUES else 1)
        if flag not in _SKIP_GLOBALS:
            scopes.extend(argv[index:end])
        index = end
    return [argv[index], *scopes, *argv[index + 1:]]


def _signature(args):
    """Compare exact flags and operands independently of flag ordering."""
    view, *tokens = args
    options, operands = [], []
    index = 0
    while index < len(tokens):
        item = tokens[index]
        if item.startswith("--"):
            value = tokens[index + 1] if index + 1 < len(tokens) else None
            if value is not None and not value.startswith("--"):
                options.append((item, value))
                index += 2
                continue
            options.append((item, ""))
        else:
            operands.append(item)
        index += 1
    return view, tuple(operands), tuple(sorted(options))


def integrated_capabilities():
    """The recorded v13 catalogue plus the kkrow command contracts used in offline tests."""
    catalog = json.loads(CAPABILITIES.read_text(encoding="utf-8"))
    commands = {row["command"]: row for row in catalog["commands"]}
    for name in ("rrudrok_bindings_integrated.json", "kkrow_indicators_integrated.json"):
        command = json.loads(CAPABILITIES.with_name(name).read_text(encoding="utf-8"))
        commands[command["command"]] = command
    additions = json.loads(CAPABILITIES.with_name("kkrow_wave7_command_filters.json").read_text(encoding="utf-8"))
    for view, flags in additions.items():
        commands[view]["command_filters"].extend(flags)
    commands["processes"]["command_filters"].append("--exec-layer")
    return {**catalog, "commands": list(commands.values())}


class _RecordedCLI(RrudrokCLI):
    def __init__(self, item, capabilities):
        super().__init__()
        self.item = item
        self.fixture_capabilities = capabilities
        self.commands = []

    def run_json(self, argv, **_):
        command = _argv_command(argv)
        view = command[0]
        if view == "capabilities":
            return self.fixture_capabilities
        self.commands.append(command)
        if view == "processes":
            return [{"comm": comm, "host_pid": pid, "node_id": node, "pod_uid": self.item.get("pod"),
                     "process_key": f"proc:{pid}"} for comm, pid, node in self.item.get("processes", ())]
        if view == "code" and self.item.get("code_fixture"):
            if "--view" in command:
                return {"unit": {"unit_id": "unit:a", "name": "main.main", "comm": "compute-worker", "host_pid": 2025},
                        "flow": {"pseudocode_text": "func main.main() {}"}}
            units = [{"unit_id": "unit:a", "name": "main.main", "comm": "compute-worker", "host_pid": 2025},
                     {"unit_id": "unit:b", "name": "main.main", "comm": "telemetry", "host_pid": 2026}]
            return [u for u in units if "--pid" not in command
                    or str(u["host_pid"]) == command[command.index("--pid") + 1]]
        return {} if view == "summary" else []


def _check(item, capabilities, contains=False):
    service = Service.__new__(Service)
    service.config = SimpleNamespace(limits=SimpleNamespace(max_rows=50, result_bytes=12000))
    service.cli = _RecordedCLI(item, capabilities)
    service.roots = []
    service.audit = SimpleNamespace(record=lambda *args, **kw: None, save_evidence=lambda _: None)
    service.get_status = lambda run_id: {"run_id": run_id, "status": "complete"}
    service._run = lambda _: Path("offline-catalog")
    displayed = []

    def call(tool, arguments):
        start = len(service.cli.commands)
        result = service.call(tool, arguments)
        commands = service.cli.commands[start:]
        if tool == "get_result" and commands:
            # Later service queries may only count rows without the filter or
            # enrich owners. They cannot satisfy the expected primary command.
            displayed.append(commands[0])
            displayed.extend(cmd for cmd in commands[1:] if cmd[0] == "code" and "--view" in cmd)
        return result

    question = item["question"]
    pod = item.get("pod")
    agent = SimpleNamespace(state={"run_id": RUN_ID, "question": question, "focus": {"pod": pod}},
                            targets={"pod_named": True} if pod else {}, call=call)
    raw = item.get("plan") or {"need": "show", "screens": [item["model"]]}
    # The pod the question names, as resolve would bind it (its label).
    named = re.search(r"([A-Za-z0-9][A-Za-z0-9.-]*)\s*(?:파드|pod)", question) if pod else None
    plan = query.ground(query.parse_plan(json.dumps(raw), combined="plan" in item), question,
                        pod=named[1] if named else None)
    result = query_fixed.run_screens(agent, plan["screens"])
    commands = service.cli.commands
    actual = Counter(map(_signature, displayed))
    expected = Counter(map(_signature, item["expect"]))
    sent = not (expected - actual) if contains else actual == expected
    return {"passed": sent and result.get("status") == "ok" and not result.get("failed"),
            "status": result.get("status"), "screens": plan["screens"], "expected": item["expect"],
            "commands": commands, "displayed_commands": displayed, "missing": list((expected - actual).elements()),
            "unexpected": list((actual - expected).elements()),
            **({"error": result["error"]} if result.get("error") else {}),
            **({"failed_screens": result["failed"]} if result.get("failed") else {})}


def evaluate(selected="all", only=None, *, rephrased=False):
    """Use a fixed model plan, a real service/wrapper, and a fake read-only CLI response."""
    suites = json.loads((REPHRASED if rephrased else FIXTURE).read_text(encoding="utf-8"))
    capabilities = integrated_capabilities()
    rows = []
    for name, suite in suites.items():
        if selected not in ("all", name):
            continue
        for number, item in enumerate(suite, 1):
            if only and number not in only:
                continue
            inputs = [suite[n - 1] for n in item["repeat"]] if "repeat" in item else [item]
            checks = [_check(sample, capabilities, contains=rephrased) for sample in inputs]
            rows.append({"set": name, "n": number, "point": item.get("point", f"#{item.get('rephrases')}"),
                         "question": item["question"],
                         "passed": all(row["passed"] for row in checks), "checks": checks,
                         **({"note": item["note"]} if "note" in item else {})})
    return {"mode": "offline_plan", "passed": sum(row["passed"] for row in rows), "total": len(rows), "rows": rows}

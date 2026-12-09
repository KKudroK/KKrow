"""Schema v13 compatibility between kkrow and rr-agent.

The fixture is the trimmed `show capabilities --json` output from revision
27204e2. Set KKROW_BIN to validate the same contract against the actual binary
without a database. LiveTests also runs queries when KKROW_SEED_OUT is set."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agent import manual
from agent.cells import query_fixed
from agent.cells.query import function_name, ground
from agent.router import RouteDecision
from mcp_server import rrudrok_cli
from mcp_server.config import Config
from mcp_server.rrudrok_cli import CLIError, KkrowCLI, RrudrokCLI
from mcp_server.service import Service
from scripts.scenario_plan import integrated_capabilities

CAPS = json.loads((Path(__file__).parent / "fixtures" / "rrudrok_capabilities_27204e2.json").read_text(encoding="utf-8"))
COMMANDS = {c["command"]: c for c in CAPS["commands"]}


def assert_mapped_views(test, commands):
    for view in sorted(set(manual.VIEWS) | set(rrudrok_cli.COMMANDS)):
        test.assertIn(view, commands)


def assert_mapped_flags(test, command_filters, *, legacy_cli=None):
    for view, bindings in rrudrok_cli.COMMANDS.items():
        flags = {flag for flag in bindings.values() if flag and flag != rrudrok_cli.POSITIONAL}
        flags.update(args[0] for args in rrudrok_cli.OPTIONS.get(view, {}).values())
        if view in rrudrok_cli.PORT_VIEWS:
            flags.add("--port")
        missing = flags.difference(command_filters[view])
        if legacy_cli is not None:
            # Every missing extension must be refused by the live capability guard.
            # The original v13 flags remain mandatory even for old binaries.
            extensions = missing.difference(COMMANDS[view]["command_filters"])
            for flag in extensions:
                with test.subTest(view=view, flag=flag), test.assertRaisesRegex(ValueError, flag):
                    legacy_cli._filter(view, flag)
            missing -= extensions
        test.assertFalse(missing, f"show {view}: missing {sorted(missing)}")
    test.assertIn("--view", command_filters["code"])


def assert_global_filters(test, global_filters):
    # The wrapper currently maps node, pod and PID, but not target-id.
    for view, allowed in rrudrok_cli.GLOBAL_FILTERS.items():
        actual = set(global_filters[view]) & {"node", "pod", "pid"}
        test.assertEqual(set(allowed), actual, view)
    for view in manual.POD_VIEWS:
        test.assertIn("pod", global_filters[view], view)


class ContractTests(unittest.TestCase):
    def test_every_screen_the_model_may_choose_exists(self):
        assert_mapped_views(self, COMMANDS)

    def test_every_flag_rr_agent_passes_exists(self):
        flags = {row["command"]: row["command_filters"] for row in integrated_capabilities()["commands"]}
        assert_mapped_flags(self, flags)

    def test_global_filters_match_capabilities(self):
        global_flags = {view: {flag.lstrip("-") for flag in spec["global_filters"]}
                        for view, spec in COMMANDS.items()}
        assert_global_filters(self, global_flags)
        for view in ("summary", "nodes", "log"):
            self.assertNotIn(view, manual.POD_VIEWS)

    def test_removed_screens_are_gone_from_the_manual(self):
        for old in ("attack", "chains", "requests", "control-sockets", "share-host"):
            self.assertNotIn(old, manual.VIEWS)
            self.assertNotIn(f"- {old}:", manual.VIEW_MANUAL)


class CLITests(unittest.TestCase):
    def args(self, view, **kw):
        cli = RrudrokCLI()
        with patch.object(cli, "run_json", return_value=[]) as run:
            cli.show(Path("out"), view, **kw)
        return run.call_args.args[0]

    def test_profile_is_set_for_every_call(self):
        self.assertIs(KkrowCLI, RrudrokCLI)
        cli = KkrowCLI()
        self.assertEqual(cli.executable, "kkrow")
        with patch("subprocess.run") as run:
            run.return_value.returncode = 0
            with self.assertRaises(CLIError):  # empty stdout is not JSON; the env is what matters
                cli.run_json(["show", "summary"])
        for name in ("KKROW_JSON_PROFILE", "RRUDROK_JSON_PROFILE"):
            self.assertEqual(run.call_args.kwargs["env"][name], "rr-agent")

    def test_show_page_clears_inherited_profiles(self):
        profiles = dict(KKROW_JSON_PROFILE="rr-agent", RRUDROK_JSON_PROFILE="rr-agent")
        with patch.dict(os.environ, profiles), patch("subprocess.run") as run:
            run.return_value.returncode = 0
            with self.assertRaises(CLIError):
                KkrowCLI().show_page(Path("out"), "nodes")
        self.assertTrue(profiles.keys().isdisjoint(run.call_args.kwargs["env"]))

    def test_selectors_become_kkrow_flags(self):
        args = self.args("activities", kind="send", query="pool", pod="ns/p")
        self.assertEqual(args[args.index("--verb") + 1], "send")
        self.assertEqual(args[args.index("--object") + 1], "pool")
        self.assertLess(args.index("--pod"), args.index("activities"))
        self.assertEqual(self.args("find", query="bioset")[-1], "bioset")
        args = self.args("drift", query="/tmp")
        self.assertEqual(args[args.index("--path") + 1], "/tmp")

    def test_pod_is_never_sent_where_kkrow_refuses_it(self):
        with self.assertRaises(ValueError):
            self.args("log", pod="ns/p")
        args = self.args("pod", pod="uid-1", section="net")
        self.assertEqual(args[-1], "uid-1")
        self.assertNotIn("--section", args)
        self.assertNotIn("--pod", args)

    def test_unwrapped_json_without_the_profile(self):
        self.assertEqual(rrudrok_cli.unwrap({"schema": "pods/v1", "items": [{"pod_uid": "u"}], "total": 1}), [{"pod_uid": "u"}])
        self.assertEqual(rrudrok_cli.unwrap({"schema": "summary/v1", "item": {"run_id": "r"}}), {"run_id": "r"})
        self.assertEqual(rrudrok_cli.unwrap([{"pod_uid": "u"}]), [{"pod_uid": "u"}])

    def test_capabilities_replace_the_built_in_filters(self):
        cli = RrudrokCLI()
        with patch.object(cli, "run_json", return_value={"schema_version": 13, "commands": [
                {"command": "log", "global_filters": ["--node", "--pod"], "command_filters": []}]}):
            caps = cli.capabilities()
        cli.use_capabilities(caps)
        self.assertEqual(cli.global_filters["log"], ("node", "pod"))


class FakeCode:
    """`show code` on RS01 (12-02): main.main in four processes."""
    UNITS = [{"unit_id": f"u:{pid}", "name": name, "comm": comm, "host_pid": pid, "dialect": "go",
              "start_addr": "0x4ecda0", "status": "complete", "pod_name": "api-gateway", "pod_namespace": "rs01"}
             for name, comm, pid in (("main.main", "stratum_pool", 2314), ("main.main", "stratum_miner", 3083),
                                     ("main.mainLoop", "stratum_miner", 3083), ("main.run", "irc_bioset", 2748))]

    def __init__(self):
        self.calls = []

    def capabilities(self):
        return {"schema_version": 13, "commands": {c: {"global": tuple(f.lstrip("-") for f in v["global_filters"])}
                                                   for c, v in COMMANDS.items()}}

    def use_capabilities(self, caps):
        pass

    def show(self, path, view, **kw):
        self.calls.append((view, kw))
        rows = self.UNITS
        if kw.get("query"):
            rows = [u for u in rows if kw["query"].lower() in u["name"].lower()]
        if kw.get("pid"):
            rows = [u for u in rows if u["host_pid"] == kw["pid"]]
        return rows

    def code_unit(self, path, unit, **kw):
        self.calls.append(("code_unit", unit, kw))
        row = next(u for u in self.UNITS if u["unit_id"] == unit)
        return {"unit": row, "flow": {"status": "complete", "pseudocode_text": f"func {row['name']}() {{\n}}",
                                      "calls": [], "literals": []}, "outgoing_edges": [], "incoming_edges": []}


class CodeServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "run").mkdir()
        (root / "run" / "analysis.db").write_bytes(b"x")
        (root / "c.toml").write_text('[paths]\ndumps="d"\nruns="runs"\nreports="rep"\nstate="st"\n[runs.r1]\npath="run"\n',
                                     encoding="utf-8")
        self.cli = FakeCode()
        self.service = Service(Config.load(root / "c.toml"), self.cli)

    def tearDown(self):
        self.tmp.cleanup()

    def get(self, **kw):
        result = self.service.call("get_result", {"run_id": "r1", "view": "code", "limit": 10, "offset": 0, **kw})
        self.assertEqual(result["status"], "ok", result)
        return result["evidence"]

    def test_same_name_in_several_processes_lists_them(self):
        env = self.get(query="main.main")
        self.assertEqual(env["digest"]["same_name"], 2)
        self.assertEqual(env["digest"]["total"], 2)  # not main.mainLoop
        self.assertEqual([r["comm"] for r in env["data"]], ["stratum_pool", "stratum_miner"])

    def test_one_function_shows_its_code(self):
        env = self.get(query="main.run")
        self.assertEqual(env["data"]["unit"]["name"], "main.run")
        self.assertEqual(env["data"]["pseudocode"], ["func main.run() {", "}"])
        self.assertEqual(self.cli.calls[-1], ("code_unit", "u:2748", {"view": "pseudocode", "pid": 2748, "pod": None, "node": None}))

    def test_a_process_name_lists_its_functions(self):
        env = self.get(query="irc_bioset")
        self.assertTrue(env["digest"]["process_functions"])
        self.assertEqual([r["name"] for r in env["data"]], ["main.run"])

    def test_a_row_number_opens_that_function(self):
        env = self.get(unit="u:3083", pid=3083)
        self.assertEqual(env["data"]["unit"]["comm"], "stratum_miner")

    def test_a_view_kkrow_lacks_is_refused_in_its_words(self):
        self.service._caps = {"commands": {"summary": {}}}
        result = self.service.call("get_result", {"run_id": "r1", "view": "code", "limit": 10, "offset": 0})
        self.assertEqual(result["status"], "error")
        self.assertIn("unrecognized subcommand 'code'", result["error"])

    def test_the_question_names_the_process(self):
        class Agent:
            def __init__(agent):
                agent.state = {"run_id": "r1", "focus": {}, "question": "stratum_miner의 main.main 코드 보여 줘"}
                agent.targets = {}

            def call(agent, name, args):
                return self.service.call(name, args)
        agent = Agent()
        result = query_fixed.run(agent, RouteDecision("query", view="code", filters={"query": "main.main"}))
        self.assertEqual(result["evidence"]["data"]["unit"]["comm"], "stratum_miner")
        self.assertIn("stratum_miner(pid 3083)", agent.targets["matched"][0])


class GroundCodeTests(unittest.TestCase):
    def test_function_name_from_the_question(self):
        self.assertEqual(function_name("stratum_miner의 main.main을 보여줘"), "main.main")
        self.assertEqual(function_name("net/http.(*Server).Serve 의사코드"), "net/http.(*Server).Serve")
        self.assertIsNone(function_name("ld.so.preload 흔적"))
        plan = {"need": "show", "mode": "fixed", "screens": [{"view": "code"}]}
        grounded = ground(plan, "main.main 코드 보여 줘")
        self.assertEqual(grounded["screens"], [{"view": "code", "query": "main.main"}])

    def test_code_words_pick_the_code_screen(self):
        plan = {"need": "show", "mode": "fixed", "screens": [{"view": "processes"}]}
        # 12-03: the model's screen stays; the screen the question names is added next to it.
        self.assertEqual(ground(plan, "main.main 의사코드 보여 줘")["screens"],
                         [{"view": "processes"}, {"view": "code", "query": "main.main"}])
        overview = {"need": "show", "mode": "fixed", "screens": [{"view": "summary"}]}
        self.assertEqual(ground(overview, "main.main 의사코드 보여 줘")["screens"], [{"view": "code", "query": "main.main"}])

    def test_http_is_not_in_httpd(self):
        plan = {"need": "show", "mode": "fixed", "screens": [{"view": "processes"}]}
        # No kind=http; the process the question names fills the empty search word.
        self.assertEqual(ground(plan, "httpd 프로세스 보여 줘")["screens"], [{"view": "processes", "query": "httpd"}])


CLI_BIN = os.environ.get("KKROW_BIN") or os.environ.get("RRUDROK_BIN")
SEED_OUT = os.environ.get("KKROW_SEED_OUT") or os.environ.get("RRUDROK_SEED_OUT")


@unittest.skipUnless(CLI_BIN, "kkrow binary is required")
class LiveCapabilityTests(unittest.TestCase):
    def test_binary_exposes_the_mapped_show_contract(self):
        cli = KkrowCLI(CLI_BIN)
        catalog = cli.capabilities()
        cli.use_capabilities(catalog)
        self.assertEqual(catalog["schema_version"], 13)
        commands = catalog["commands"]
        assert_mapped_views(self, commands)
        flags = {view: spec["filters"] for view, spec in commands.items()}
        assert_mapped_flags(self, flags, legacy_cli=cli if "--exec-layer" not in flags["processes"] else None)
        assert_global_filters(self, {view: spec["global"] for view, spec in commands.items()})


@unittest.skipUnless(CLI_BIN and SEED_OUT, "kkrow binary and seed database are required")
class LiveTests(unittest.TestCase):
    def test_process_layer_matches_the_installed_binary_and_seed(self):
        cli = KkrowCLI(CLI_BIN)
        cli.use_capabilities(cli.capabilities())
        out = Path(SEED_OUT)
        if "--exec-layer" not in cli.command_filters["processes"]:
            with self.assertRaisesRegex(ValueError, "--exec-layer"):
                cli.show(out, "processes", exec_layer="tmpfs")
            return
        rows = cli.show(out, "processes", all=True)
        for row in rows:
            self.assertIn(row["exec_layer"], (*rrudrok_cli.EXEC_LAYERS, None))
            self.assertIsInstance(row["exec_backing_path"], (str, type(None)))
        layer = next((r["exec_layer"] for r in rows if r["exec_layer"]), "tmpfs")
        filtered = cli.show(out, "processes", all=True, exec_layer=layer.upper())
        self.assertCountEqual([(r["node_id"], r["process_key"], r["exec_layer"]) for r in filtered],
                              [(r["node_id"], r["process_key"], layer) for r in rows if r["exec_layer"] == layer])

    def test_every_rr_agent_command_answers_on_the_seed(self):
        cli = KkrowCLI(CLI_BIN)
        cli.use_capabilities(cli.capabilities())
        out = Path(SEED_OUT)
        for view in manual.VIEWS:
            if view in ("pod", "find"):
                continue
            value = cli.show(out, view, all=True)
            self.assertIsInstance(value, dict if view == "summary" else list, view)

    def test_option_combinations_on_the_seed(self):
        cli = KkrowCLI(CLI_BIN)
        cli.use_capabilities(cli.capabilities())
        out = Path(SEED_OUT)
        for view, kwargs in (
            ("sockets", {"option": ["filters"]}),
            ("sockets", {"query": "3306"}),
            ("secrets", {"option": ["cross_pod", "sightings"]}),
            ("between", {"option": ["cross_node"]}),
            ("files", {"option": ["unlinked", "cached"]}),
            ("bindings", {"option": ["socket"]}),
            ("namespaces", {"option": ["host"], "kind": "net"}),
        ):
            with self.subTest(view=view, selectors=kwargs):
                self.assertIsInstance(cli.show(out, view, all=True, **kwargs), list)


if __name__ == "__main__":
    unittest.main()

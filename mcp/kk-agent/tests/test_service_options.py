import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from mcp_server import rrudrok_cli
from mcp_server.rrudrok_cli import RrudrokCLI


CAPS = json.loads((Path(__file__).parent / "fixtures" / "rrudrok_capabilities_27204e2.json").read_text(encoding="utf-8"))
COMMANDS = {row["command"]: row for row in CAPS["commands"]}
INTEGRATED_COMMANDS = dict(COMMANDS)
for name in ("rrudrok_bindings_integrated.json", "kkrow_indicators_integrated.json"):
    command = json.loads((Path(__file__).parent / "fixtures" / name).read_text(encoding="utf-8"))
    INTEGRATED_COMMANDS[command["command"]] = command


class ScenarioCLIOptions(unittest.TestCase):
    def args(self, view, **selectors):
        cli = RrudrokCLI()
        with patch.object(cli, "run_json", return_value=[]) as run:
            cli.show(Path("out"), view, **selectors)
        return run.call_args.args[0]

    def test_every_allowed_extra_flag_is_declared_upstream(self):
        for view, options in rrudrok_cli.OPTIONS.items():
            for option, (flag, *_) in options.items():
                with self.subTest(view=view, option=option):
                    capability = INTEGRATED_COMMANDS[view]
                    self.assertIn(flag, capability["command_filters"])
                    self.assertIn(flag, self.args(view, option=[option]))
        for view in rrudrok_cli.PORT_VIEWS:
            self.assertIn("--port", COMMANDS[view]["command_filters"])

    def test_numeric_ports_and_ip_fragments_take_different_flags(self):
        for view in ("sockets", "conntrack"):
            self.assertEqual(self.args(view, query="03306")[-2:], ["--port", "3306"])
            self.assertEqual(self.args(view, query="192.0.2.10")[-2:], ["--ip", "192.0.2.10"])
            for query in ("0", "65536", "-1", "３３０６"):
                with self.subTest(view=view, query=query), self.assertRaises(ValueError):
                    self.args(view, query=query)

    def test_known_multi_options_and_fixed_value(self):
        options = self.args("secrets", option=["cross_pod", "sightings"])
        self.assertEqual(options[-2:], ["--cross-pod", "--sightings"])
        self.assertEqual(self.args("bindings", query="object:1", option=["socket"])[-4:],
                         ["--object", "object:1", "--resource-kind", "socket"])
        self.assertEqual(self.args("pods", query="ci-runners")[-2:], ["--namespace", "ci-runners"])
        self.assertEqual(self.args("vmas", query="/tmp/x")[-2:], ["--path", "/tmp/x"])

    def test_rejects_unknown_duplicate_or_over_limit_options(self):
        for options in ("unlinked", ["--save-to"], ["sightings"], ["cached", "cached"],
                        ["cached", "unlinked", "cached"], [{}]):
            with self.subTest(options=options), self.assertRaises(ValueError):
                self.args("files", option=options)

    def test_live_capabilities_never_gain_unlisted_flags(self):
        old = RrudrokCLI()
        old.use_capabilities({"commands": {"bindings": {"filters": COMMANDS["bindings"]["command_filters"]}}})
        with self.assertRaisesRegex(ValueError, "--object-backed"):
            old.show(Path("out"), "bindings", option=["object_backed"])
        cli = RrudrokCLI()
        cli.use_capabilities({"commands": {"sockets": {"global": ("node",), "filters": ("--ip",)}}})
        with patch.object(cli, "run_json") as run:
            with self.assertRaisesRegex(ValueError, "--filters"):
                cli.show(Path("out"), "sockets", option=["filters"])
            with self.assertRaisesRegex(ValueError, "--port"):
                cli.show(Path("out"), "sockets", query="3306")
            run.assert_not_called()

    def test_indicators_with_reputation_uses_only_the_advertised_flag(self):
        cli = RrudrokCLI()
        caps = {"commands": [INTEGRATED_COMMANDS["indicators"]]}
        with patch.object(cli, "run_json", return_value=caps):
            cli.use_capabilities(cli.capabilities())
        with patch.object(cli, "run_json") as run:
            cli.show_page(Path("out"), "indicators", kind="ip", option=["with_reputation"])
            self.assertEqual(run.call_args.args[0][-4:], ["indicators", "--kind", "ip", "--with-reputation"])
            self.assertEqual(run.call_args.kwargs, {"profile": False})
            run.reset_mock()
            cli.use_capabilities({"commands": {"indicators": {"filters": COMMANDS["indicators"]["command_filters"]}}})
            with self.assertRaisesRegex(ValueError, "--with-reputation"):
                cli.show(Path("out"), "indicators", option=["with_reputation"])
            run.assert_not_called()

    def test_socket_detail_is_internal_and_exactly_scoped(self):
        cli = RrudrokCLI(timeout_s=30)
        with patch.object(cli, "run_json", return_value={}) as run:
            cli.socket_entity(Path("out"), "0xffff888000000001", node="worker-a")
            self.assertEqual(run.call_args.args[0][-5:],
                             ["--node", "worker-a", "entity", "socket", "0xffff888000000001"])
            self.assertEqual(run.call_args.kwargs["timeout_s"], 2)
            with self.assertRaises(ValueError):
                cli.socket_entity(Path("out"), "worker-a", node="worker-a")
            with self.assertRaises(ValueError):
                cli.show(Path("out"), "entity", query="0xffff888000000001")
            run.assert_called_once()


class ScenarioServiceOptions(unittest.TestCase):
    def service(self, rows):
        from mcp_server.service import Service

        service = Service.__new__(Service)
        service.config = SimpleNamespace(limits=SimpleNamespace(max_rows=50, result_bytes=12000))
        service.cli = Mock()
        service.cli.capabilities.return_value = {"commands": {}}
        service.cli.show.return_value = rows
        service.get_status = Mock(return_value={"status": "complete"})
        service._run = Mock(return_value=Path("out"))
        service.roots = []
        service.audit = Mock()
        return service

    def test_filter_owners_use_only_correlated_entities(self):
        common = {"node_id": "node-a", "filter_kind": "classic", "insn_count": 4}
        uncommon = {"node_id": "node-b", "sock_addr": "0x30", "filter_kind": "classic", "insn_count": 30}
        service = self.service([{**common, "sock_addr": "0x10"}, {**common, "sock_addr": "0x20"}, uncommon])
        service.cli.socket_entity.return_value = {
            "entity_kind": "socket",
            "entity": {"node_id": "node-b", "sock_addr": "0x30", "owners": [
                {"node_id": "node-b", "sock_addr": "0x30", "host_pid": 702, "comm": "pkt-observer",
                 "raw_value": "opaque"},
                {"node_id": "different-node", "sock_addr": "0x30", "host_pid": 999},
            ]},
        }
        result = service.get_result("r1", "sockets", limit=10, option=["filters"])
        rows = result["evidence"]["data"]
        row = next(r for r in rows if r.get("sock_addr") == "0x30")
        self.assertEqual(row["owners"], [{"host_pid": 702, "comm": "pkt-observer"}])
        service.cli.socket_entity.assert_called_once_with(Path("out"), "0x30", node="node-b")
        service.cli.show.assert_called_once()
        self.assertEqual(service.cli.show.call_args.kwargs["option"], ["filters"])

    def test_filter_owners_do_not_widen_pid_scope(self):
        service = self.service([])
        service.get_result("r1", "sockets", limit=10, option=["filters"], pid=123)
        service.cli.socket_entity.assert_not_called()
        self.assertEqual(service.cli.show.call_args.kwargs["pid"], 123)

    def test_host_netns_matches_pods_by_node_and_inode(self):
        namespace = {"node_id": "edge", "ns_kind": "net", "ns_inum": 71, "is_host_init": True}
        pods = [
            {"node_id": node, "netns_inum": inode, "pod_uid": name, "pod_name": name, "pod_namespace": "ingress"}
            for node, inode, name in (("edge", 71, "observed"), ("app", 71, "other-node"), ("edge", 72, "other-inode"))
        ]
        service = self.service([namespace])
        service.cli.show.side_effect = lambda _path, view, **kwargs: pods if view == "pods" else [namespace]
        result = service.get_result("r1", "namespaces", option=["host"], kind="net")
        row = result["evidence"]["data"][0]
        self.assertEqual(row["matching_pods"], ["ingress/observed"])
        self.assertEqual(row["matching_pod_count"], 1)

    def test_find_rows_passing_options(self):
        service = self.service([{"remote_ip": "192.0.2.10", "fd": 10}])
        result = service.find_rows("r1", "sockets", where={"fd": 10}, option=["timewait"])
        self.assertEqual(result["matched"], 1)
        self.assertEqual(service.cli.show.call_args.kwargs["option"], ["timewait"])
        with self.assertRaises(ValueError):
            service.find_rows("r1", "files", option=["--save-to"])

    def test_structured_search_cannot_match_hidden_preview(self):
        service = self.service([{"node_id": "node-a", "content_preview": "opaque-example"}])
        result = service.find_rows("r1", "buffers", where={"content_preview": "opaque-example"})
        self.assertEqual(result["matched"], 0)
        result = service.find_rows("r1", "buffers", fields=["node_id", "content_preview"])
        self.assertEqual(result["evidence"]["data"], [{"node_id": "node-a"}])


if __name__ == "__main__":
    unittest.main()

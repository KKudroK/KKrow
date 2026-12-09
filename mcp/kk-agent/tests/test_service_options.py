import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from mcp_server import rrudrok_cli
from mcp_server.rrudrok_cli import RrudrokCLI
from scripts.scenario_plan import integrated_capabilities


CAPS = json.loads((Path(__file__).parent / "fixtures" / "rrudrok_capabilities_27204e2.json").read_text(encoding="utf-8"))
COMMANDS = {row["command"]: row for row in CAPS["commands"]}
INTEGRATED_COMMANDS = {row["command"]: row for row in integrated_capabilities()["commands"]}


class ScenarioCLIOptions(unittest.TestCase):
    def args(self, view, **selectors):
        cli = RrudrokCLI()
        with patch.object(cli, "run_json", return_value=[]) as run:
            cli.show(Path("out"), view, **selectors)
        return run.call_args.args[0]

    def test_pod_namespace_grouping_maps_to_the_native_opt_in_flag(self):
        args = self.args("pods", node="worker-2", query="tools", kind="active", option=["group_namespace"])
        self.assertEqual(args[args.index("pods"):],
                         ["pods", "--namespace", "tools", "--state", "active", "--group-by-namespace"])
        self.assertEqual(args[args.index("--node") + 1], "worker-2")
        self.assertNotIn("--group-by-namespace", self.args("pods"))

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

    def test_indicator_options_and_named_filters_compose(self):
        options = ["public", "distinct", "with_reputation"]
        expected = ["indicators", "--scope", "public", "--distinct", "--with-reputation"]
        args = self.args("indicators", option=options, scope="public", distinct=True)
        self.assertEqual(args[args.index("indicators"):], expected)
        for scope in ("public", "private", "link_local", "loopback", "other"):
            with self.subTest(scope=scope):
                self.assertEqual(self.args("indicators", scope=scope, distinct=True)[-4:],
                                 ["indicators", "--scope", scope, "--distinct"])
        self.assertEqual(self.args("indicators", distinct=False)[-1], "indicators")

    def test_typed_native_predicates_use_the_same_filters_on_later_pages(self):
        for match in ("prefix", "contains", "eq"):
            with self.subTest(match=match):
                args = self.args("indicators", kind="ip", query="74.", value_match=match, scope="public", offset=10)
                self.assertEqual(args[args.index("indicators"):],
                                 ["indicators", "--value", "74.", "--kind", "ip",
                                  "--value-match", match, "--scope", "public"])
                self.assertEqual(args[args.index("--offset") + 1], "10")
        self.assertEqual(self.args("conntrack", destination_scope="public")[-3:],
                         ["conntrack", "--destination-scope", "public"])

    def test_conntrack_destination_predicates_do_not_use_the_general_ip_selector(self):
        argv = self.args("conntrack", query="123.0.2.1", destination_scope="public",
                         destination_ip="45.", destination_match="prefix", destination_counts=True, offset=10)
        self.assertEqual(argv[argv.index("conntrack"):], [
            "conntrack", "--ip", "123.0.2.1", "--destination-scope", "public", "--destination-ip", "45.",
            "--destination-match", "prefix", "--destination-counts",
        ])
        self.assertEqual(argv[argv.index("--offset") + 1], "10")
        with self.assertRaisesRegex(ValueError, "requires a destination_ip"):
            self.args("conntrack", destination_match="prefix")

    def test_target_only_and_multiple_exclusions_compose_on_each_view(self):
        for view in ("timeline", "activities", "processes", "files"):
            for targets in ({"option": ["target_only"]}, {"target_only": True}):
                with self.subTest(view=view, targets=targets):
                    args = self.args(view, **targets, exclude_namespace=["kube-system", "monitoring"])
                    self.assertEqual(args[args.index(view):], [view, "--target-only", "--exclude-namespace",
                                                               "kube-system", "--exclude-namespace", "monitoring"])
            self.assertEqual(self.args(view, exclude_namespace="monitoring")[-3:], [view, "--exclude-namespace", "monitoring"])

    def test_bindings_comm_and_object_id_are_independent(self):
        self.assertEqual(self.args("bindings", query="obj:42", comm="worker")[-5:],
                         ["bindings", "--object", "obj:42", "--comm", "worker"])

    def test_process_layer_is_an_exact_case_insensitive_selector(self):
        for layer in ("overlay_lower", "OVERLAY_UPPER", "TmPfS", "memfd", "volume", "unlinked", "unknown"):
            with self.subTest(layer=layer):
                args = self.args("processes", kind="live", query="worker", exec_layer=layer, offset=5)
                self.assertEqual(args[args.index("processes"):],
                                 ["processes", "--comm", "worker", "--lifecycle", "live", "--exec-layer", layer])
        self.assertNotIn("--exec-layer", self.args("processes", exec_layer=None))
        for value in ("upper", "tmpfs ", "", 3, ["volume"]):
            with self.subTest(layer=value), self.assertRaisesRegex(ValueError, "exec_layer"):
                self.args("processes", exec_layer=value)
        with self.assertRaisesRegex(ValueError, "exec_layer"):
            self.args("drift", exec_layer="tmpfs")

    def test_named_filters_reject_wrong_views_types_and_conflicts(self):
        cases = [("sockets", {"scope": "public"}), ("files", {"comm": "worker"}), ("bindings", {"target_only": True}),
                 ("pods", {"exclude_namespace": "app"}), ("indicators", {"scope": "invalid"}),
                 ("indicators", {"value_match": "prefix"}),
                 ("indicators", {"destination_scope": "public"}),
                 ("indicators", {"distinct": "true"}), ("files", {"exclude_namespace": ["system", "--all"]}),
                 ("indicators", {"option": ["public"], "scope": "private"}),
                 ("indicators", {"option": ["distinct"], "distinct": False})]
        for view, filters in cases:
            with self.subTest(view=view, filters=filters), self.assertRaises(ValueError):
                self.args(view, **filters)

    def test_old_capabilities_reject_new_flags_before_running_show(self):
        cli = RrudrokCLI()
        for view, filters, flag in (("indicators", {"scope": "public"}, "--scope"),
                                    ("indicators", {"distinct": True}, "--distinct"),
                                    ("indicators", {"query": "74.", "value_match": "prefix"}, "--value-match"),
                                    ("conntrack", {"destination_scope": "public"}, "--destination-scope"),
                                    ("timeline", {"option": ["target_only"]}, "--target-only"),
                                    ("files", {"exclude_namespace": "app"}, "--exclude-namespace"),
                                    ("processes", {"exec_layer": "volume"}, "--exec-layer"),
                                    ("bindings", {"comm": "worker"}, "--comm")):
            cli.use_capabilities({"commands": {view: {"filters": COMMANDS[view]["command_filters"]}}})
            with self.subTest(view=view, flag=flag), patch.object(cli, "run_json") as run:
                with self.assertRaisesRegex(ValueError, flag):
                    cli.show_page(Path("out"), view, **filters)
                run.assert_not_called()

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

    def test_pod_namespace_groups_keep_native_total_and_scope_from_one_page(self):
        from agent.screens import pod_counts_lead, render_screen

        class GroupedCLI:
            def show_page(self, path, view, **selectors):
                return native_page(path, view, **selectors)

        rows = [{"namespace": "tools", "observations": 7}]
        native_page = Mock(return_value={"schema": "pod_namespaces/v1", "items": rows,
                                         "total": 12, "offset": 2, "has_more": True})
        service = self.service([])
        service.cli = GroupedCLI()
        result = service.get_result("r1", "pods", node="worker-2", option=["group_namespace"], limit=1, offset=2)
        native_page.assert_called_once_with(Path("out"), "pods", node="worker-2", option=["group_namespace"], limit=1, offset=2)
        evidence = result["evidence"]
        self.assertEqual(evidence["data"], rows)
        self.assertEqual(evidence["digest"]["total"], 12)
        self.assertTrue(evidence["digest"]["known_total"])
        self.assertEqual(pod_counts_lead(result), "파드에서 관측된 Kubernetes 네임스페이스 12개")
        text, shown = render_screen(evidence, start=3)
        self.assertEqual(shown, 1)
        self.assertIn("Kubernetes 네임스페이스 목록 (node=worker-2)", text)
        self.assertIn("3. tools · 파드 관측 7건", text)
        self.assertIn("전체 12개 중 1개 표시", text)
        self.assertNotIn("고유 파드", text)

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

    def test_find_rows_projects_observed_indicator_and_attribution_fields(self):
        for view, row, filters in (
                ("indicators", {"ip_scope": "public", "occurrence_count": 5, "source_tables": ["sockets", "sessions"]},
                 {"scope": "public", "distinct": True}),
                ("processes", {"exec_layer": "volume", "exec_backing_path": "/mnt/data/check"},
                 {"exec_layer": "volume"}),
                ("sockets", {"attributed_pod_uid": "pod-a", "attribution_basis": "timewait_netns"},
                 {"option": ["timewait"]})):
            service = self.service([row])
            args = {"run_id": "r1", "view": view, "fields": list(row), **filters}
            result = service.call("find_rows", args)
            with self.subTest(view=view):
                self.assertEqual(result["evidence"]["data"], [row])
                for key, value in filters.items():
                    self.assertEqual(service.cli.show.call_args.kwargs[key], value)
                    self.assertEqual(result["evidence"]["selector"][key], value)

    def test_offset_budget_and_the_fields_a_screen_has(self):
        rows = [{"indicator_kind": "ip", "indicator_value": f"10.0.0.{n}", "ip_scope": "private"} for n in range(200)]
        service = self.service(rows)
        page = service.find_rows("r1", "indicators", limit=100000, offset=150, budget=200000)
        self.assertEqual(page["matched"], 200)
        self.assertEqual([r["indicator_value"] for r in page["evidence"]["data"]][:2], ["10.0.0.150", "10.0.0.151"])
        self.assertEqual(len(page["evidence"]["data"]), 50)  # no 50-row cap: these are simply the last 50
        whole = service.find_rows("r1", "indicators", limit=100000, budget=200000)
        self.assertEqual(len(whole["evidence"]["data"]), 200)
        for bad in ({"offset": -1}, {"budget": 10}, {"limit": 0}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                service.find_rows("r1", "indicators", **bad)
        with self.assertRaises(ValueError) as unknown:
            service.find_rows("r1", "indicators", where={"risk": "high"})
        self.assertIn("indicator_value", str(unknown.exception))  # the error names the fields that exist

    def test_structured_search_cannot_match_hidden_preview(self):
        service = self.service([{"node_id": "node-a", "content_preview": "opaque-example"}])
        result = service.find_rows("r1", "buffers", where={"content_preview": "opaque-example"})
        self.assertEqual(result["matched"], 0)
        result = service.find_rows("r1", "buffers", fields=["node_id", "content_preview"])
        self.assertEqual(result["evidence"]["data"], [{"node_id": "node-a"}])


if __name__ == "__main__":
    unittest.main()

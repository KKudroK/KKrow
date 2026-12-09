"""Analyzer command screens end to end: fake rrudrok JSON → service → screen text and memo.

The fake rows follow rrudrok's JSON field names (PodView, DriftFileView,
SummaryView, PodCaseView in KKudroK/rrudrok crates/rrudrok-storage). The
numbers are the 11-29 EC2 run's (27 pods, one target with 3 Pod dumps, 16
drift artifacts, no memfd), where the old path answered "30 pods, all dead".
"""
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agent import memo, screens
from agent.cells.analyze import read_coverage
from agent.presentation import render_result
from mcp_server.config import Config
from mcp_server.service import Service


def pod(name, state, uid, dumps=0, live=0, ns="attack-lab"):
    return {"node_name": "worker-1", "pod_uid": uid, "pod_name": name, "pod_namespace": ns if name else None,
            "pod_ip": None, "state": state, "sandbox_status": None, "pause_pid": None, "netns_inum": None,
            "mntns_inum": None, "live_proc_count": live, "dead_slab_count": 1, "target_dump_count": dumps,
            "death_cause": None, "confidence": "MEDIUM", "basis": {"sources": ["slab"] * 40}}


PODS = ([pod("t1190-helper", "dead", "uid-helper-old"), pod("t1190-victim", "dead", "uid-victim-old")]
        + [pod(f"job-{n}", "dead", f"uid-job-{n}", ns="kube-system") for n in range(20)]
        + [pod(None, "dead", f"uid-unnamed-{n}") for n in range(3)]
        + [pod("t1190-helper", "active", "uid-helper", live=1), pod("t1190-victim", "target", "uid-victim", dumps=3, live=2)])
DRIFT = ([{"drift_id": f"drift:{n}", "node_name": "worker-1", "pod_uid": "uid-victim", "pod_name": "t1190-victim",
           "pod_namespace": "attack-lab", "container_id": None, "host_pid": 1000 + n, "comm": "sh",
           "drift_kind": "identity_mismatch", "backing_source": "vma", "path": f"/tmp/x{n}", "file_id": None,
           "inode_address": None, "unlinked": False, "is_executable": True, "elf_classification": None,
           "size_bytes": 10, "recovered_bytes": 10, "sha256": None, "reconstructed_unit_count": 0,
           "preview_text": "SECRET-PREVIEW", "basis": None} for n in range(10)]
         + [{"drift_id": f"drift:u{n}", "node_name": "worker-1", "pod_uid": None, "pod_name": None, "pod_namespace": None,
             "host_pid": None, "comm": None, "drift_kind": "unlinked_artifact", "backing_source": "dcache",
             "path": f"/var/tmp/y{n}", "unlinked": True, "is_executable": False, "preview_text": None} for n in range(6)])
# RunSummaryView under RRUDROK_JSON_PROFILE=rr-agent (rrudrok 27204e2, Schema v13).
SUMMARY = {"run_id": "r", "schema_version": 13, "tool_version": "1.0.1", "mode": "cluster", "overall_status": "complete",
           "view_state": "complete", "total_nodes": 1, "total_pods": 30, "unique_pods": 27, "pod_observations": 30,
           "total_processes": 171, "total_activities": 90,
           "counts": {"nodes": 1, "pods": 27, "pod_observations": 30, "inputs": 4, "processes": 171, "sockets": 344,
                      "peer_relations": 5, "sessions": 13, "secrets": 71, "drift_files": 16, "host_accesses": 40,
                      "indicators": 9, "activities": 90, "code_units": 1546, "goroutines": 40, "runtime_objects": 3867,
                      "carved_artifacts": 0, "data_buffers": 3, "conntrack": 12},
           "diagnostic_counts": {"info": 0, "warning": 2, "error": 0},
           "nodes": [{"node_name": "worker-1", "kernel_release": "6.8.0", "capture_policy": "kernel-focused",
                      "pod_count": 27, "process_count": 171, "capture_started_at": None, "capture_ended_at": None}],
           "summary_json": {"activities": 90}}
# PodCaseView: the whole dossier (rrudrok 27204e2 has no `pod --section`).
DOSSIER = {"pod": PODS[-1],
           "processes": [{"host_pid": 4000 + n, "ppid": 1, "comm": "python3", "lifecycle": "live",
                          "exe_path": "/usr/bin/python3", "argv": ["python3", "-c", "x" * 200], "environ": [],
                          "spoofed_comm": n == 3, "pod_uid": "uid-victim", "pod_name": "t1190-victim",
                          "pod_namespace": "attack-lab"} for n in range(30)],
           "peer_relations": [{"relation_id": f"rel:{n}", "relation_kind": "direct_tcp_5tuple", "src_pod_uid": "uid-victim",
                               "src_pod_name": "t1190-victim", "src_pod_namespace": "attack-lab",
                               "dst_pod_uid": "uid-helper", "dst_pod_name": "t1190-helper", "dst_pod_namespace": "attack-lab",
                               "dst_endpoint": "10.0.0.5:8080", "protocol": "tcp", "basis": {"why": "y" * 300}} for n in range(40)],
           "sockets": [{"node_id": "worker-1", "sock_addr": f"0x{n}", "protocol": "TCP", "state": "ESTABLISHED",
                        "src_ip": "10.0.0.9", "src_port": 40000 + n, "dst_ip": "10.0.0.5", "dst_port": 8080,
                        "owners": [{"host_pid": 4000, "comm": "python3"}]} for n in range(20)],
           "sessions": [], "secrets": [], "drift_files": DRIFT[:10], "host_accesses": [], "activities": [],
           "replica_differences": []}


class RrudrokJSON:
    """Answers like `rrudrok --json show ... --all`; records the arguments."""
    def __init__(self):
        self.calls = []
        self.pods = PODS
        self.indicators = []

    def show(self, path, view, **kwargs):
        self.calls.append((view, kwargs))
        if view == "pods":
            rows = self.pods
        elif view == "drift":
            rows = [r for r in DRIFT if not kwargs.get("kind") or r["drift_kind"] == kwargs["kind"]]
        elif view == "indicators":
            rows = self.indicators
        elif view == "summary":
            return SUMMARY
        elif view == "pod":
            return DOSSIER
        else:
            rows = []
        if kwargs.get("all"):
            return rows
        return rows[kwargs.get("offset", 0):kwargs.get("offset", 0) + kwargs.get("limit", 50)]


class ScreenTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "run").mkdir()
        (root / "run" / "analysis.db").write_bytes(b"x")
        config = root / "config.toml"
        config.write_text('[paths]\ndumps="d"\nruns="runs"\nreports="rep"\nstate="st"\n[runs.r1]\npath="run"\n', encoding="utf-8")
        self.cli = RrudrokJSON()
        self.service = Service(Config.load(config), self.cli)

    def tearDown(self):
        self.tmp.cleanup()

    def get(self, view, **selectors):
        args = {"run_id": "r1", "view": view, "limit": 30, "offset": 0}
        args.update(selectors)
        result = self.service.call("get_result", args)
        self.assertEqual(result["status"], "ok", result)
        return result

    def test_drift_pages_rank_and_count_new_and_legacy_kinds(self):
        kinds = ("memfd_fileless", "overlay_upper_artifact", "tmpfs_artifact", "volume_artifact",
                 "encrypted_artifact", "writable_container_artifact", "host_persistence_config")
        rows = [{"drift_kind": kind} for kind in reversed(kinds)]
        for view, raw, selectors in (("drift", rows, {}), ("pod", {"drift_files": rows}, {"pod": "u", "section": "drift"})):
            with self.subTest(view=view), patch.object(self.cli, "show", return_value=raw):
                result = self.get(view, **selectors)
                env = result["evidence"]
                data = env["data"] if view == "drift" else env["data"]["drift_files"]
                counts = env["digest"]["groups"]["drift_kind"] if view == "drift" else env["digest"]["drift_files_kinds"]
                self.assertEqual([row["drift_kind"] for row in data], list(kinds))
                self.assertEqual(counts, dict.fromkeys(kinds, 1))
                for kind in kinds:
                    self.assertIn(kind, render_result(result))

    def test_process_layers_and_paths_in_lists_and_pod_details(self):
        rows = [{"host_pid": 1, "comm": "init", "exec_layer": "overlay_lower"},
                {"pod_name": "worker-pod", "process": {"host_pid": 2, "ppid": 1, "comm": "worker",
                                                       "exec_layer": "tmpfs", "exec_backing_path": "/dev/shm/worker"}},
                {"host_pid": 3, "exec_layer": None, "exec_backing_path": None},
                {"host_pid": 4}, {"host_pid": 5, "exec_layer": "unknown"}]
        for view, raw, selectors in (("processes", rows, {}), ("pod", {"processes": rows}, {"pod": "u", "section": "tree"})):
            with self.subTest(view=view), patch.object(self.cli, "show", return_value=raw):
                result = self.get(view, **selectors)
                digest = result["evidence"]["digest"]
                counts = digest["groups"]["exec_layer"] if view == "processes" else digest["exec_layers"]
                self.assertEqual(counts, {"overlay_lower": 1, "tmpfs": 1, "unknown": 1})
                if view == "processes":
                    self.assertEqual(digest["by_pod"]["worker-pod"], 1)
                text = render_result(result)
                self.assertIn("실행 파일 출처 tmpfs", text)
                self.assertIn("근거 경로 /dev/shm/worker", text)
                self.assertNotIn("근거 경로 None", text)
        with patch.object(self.cli, "show", return_value=rows[1:2]):
            self.assertIn("exec_layer=tmpfs", render_result(self.get("processes", exec_layer="tmpfs")))
        with patch.object(self.cli, "show", return_value=rows[2:4]):
            self.assertNotIn("실행 파일 출처", render_result(self.get("processes")))

    def test_pods_are_counted_whole_and_listed_important_first(self):
        result = self.get("pods")
        self.assertTrue(self.cli.calls[-1][1]["all"])
        digest = result["evidence"]["digest"]
        self.assertEqual(digest["total"], 27)
        self.assertEqual(digest["pod_counts"], {"observations": 27, "unique_uids": 27, "active_uids": 2, "target_uids": 1})
        self.assertEqual(digest["groups"]["state"], {"dead": 25, "active": 1, "target": 1})
        self.assertEqual(digest["same_name"], {"attack-lab/t1190-helper": 2, "attack-lab/t1190-victim": 2})
        text = render_result(result)
        self.assertIn("파드 관측 27건 · 고유 파드 27개 · 활성 고유 파드 2개 · 덤프 대상 고유 파드 1개", text)
        self.assertIn("관측 상태: dead 25 · active 1 · target 1", text)
        self.assertIn("이름 없는 파드 관측 3건", text)
        self.assertIn("1. attack-lab/t1190-victim · target · Pod 덤프 3 · 살아 있는 프로세스 2", text)
        self.assertIn("2. attack-lab/t1190-helper · active", text)
        self.assertIn("전체 27건 중 10건 표시", text)
        self.assertNotIn("모두 dead", text)
        items = memo.screen_items(result)
        self.assertEqual(len(items), 10)
        self.assertEqual(items[0]["target"]["pod_uid"], "uid-victim")
        self.assertEqual(items[1]["label"], "attack-lab/t1190-helper")
        self.assertEqual(items[1]["target"]["pod_uid"], "uid-helper")

    def test_pod_uid_counts_deduplicate_observations_across_nodes(self):
        self.cli.pods = [
            dict(pod("a", "active", "a"), node_name="node-a"),
            dict(pod("a", "target", "a", dumps=2, live=1), node_name="node-b"),
            dict(pod("b", "dead", "b"), node_name="node-a"),
            dict(pod("unknown", "active", ""), node_name="node-a"),
        ]
        result = self.get("pods", limit=1)
        self.assertEqual(result["evidence"]["digest"]["pod_counts"],
                         {"observations": 4, "unique_uids": 2, "active_uids": 1, "target_uids": 1})
        self.assertIn("파드 관측 4건 · 고유 파드 2개", screens.pod_counts_lead(result))

    def test_conntrack_destination_counts_describe_more_than_the_displayed_page(self):
        counts = {"unique_total": 2, "complete": True, "buckets": [
            {"destination_ip": "192.0.2.5", "count": 3}, {"destination_ip": "192.0.2.8", "count": 1},
        ]}
        native = {"items": [{"orig_dst_ip": "192.0.2.5", "protocol": "TCP"}], "total": 4, "offset": 0, "has_more": True,
                  "destination_counts": counts}
        with patch.object(self.service, "_native_page", return_value=native) as read:
            result = self.get("conntrack", limit=1, destination_ip="192.0.2.", destination_match="prefix",
                              destination_counts=True)
        read.assert_called_once()
        table = result["evidence"]["digest"]
        self.assertEqual(table["destination_counts"], counts)
        self.assertEqual(table["shown"], 1)
        text = render_result(result)
        self.assertIn("목적지 IP 2개 · 연결 흔적 4건", text)
        self.assertIn("destination_ip=192.0.2.", text)
        self.assertLess(text.index("· 192.0.2.5 3건"), text.index("· 192.0.2.8 1건"))
        self.assertLess(text.index("· 192.0.2.8 1건"), text.index("1. "))

    def test_conntrack_destination_counts_reject_inconsistent_or_unrequested_summaries(self):
        native = {"items": [{"orig_dst_ip": "192.0.2.5"}], "total": 4, "offset": 0, "has_more": True,
                  "destination_counts": {"unique_total": 1, "complete": True,
                                         "buckets": [{"destination_ip": "192.0.2.5", "count": 1}]}}
        with patch.object(self.service, "_native_page", return_value=native):
            requested = self.get("conntrack", limit=1, destination_counts=True)
            ordinary = self.get("conntrack", limit=1)
        for result in (requested, ordinary):
            self.assertNotIn("destination_counts", result["evidence"]["digest"])
            self.assertNotIn("목적지 IP 1개", render_result(result))
        self.assertIn("목적지 IP 개수는 확인하지 못했습니다", render_result(requested))
        self.assertNotIn("목적지 IP 개수는 확인하지 못했습니다", render_result(ordinary))

    def test_conntrack_keeps_total_when_individual_ip_buckets_are_clipped(self):
        buckets = [{"destination_ip": f"2001:db8::{i:x}", "count": 1} for i in range(1, 13)]
        native = {"items": [{"orig_dst_ip": "2001:db8::1"}], "total": 12, "offset": 0, "has_more": True,
                  "destination_counts": {"unique_total": 12, "complete": True, "buckets": buckets}}
        with patch.object(self.service, "_native_page", return_value=native):
            result = self.get("conntrack", limit=1, destination_counts=True)
        summary = result["evidence"]["digest"]["destination_counts"]
        self.assertEqual(summary, {"unique_total": 12, "complete": False, "buckets": buckets[:10]})
        text = render_result(result)
        self.assertIn("목적지 IP 12개 · 연결 흔적 12건", text)
        self.assertIn("목적지 IP 2개의 개별 집계는 생략했습니다", text)

    def test_conntrack_does_not_reaggregate_to_reach_a_later_page(self):
        counts = {"unique_total": 1, "complete": True, "buckets": [{"destination_ip": "192.0.2.5", "count": 4}]}
        first = {"items": [{"orig_dst_ip": "192.0.2.5"}], "total": 4, "offset": 0, "has_more": True,
                 "destination_counts": counts}
        next_page = {**first, "offset": 2}
        next_page.pop("destination_counts")
        with patch.object(self.service, "_native_page", side_effect=[first, next_page]) as read:
            result = self.get("conntrack", limit=1, offset=2, destination_counts=True)
        self.assertEqual([call.args[2] for call in read.call_args_list], [0, 2])
        self.assertIs(read.call_args_list[0].kwargs["destination_counts"], True)
        self.assertNotIn("destination_counts", read.call_args_list[1].kwargs)
        self.assertEqual(result["evidence"]["digest"]["destination_counts"], counts)

    def test_pod_native_aggregates_are_independent_of_the_page_and_optional_for_older_binaries(self):
        page = {"items": PODS[:2], "total": 99, "offset": 0, "has_more": True}
        counts = {"observations": 99, "unique_uids": 43, "active_uids": 33, "target_uids": 7}
        for metadata in (None, {**counts, "unique_uids": 100}, counts):
            native = {**page, **({"pod_counts": metadata} if metadata is not None else {})}
            with self.subTest(metadata=metadata), patch.object(self.service, "_native_page", return_value=native):
                result = self.get("pods", limit=2, query="attack-lab")
                self.assertEqual(result["evidence"]["digest"]["total"], 99)
                lead = screens.pod_counts_lead(result)
                if metadata == counts:
                    self.assertIn("파드 관측 99건 · 고유 파드 43개", lead)
                    self.assertIn("고유 파드 수는 조회 전체 기준", render_result(result))
                else:
                    self.assertEqual(lead, "파드 관측 99건 · 고유 파드 수 미확인")

    def test_list_pods_gives_every_pod_with_its_uid(self):
        pods = self.service.call("list_pods", {"run_id": "r1"})["pods"]
        self.assertEqual(len(pods), 27)
        self.assertEqual(pods[0], {"uid": "uid-victim", "label": "attack-lab/t1190-victim", "state": "target",
                                   "dumps": 3, "live": 2, "node": "worker-1"})

    def test_indicator_reputation_counts_rows_before_paging_and_shows_the_lookup_target(self):
        self.cli.indicators = [
            {"indicator_kind": "url", "indicator_value": "https://example.org/page", "source_table": "sessions",
             "lookup_target": {"kind": "domain", "value": "example.org"},
             "reputation": {"last_analysis_stats": {"malicious": 8, "suspicious": 1, "harmless": 48, "undetected": 36},
                            "last_analysis_date": 1796174759, "fetched_at": 1796378125}},
            {"indicator_kind": "ip", "reputation": {"last_analysis_stats": {"suspicious": 1}}},
            {"indicator_kind": "ip", "reputation": {"last_analysis_stats": {"malicious": 0}}},
            {"indicator_kind": "ip", "reputation": None},
        ]
        text = render_result(self.get("indicators", limit=1))
        self.assertIn("저장된 평판이 있는 지표 3건 · 악성 또는 의심 판정이 있는 지표 2건", text)
        self.assertIn("1. url · https://example.org/page · sessions · target=domain:example.org", text)
        self.assertIn("VirusTotal malicious=8개 suspicious=1개 harmless=48개 undetected=36개", text)
        self.assertIn("last_analysis_date=1796174759 fetched_at=1796378125", text)
        self.assertIn("전체 4건 중 1건 표시", text)

    def test_indicator_without_stored_reputation_keeps_the_observed_fields(self):
        row = {"indicator_kind": "ip", "indicator_value": "45.9.148.108", "source_table": "conntrack"}
        for extra in ({}, {"reputation": None, "lookup_target": {"kind": "ip", "value": "45.9.148.108"}}):
            with self.subTest(extra=extra):
                self.cli.indicators = [{**row, **extra}]
                text = render_result(self.get("indicators"))
                self.assertIn("1. ip · 45.9.148.108 · conntrack", text.splitlines())
                self.assertNotIn("저장된 평판", text)

    def test_grouped_indicator_shows_scope_count_sources_and_stored_reputation(self):
        self.cli.indicators = [{"indicator_kind": "ip", "indicator_value": "8.8.8.8", "ip_scope": "public",
                                "occurrence_count": 3, "source_tables": ["sockets", "sessions"],
                                "reputation": {"last_analysis_stats": {"malicious": 0}}}]
        text = render_result(self.get("indicators", option=["distinct", "public"]))
        self.assertIn("IP 범위: public 1", text)
        self.assertIn("1. ip · 8.8.8.8 · public · count=3 · sockets, sessions · VirusTotal malicious=0개", text)

    def test_ownerless_timewait_socket_shows_the_attributed_pod_and_basis(self):
        row = {"src_ip": "10.244.3.4", "src_port": 42714, "dst_ip": "169.254.169.254", "dst_port": 80,
               "state": "TIME_WAIT", "owners": []}
        address = "10.244.3.4:42714 → 169.254.169.254:80 · TIME_WAIT"
        self.assertEqual(screens.line("sockets", row), address)
        row["attributed_pod_uid"] = "pod-a"
        self.assertEqual(screens.line("sockets", row), address + " · pod=pod-a")
        row["attribution_basis"] = "timewait_netns"
        self.assertEqual(screens.line("sockets", row), address + " · pod=pod-a (timewait_netns)")
        self.assertNotIn("process", screens.row_target("sockets", "sockets", row))
        row["owners"] = [{"comm": "worker", "host_pid": 42}]
        self.assertEqual(screens.line("sockets", row), address + " · worker pid 42")

    def test_grouped_pods_count_the_whole_result_and_keep_screen_refs(self):
        legacy_dump = pod("left", "target", "left")
        legacy_dump.pop("target_dump_count")
        self.cli.pods = [
            dict(pod("right", "target", "right", dumps=1), node_id="node-b"),
            dict(legacy_dump, node_id="node-a", target_count=2),
            dict(pod("active", "active", "active", live=1), node_id="node-b"),
            dict(pod("old", "dead", "old"), node_id="node-a"),
        ]
        result = self.get("pods", limit=3)
        result["evidence"]["group_by"] = "node"
        text = render_result(result)
        self.assertEqual([view for view, _ in self.cli.calls], ["pods"])
        self.assertIn("노드 node-a · 파드 관측 2 · 덤프 대상 1", text)
        self.assertIn("노드 node-b · 파드 관측 2 · 덤프 대상 1", text)
        self.assertIn("[node-a]\n1. attack-lab/left · target · Pod 덤프 2", text)
        self.assertIn("[node-b]\n2. attack-lab/right", text)
        self.assertEqual([item["target"]["pod_uid"] for item in memo.screen_items(result)], ["left", "right", "active"])

    def test_coverage_empty_is_unrecorded_and_unavailable_is_separate(self):
        agent = SimpleNamespace(state={"run_id": "r1"}, call=self.service.call)
        result = read_coverage(agent)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["coverage_state"], "not_recorded")
        self.assertEqual([view for view, _ in self.cli.calls], ["summary", "coverage"])
        self.assertIn("수집 범위 기록이 없습니다", result["message"])

        def without_coverage(name, args):
            if args.get("view") == "coverage":
                return {"status": "error"}
            return self.service.call(name, args)

        result = read_coverage(SimpleNamespace(state=agent.state, call=without_coverage))
        self.assertEqual(result["coverage_state"], "unavailable")
        self.assertIn("수집 범위를 조회하지 못했습니다", result["message"])
        self.assertNotIn("기록이 없습니다", result["message"])

        def partial_coverage(name, args):
            if args.get("view") == "coverage":
                return {"status": "limited", "evidence": {"id": "E-coverage", "view": "coverage",
                                                           "data": [], "digest": {"total": 0, "partial": True}}}
            return self.service.call(name, args)

        result = read_coverage(SimpleNamespace(state=agent.state, call=partial_coverage))
        self.assertEqual(result["coverage_state"], "partial")
        self.assertIn("일부입니다", result["message"])
        self.assertNotIn("기록이 없습니다", result["message"])

    def test_process_refs_use_one_observed_owner_and_show_parent(self):
        owner = {"node_id": "n", "host_pid": 6190, "process_key": "6190:0123"}
        drift = screens.row_target("drift", "drift", owner)
        self.assertEqual(drift["process"], {"node": "n", "pid": 6190, "key": "6190:0123"})
        socket = screens.row_target("sockets", "sockets", {"owners": [owner]})
        self.assertEqual(socket["process"], drift["process"])
        ambiguous = {"owners": [owner, {**owner, "host_pid": 777}]}
        self.assertNotIn("process", screens.row_target("sockets", "sockets", ambiguous))
        self.assertIn("부모 pid 2303 parent", screens.line("processes", {**owner, "ppid": 2303, "parent_comm": "parent"}))

    def test_file_cache_bytes_distinguish_zero_from_missing(self):
        row = {"path": "/tmp/app", "cached_pages": 0, "status": "cached"}
        self.assertIn("캐시 0페이지 / 0바이트", screens.line("files", {**row, "cached_bytes": 0}))
        self.assertNotIn("0바이트", screens.line("files", row))

    def test_memfd_question_is_one_screen_with_zero_and_the_drift_total(self):
        empty = render_result(self.get("drift", kind="memfd_fileless"))
        self.assertIn("변조 흔적 0건", empty)
        self.assertIn("조건 없이 보면 변조 흔적 16건입니다", empty)
        self.assertIn("'없었다'는 뜻은 아닙니다", empty)
        drift = render_result(self.get("drift"))
        self.assertIn("변조 흔적 16건", drift)
        # A kind the question did not ask for still shows the whole count.
        some = render_result(self.get("drift", kind="unlinked_artifact"))
        self.assertIn("변조 흔적 6건\n조건 없이 보면 변조 흔적 16건입니다.", some)
        self.assertIn("종류: identity_mismatch 10 · unlinked_artifact 6", drift)
        self.assertNotIn("SECRET-PREVIEW", drift)

    def test_summary_shows_counts_not_metadata(self):
        text = render_result(self.get("summary"))
        self.assertIn("분석 상태: complete", text)
        self.assertIn("노드 1 · 파드 27 · 파드 관측 30 · 프로세스 171", text)
        self.assertIn("비밀정보 71 · 변조 흔적 16 · 호스트 접근 40 · 지표 9", text)
        self.assertIn("행위 90 · 코드(함수) 1546", text)
        self.assertIn("분석 진단: 경고 2", text)
        self.assertIn("노드 worker-1 · 6.8.0 · 수집 정책 kernel-focused · 파드 27 · 프로세스 171", text)
        self.assertNotIn("schema_version", text)

    def test_pod_dossier_is_never_a_byte_count(self):
        # 11-29 EC2: show pod without a section was 15.6 KB → {"bytes_total": 15612}.
        result = self.get("pod", pod="uid-victim")
        envelope = result["evidence"]
        self.assertNotIn("partial_json_preview", json.dumps(envelope["data"]))
        self.assertLessEqual(len(json.dumps(envelope, ensure_ascii=False).encode()), 13000)
        self.assertNotIn("pod", self.cli.calls[-1][1].get("section") or "")
        text = render_result(result)
        self.assertIn("파드 attack-lab/t1190-victim · target · Pod 덤프 3", text)
        self.assertIn("[전체 개요] 프로세스 30 · 통신 관계 40 · 소켓 20", text)
        self.assertIn("통신 상대: attack-lab/t1190-helper 40", text)
        self.assertIn("눈에 띄는 프로세스: pid 4003 python3(이름 위장)", text)
        net = render_result(self.get("pod", pod="uid-victim", section="net"))
        self.assertIn("[통신] 이 파드 전체: 프로세스 30 · 통신 관계 40 · 소켓 20", net)
        self.assertIn("1. direct_tcp_5tuple · attack-lab/t1190-victim → attack-lab/t1190-helper", net)
        self.assertIn("전체 60건 중 10건 표시", net)
        self.assertNotIn("python3 · /usr/bin/python3", net)  # the net section shows no processes
        net = render_result(self.get("pod", pod="uid-victim", section="net", limit=10))
        self.assertIn("10. direct_tcp_5tuple", net)

    def test_several_screens_number_rows_continuously(self):
        pods = self.get("pods")["evidence"]
        drift = self.get("drift")["evidence"]
        result = {"status": "ok", "evidence": [pods, drift], "views": ["pods", "drift"]}
        text = render_result(result)
        self.assertIn("11. identity_mismatch", text)
        items = memo.screen_items(result)
        self.assertEqual(len(items), memo.MAX_ITEMS)

    def test_digest_keeps_category_names_that_look_like_field_names(self):
        # 11-30 EC2: "프로토콜: wire_payload [REDACTED]" hid the count of a protocol name.
        from mcp_server.shaping import shape
        env = shape("r1", "sessions", [], 12000, summary={"total": 6, "groups": {"protocol": {"wire_payload": 4, "http": 2}},
                                                             "by_pod": {"lab/x password=abc": 6}})
        self.assertEqual(env["digest"]["groups"]["protocol"], {"wire_payload": 4, "http": 2})
        self.assertNotIn("abc", json.dumps(env["digest"]))

    def test_secret_kind_is_shown_and_the_value_is_not(self):
        from mcp_server.shaping import redact
        row = redact({"secret_kind": "env_secret", "key_or_label": "DB_PASSWORD", "raw_value": "hunter2"}, secret_context=True)
        self.assertEqual(row["secret_kind"], "env_secret")
        self.assertEqual(row["raw_value"], "[REDACTED]")

    def test_a_pod_scoped_screen_says_so(self):
        result = self.get("drift", pod="uid-victim")
        result["evidence"]["scope"] = {"pod": "attack-lab/t1190-victim"}
        text = render_result(result)
        self.assertIn("■ 변조 흔적 · 파드 attack-lab/t1190-victim만", text)
        self.assertIn("/pod 만 입력해 파드 선택을 풀어 주세요", text)
        self.assertNotIn("파드 attack-lab/t1190-victim만", render_result(self.get("drift")))

    def test_scenario_ground_truth_comes_from_rrudrok_rows(self):
        from scripts.scenario_check import scenarios, truth
        t = truth(self.service, "r1")
        self.assertEqual((t["pods"], t["drift"], t["memfd"]), (27, 16, 0))
        self.assertEqual(t["first_pod"]["uid"], "uid-victim")
        questions = [s["q"] for s in scenarios(t)]
        self.assertIn("t1190-victim 파드가 누구랑 통신했어?", questions)


if __name__ == "__main__":
    unittest.main()

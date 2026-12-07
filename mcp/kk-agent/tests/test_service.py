from __future__ import annotations

from html import unescape
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from mcp_server.config import Config, confined
from mcp_server.service import Service, atomic_json, process_alive
from mcp_server.shaping import canonical, redact, shape
from mcp_server.rrudrok_cli import RrudrokCLI


class FakeCLI:
    def __init__(self):self.calls=[]
    def check(self,case):
        self.calls.append(("check",case))
        return {"valid":True}
    def show(self,path,view,**kwargs):
        self.calls.append(("show",path,view,kwargs))
        return [{"confidence":"MEDIUM","wire":"unobserved","raw_value":"SYNTHETIC-CREDENTIAL","context_preview":"SYNTHETIC-CREDENTIAL","ip":"8.8.8.8","token":"SYNTHETIC-CREDENTIAL"}]


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.root=Path(self.tmp.name)
        (self.root/"existing").mkdir()
        (self.root/"existing"/"analysis.db").write_bytes(b"test")
        self.config_file=self.root/"config.toml"
        self.config_file.write_text('[paths]\ndumps="dumps"\nruns="runs"\nreports="reports"\nstate="state"\n[runs.older]\npath="existing"\n',encoding="utf-8")
        self.cfg=Config.load(self.config_file)
        self.cli=FakeCLI()
        self.service=Service(self.cfg,self.cli)
        node=self.root/"dumps"/"worker-a"
        (node/"kernel").mkdir(parents=True)
        (node/"kernel"/"manifest.json").write_text('{}')
        (node/"kernel"/"isf.json").write_text('{}')
        (node/"kernel"/"memory.lime").write_bytes(b"test")
        (node/"pod"/"pod-a").mkdir(parents=True)
        (node/"pod"/"pod-a"/"manifest.json").write_text('{}')

    def tearDown(self):self.tmp.cleanup()

    def test_discovery_has_required_case_fields_and_hides_paths(self):
        result=self.service.call("list_dumps")
        self.assertEqual(result["cases"][0]["case_id"],"worker-a")
        self.assertNotIn(str(self.root),json.dumps(result))
        case=json.loads(self.service._case("worker-a").read_text())
        self.assertEqual(case["cluster"],"worker-a")
        self.assertEqual(len(case["nodes"][0]["pod_manifests"]),1)

    def test_traversal_and_model_approval_fields_rejected(self):
        for args in ({"case_id":"../x"},{"case_id":"worker-a","approved":True},{"case_file":"/etc/passwd"}):
            self.assertEqual(self.service.call("start_analysis",args)["status"],"error")
        self.assertEqual(self.service.call("approve",{"approved":True})["status"],"error")

    def test_analysis_never_starts_until_human_then_token_consumed(self):
        with patch("mcp_server.service.subprocess.Popen") as launch:
            pending=self.service.call("start_analysis",{"case_id":"worker-a"})
            self.assertEqual(pending["status"],"approval_required")
            launch.assert_not_called()
            denied=self.service.approve(pending["approval"]["id"],False)
            self.assertEqual(denied["status"],"denied")
            launch.assert_not_called()
            self.assertEqual(self.service.approve(pending["approval"]["id"],True)["status"],"error")
            pending=self.service.call("start_analysis",{"case_id":"worker-a"})
            result=self.service.approve(pending["approval"]["id"],True)
            self.assertEqual(result["status"],"started")
            self.assertFalse(launch.call_args.kwargs["shell"])
            self.assertEqual(self.service.call("start_analysis",{"case_id":"worker-a"})["status"],"existing_run")

    def test_changed_inputs_invalidate_approval(self):
        pending=self.service.start_analysis("worker-a")
        (self.root/"dumps"/"worker-a"/"kernel"/"memory.lime").write_bytes(b"changed")
        with patch("mcp_server.service.subprocess.Popen") as launch:
            self.assertEqual(self.service.approve(pending["approval"]["id"],True)["status"],"error")
            launch.assert_not_called()

    def test_analysis_preview_keeps_unverified_payload_hash_status(self):
        check={"status":"input_structure_valid","payload_hash_verified":False}
        with patch.object(self.cli,"check",return_value=check),patch("mcp_server.service.subprocess.Popen") as launch:
            pending=self.service.call("start_analysis",{"case_id":"worker-a","verify_hashes":True})
        self.assertEqual(pending["status"],"approval_required")
        details=pending["approval"]["details"]
        self.assertIs(details["check"]["check"]["payload_hash_verified"],False)
        self.assertIs(details["verify_hashes"],True)
        launch.assert_not_called()

    def test_two_pending_approvals_start_only_one_job(self):
        one=self.service.start_analysis("worker-a")
        two=self.service.start_analysis("worker-a")
        with patch("mcp_server.service.subprocess.Popen") as launch:
            self.service.approve(one["approval"]["id"],True)
            self.assertEqual(self.service.approve(two["approval"]["id"],True)["status"],"existing_run")
            self.assertEqual(launch.call_count,1)

    def test_fresh_analysis_reuses_only_work_started_since_request(self):
        other = Service(self.cfg, self.cli)
        with patch("mcp_server.service.subprocess.Popen") as launch:
            first = self.service.start_analysis("worker-a", fresh=True)
            pending = other.start_analysis("worker-a", fresh=True)
            result = self.service.approve(first["approval"]["id"], True)
            run_id = result["run_id"]
            case = other.select_case_file(self.service._case("worker-a"))["case_id"]
            self.assertEqual(other.start_analysis(case, fresh=True)["run"]["run_id"], run_id)
            job = self.service._job(run_id)
            state = json.loads(job.read_text())
            atomic_json(job, {**state, "status": "complete"})
            self.assertEqual(other.approve(pending["approval"]["id"], True)["run"]["run_id"], run_id)
            self.assertEqual(other.start_analysis("worker-a")["run"]["run_id"], run_id)
            again = other.start_analysis("worker-a", fresh=True)
            self.assertEqual(again["status"], "approval_required")
            self.assertNotEqual(other.approve(again["approval"]["id"], True)["run_id"], run_id)
            self.assertEqual(launch.call_count, 2)

    def test_query_is_readonly_redacted_and_persisted(self):
        result=self.service.call("get_result",{"run_id":"older","view":"secrets"})
        self.assertEqual(result["status"],"ok")
        self.assertNotIn("SYNTHETIC-CREDENTIAL",json.dumps(result))
        record=result["evidence"]
        self.assertEqual(record["data"][0]["confidence"],"MEDIUM")
        self.assertEqual(record["data"][0]["wire"],"unobserved")
        again=self.service.get_evidence("older")["evidence"]
        self.assertEqual(again[0]["id"],record["id"])
        self.assertNotIn("SYNTHETIC-CREDENTIAL",(self.root/"state"/"audit.db").read_bytes().decode(errors="ignore"))

    def test_cleanup_preview_approval_and_changed_file(self):
        report=self.root/"reports"/"older-a.html"
        report.write_text("old")
        self.assertEqual(self.service.cleanup("reports")["status"],"preview")
        self.assertTrue(report.exists())
        pending=self.service.cleanup("reports",False)
        report.write_text("changed")
        self.assertEqual(self.service.approve(pending["approval"]["id"],True)["status"],"error")
        pending=self.service.cleanup("reports",False)
        self.assertEqual(self.service.approve(pending["approval"]["id"],True)["quarantined"],1)
        self.assertFalse(report.exists())
        self.assertTrue(list((self.root/"state"/"trash").rglob("older-a.html")))
        self.assertEqual(self.service.call("cleanup",{"target":"runs","dry_run":False})["status"],"error")

    def test_approved_iocs_read_stored_reputation_and_preserve_last_success(self):
        self.service.get_result("older",view="net")
        run_dir = self.root / "existing"
        # Exercise an observation beyond the first CLI page and the size of one audit evidence record.
        self.cfg.limits.result_bytes = 500
        rows = [{"indicator_kind": "domain", "indicator_value": f"host-{i}.kernel.org"} for i in range(200)]
        last = {"indicator_kind": "sha256", "indicator_value": "AF" * 32}
        first_page = {"items": rows, "offset": 0, "has_more": True, "total": 201, "limit": 200}
        last_page = {"items": [last], "offset": 200, "has_more": False, "total": 201, "limit": 200}
        with patch.object(self.cli, "show_page", create=True, side_effect=[first_page, last_page]) as show:
            items = self.service.extract_iocs("older")["items"]
            self.assertEqual(len(items), 202)  # Indicators plus the session/evidence IP.
            file_hash = next(item for item in items if item["value"] == "af" * 32)
            self.assertTrue(file_hash["evidence_ids"])

            def approved_lookup(item):
                pending = self.service.lookup_iocs("older", [item])
                self.assertEqual(pending["status"], "approval_required")
                self.assertEqual(pending["approval"]["details"]["destination"], "kkrow show indicators")
                show.assert_not_called()
                result = self.service.approve(pending["approval"]["id"], True)
                show.assert_called_once_with(run_dir, "indicators", limit=200, offset=0)
                return result["results"]

            show.reset_mock()
            show.side_effect = None
            show.return_value = {"items": [last], "offset": 0, "has_more": False, "total": 1, "limit": 200}
            missing = approved_lookup(file_hash)
            self.assertEqual(missing[0]["reason"], "reputation_not_stored")
            self.assertEqual(self.service.audit.iocs("older"), missing)

            # Current Rust stores reputation for network targets. Use a real domain for the stored report.
            domain = next(item for item in items if item["value"] == "host-199.kernel.org")
            show.reset_mock()
            show.return_value["items"] = [{**rows[-1], "lookup_target": {"kind": "domain", "value": domain["value"]},
                                           "reputation": {"last_analysis_stats": {"malicious": 3}, "fetched_at": 321}}]
            saved = approved_lookup(domain)
            self.assertEqual(saved[0]["data"]["malicious"], 3)
            self.assertEqual(self.service.audit.iocs("older"), saved)

            show.reset_mock()
            del show.return_value["items"][0]["reputation"]
            self.assertEqual(approved_lookup(domain)[0]["status"], "unavailable")
            self.assertEqual(self.service.audit.iocs("older"), saved)
        report = self.service.build_report("older", format="html")
        html = unescape(Path(report["path"]).read_text(encoding="utf-8"))
        self.assertIn('"source": "show_indicators"', html)
        self.assertIn('"malicious": 3', html)

    def test_status_does_not_terminate_live_process(self):
        self.assertTrue(process_alive(os.getpid()))
        self.assertTrue(process_alive(os.getpid()))

    def test_worker_records_failure_and_timeout(self):
        from mcp_server.worker import main
        from mcp_server.memory import MemoryGate
        gate = MemoryGate(self.service.config, directory=self.root, sample=lambda: None)
        for outcome,expected in ((subprocess.CompletedProcess([],2),"failed"),(subprocess.TimeoutExpired([],1),"timeout")):
            atomic_json(self.service.jobs/"test-job.json",{"case_file":str(self.service._case("worker-a")),"verify_hashes":False,"case_id":"worker-a","status":"starting"})
            with patch("mcp_server.worker.MemoryGate", return_value=gate), patch("sys.argv",["worker",str(self.config_file),"test-job"]),patch("mcp_server.worker.subprocess.run",side_effect=outcome if isinstance(outcome,Exception) else None,return_value=outcome):
                main()
            state=json.loads((self.service.jobs/"test-job.json").read_text())
            self.assertEqual(state["status"],expected)
            self.assertEqual(state["worker_pid"],os.getpid())

    def test_worker_honors_parallel_node_limit_on_a_healthy_machine(self):
        from mcp_server.memory import Capacity, MemoryGate, MIB
        from mcp_server.worker import main
        with self.config_file.open("a", encoding="utf-8") as config:
            config.write("\n[memory]\nmax_parallel_nodes = 1\n")
        cfg = Config.load(self.config_file)
        gate = MemoryGate(cfg, directory=self.root, sample=lambda: Capacity(32000 * MIB, None))
        job = self.service.jobs / "node-limit.json"
        atomic_json(job, {"case_file": str(self.service._case("worker-a")), "verify_hashes": False, "status": "starting"})
        with patch("sys.argv", ["worker", str(self.config_file), "node-limit"]), \
                patch.dict(os.environ, {"RRUDROK_NODE_BATCH_SIZE": "4"}), \
                patch("mcp_server.worker.MemoryGate", return_value=gate), \
                patch("mcp_server.worker.subprocess.run", return_value=subprocess.CompletedProcess([], 0)) as native:
            main()
        self.assertEqual(native.call_args.kwargs["env"]["RRUDROK_NODE_BATCH_SIZE"], "1")
        self.assertEqual(json.loads(job.read_text())["max_parallel_nodes"], 1)


class ShapingTests(unittest.TestCase):
    def test_endpoint_scope_uses_native_classes_and_conservative_legacy_fallback(self):
        rows = [
            {"local_endpoint": "[fd00::5]:80", "remote_endpoint": "10.108.224.154:8080"},
            {"remote_endpoint": "123.245.9.147:6667", "endpoint_scopes": {"remote_endpoint": "public"}},
            {"remote_endpoint": "server.example:443"},
        ]
        shown = shape("r1", "sessions", rows, 4096)["data"]
        self.assertEqual(shown[0]["endpoint_scopes"], {"local_endpoint": "private", "remote_endpoint": "private"})
        self.assertEqual(shown[1]["endpoint_scopes"], {"remote_endpoint": "public"})
        self.assertNotIn("endpoint_scopes", shown[2])
        activity = [{"object_kind": "file", "object_label": "10.1.2.3"}]
        self.assertNotIn("endpoint_scopes", shape("r1", "activities", activity, 4096)["data"][0])

    def test_indicator_source_reference_is_kept_on_its_own_row(self):
        rows = [{"indicator_value": "203.0.113.8", "source_table": "sockets", "source_key": "socket:41"},
                {"indicator_value": "203.0.113.9", "source_table": "conntrack", "source_key": "entry:17"}]
        shown = shape("r1", "indicators", rows, 4096)["data"]
        self.assertEqual(shown[0]["source_ref"], {"table": "sockets", "row_id": "socket:41"})
        self.assertEqual(shown[1]["source_ref"], {"table": "conntrack", "row_id": "entry:17"})

    def test_payload_hash_verified_preserves_only_the_exact_boolean_field(self):
        for verified in (False,True):
            with self.subTest(verified=verified):
                raw={"check":{"payload_hash_verified":verified,"payload":"SYNTHETIC-PAYLOAD","payload_sha256":"SYNTHETIC-HASH","payload_hash_verified_extra":True}}
                clean=shape("r1","summary",raw,4096)["data"]["check"]
                self.assertIs(clean["payload_hash_verified"],verified)
                for field in ("payload","payload_sha256","payload_hash_verified_extra"):
                    self.assertEqual(clean[field],"[REDACTED]")
        for value in (0,1,0.0,1.0,"false","true",None,[False],{"value":"SYNTHETIC-SECRET"}):
            with self.subTest(value=value):
                self.assertEqual(redact({"payload_hash_verified":value})["payload_hash_verified"],"[REDACTED]")

    def test_real_rrudrok_sensitive_fields_and_headers(self):
        raw={"environ":["DATABASE_PASSWORD=synthetic-password","AWS_SECRET_ACCESS_KEY=synthetic-key"],"raw_value":"synthetic-token","context_preview":"synthetic-token","other":"Authorization: Basic abc123\nCookie: id=abc123","fields_json":'{"Key":"synthetic-key"}',"cmdline":["worker","--password","synthetic-password"],"url":"http://user:synthetic-password@proxy.local/"}
        clean=json.dumps(redact(raw))
        for secret in ("synthetic-password","synthetic-key","synthetic-token","abc123"):
            self.assertNotIn(secret,clean)

    def test_configured_input_paths_are_removed_without_prefix_assumptions(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            source=root/"case.json"
            source.write_text(json.dumps({"nodes":[{"kernel_dump":"/mnt/case/kernel","pod_core_dirs":["/mnt/case/pod"]}]}))
            service=Service.__new__(Service)
            service.roots=[]
            service._remember_inputs(source)
            self.assertNotIn("/mnt/case/kernel",redact("input /mnt/case/kernel/memory.lime",service.roots))

    def test_evidence_id_is_scoped_and_truncation_explicit(self):
        a=shape("r1","net",["x"*1000],300)
        b=shape("r2","net",["x"*1000],300)
        self.assertNotEqual(a["id"],b["id"])
        self.assertTrue(a["truncated"])
        self.assertLessEqual(len(canonical(a["data"])),300)

    def test_shell_metacharacters_are_single_argument_not_shell(self):
        cli=RrudrokCLI()
        with patch.object(cli,"run_json",return_value={}) as run:
            cli.show(Path("result"),"find",query="$(touch /tmp/x); echo test")
            self.assertEqual(run.call_args.args[0][-1],"$(touch /tmp/x); echo test")
            with self.assertRaises(ValueError):cli.show(Path("result"),"find",query="--save-to")
            with self.assertRaises(ValueError):cli.show(Path("result"),"delete")


if __name__=="__main__":unittest.main()

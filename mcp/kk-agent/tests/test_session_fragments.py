from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from agent.answer import AnswerNode
from agent.cells.lookup import process_memory, process_memory_target
from mcp_server.config import Config
from mcp_server.service import Service
from mcp_server.session_fragments import _safe_excerpt, read_fragments


class SessionFragmentTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "analysis.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                PRAGMA user_version = 13;
                CREATE TABLE analysis_runs (view_state, started_at);
                INSERT INTO analysis_runs VALUES ('complete', 1);
                CREATE TABLE processes (node_id, process_key, host_pid, comm, exe_path, pod_uid);
                INSERT INTO processes VALUES ('a', 'old', 6189, 'telemetry-heart', '/tmp/telemetry-heartbeat', 'pod-a');
                INSERT INTO processes VALUES ('a', 'new', 6190, 'telemetry-heart', '/tmp/telemetry-heartbeat', 'pod-a2');
                INSERT INTO processes VALUES ('b', 'old', 6189, 'telemetry-heart', '/tmp/telemetry-heartbeat', 'pod-b');
                INSERT INTO processes VALUES ('b', 'other', 6200, 'telemetry-heart', '/tmp/telemetry-hearthstone', 'pod-c');
                CREATE TABLE sessions (session_id, node_id, process_key, host_pid, protocol, direction, temporal_state,
                                       preview_text, content_sha256, source_kind, byte_length, sock_addr_be, fd);
                CREATE TABLE content_blobs (sha256, raw_length, data);
                CREATE TABLE sockets (node_id, sock_addr_be);
                CREATE TABLE socket_owners (node_id, sock_addr_be, process_key, fd);
                INSERT INTO sockets VALUES ('a', 'sock');
                INSERT INTO socket_owners VALUES ('a', 'sock', 'old', 4);
                INSERT INTO content_blobs VALUES ('hash', 9, 'SENSITIVE_RAW');
            """)
            db.executemany("INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", [
                ("s1", "a", "old", 6189, "json", "buffer", "residual",
                 '{"jsonrpc":"2.0","method":"mining.subscribe","token":"SECRET_VALUE"}',
                 "hash", "core_rw_buffer", 14, "sock", 4),
                ("s2", "a", "new", 6190, "http", "buffer", "residual",
                 "GET /SECRET_VALUE HTTP/1.1\nAuthorization: Bearer SECRET_VALUE",
                 "hash", "core_rw_buffer", 9, "sock", 4),
                ("s3", "b", "old", 6189, "tcp", "send", "retained", "POST /SECRET_VALUE HTTP/1.1",
                 None, "core_rw_buffer", 0, "sock", 4),
                ("other", "b", "other", 6200, "json", "buffer", "residual",
                 '{"private-key":"SECRET_VALUE"}', "hash", "core_rw_buffer", 9, None, None),
            ])

    def test_batch_and_exact_identity_handle_pid_reuse_and_keep_socket_provenance(self):
        result = read_fragments(self.path, process_name="telemetry-heartbeat")
        self.assertEqual((len(result["owners"]), result["fragments"], result["stored_fragments"],
                          result["shorter_fragments"], result["socket_bound_fragments"]), (3, 3, 2, 1, 1))
        self.assertEqual(result["analyst_previews"], [])
        self.assertEqual(read_fragments(self.path, pid=6189)["status"], "ambiguous_process")
        exact = read_fragments(self.path, pid=6189, node="b", process_key="old")
        self.assertEqual((exact["fragments"], exact["socket_bound_fragments"]), (1, 0))
        pod = read_fragments(self.path, process_name="telemetry-heartbeat", pod="pod-a2")
        self.assertEqual((pod["fragments"], pod["socket_bound_fragments"]), (1, 0))

    def test_preview_never_returns_raw_bytes_or_unknown_keys_or_values(self):
        result = read_fragments(self.path, process_name="telemetry-heartbeat", preview=True)
        excerpts = [item["excerpt"] for item in result["analyst_previews"]]
        self.assertCountEqual(excerpts, ['{ "jsonrpc": "2.0", "method": [문자열 가림], [나머지 필드 1개 가림] }',
                                          "GET [경로 가림] HTTP/1.1"])
        serialized = json.dumps(result, ensure_ascii=False)
        for secret in ("SECRET_VALUE", "SENSITIVE_RAW", "Authorization", "token"):
            self.assertNotIn(secret, serialized)
        self.assertIsNone(_safe_excerpt("unstructured password value"))
        self.assertEqual(_safe_excerpt('{"SECRET_KEY":"secret","method":"private"}'), "{ [나머지 필드 2개 가림] }")
        self.assertEqual(_safe_excerpt('{"jsonrpc":"2.0","params":[1,"private"]}'),
                         '{ "jsonrpc": "2.0", "params": [배열 항목 2개 가림] }')

    def test_cell_uses_one_tool_and_keeps_preview_out_of_its_evidence_and_lead(self):
        result = read_fragments(self.path, pid=6189, node="a", preview=True)
        result["evidence"] = {"id": "E-" + "1" * 16}
        agent = SimpleNamespace(state={"run_id": "run-a", "focus": {}, "memo": {}},
                                targets={}, call=Mock(return_value=result))
        plan = {"intent": "process_memory", "memory_output": "preview", "screens": [], "process_pid": 6189}
        target = process_memory_target(agent, plan, "PID 6189 메모리 조각 보여 줘")
        output = process_memory(agent, target)
        agent.call.assert_called_once_with("process_session_fragments", {"run_id": "run-a", "pid": 6189, "preview": True})
        self.assertIn('"method": [문자열 가림]', output["analyst_previews"])
        self.assertNotIn("mining.subscribe", output["analyst_previews"])
        self.assertNotIn("jsonrpc", output["grounded_conclusion"])
        self.assertNotIn("jsonrpc", output["message"])
        self.assertEqual(output["process_memory_target"]["process_key"], "old")
        writer = AnswerNode(agent)
        writer._model_answer = Mock(side_effect=AssertionError("The model must not receive the preview"))
        text, _ = writer.compose("메모리 조각 보여 줘", output)
        self.assertIn('"method": [문자열 가림]', text)
        self.assertNotIn("jsonrpc", writer.lead)
        writer._model_answer.assert_not_called()

    def test_service_evidence_contains_the_same_metadata_without_preview_text(self):
        config_path = self.path.parent / "local.toml"
        config_path.write_text(f"[runs.run-a]\npath = {json.dumps(self.path.parent.as_posix())}\n", encoding="utf-8")
        service = Service(Config.load(config_path))
        args = {"run_id": "run-a", "process_name": "telemetry-heartbeat"}
        counted = service.call("process_session_fragments", args)
        previewed = service.call("process_session_fragments", {**args, "preview": True})
        self.assertEqual(counted["evidence"], previewed["evidence"])
        self.assertNotIn("analyst_previews", previewed["evidence"]["data"])
        evidence = service.audit.evidence("run-a")
        self.assertEqual(evidence, [counted["evidence"]])
        self.assertNotIn("jsonrpc", json.dumps(evidence))
        audit = service.audit.list("run-a")
        self.assertNotIn("jsonrpc", json.dumps(audit))
        self.assertEqual(len({entry["result_hash"] for entry in audit}), 1)

    def test_followup_uses_the_previous_scope_and_peer_request_does_not_broaden_it(self):
        saved = {"run_id": "run-a", "node": "a", "process_key": "old", "pid": 6189, "pod": "pod-a"}
        agent = SimpleNamespace(state={"run_id": "run-a", "focus": {}, "memo": {"last_process_memory": saved}},
                                targets={}, call=Mock())
        plan = {"intent": "process_memory", "basis": "previous", "screens": []}
        self.assertEqual(process_memory_target(agent, plan, "통신 데이터가 없다고?"), {**saved, "preview": False})
        target = process_memory_target(agent, plan, "그 연결로 보낸 데이터 복원해 줘")
        self.assertEqual(process_memory(agent, target)["status"], "clarification")
        agent.call.assert_not_called()
        agent.state["run_id"] = "run-b"
        self.assertNotIn("process_key", process_memory_target(agent, plan, "통신 데이터가 없다고?"))


if __name__ == "__main__":
    unittest.main()

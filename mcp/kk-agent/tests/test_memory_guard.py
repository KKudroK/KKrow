import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from cli import _wait_for_run
from agent.router import OllamaClient, ModelError
from mcp_server.memory import Capacity, MemoryGate, MIB

class MemoryGuardTests(unittest.TestCase):
    def setUp(self):
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path = Path(root.name)
        self.config = SimpleNamespace(
            memory=SimpleNamespace(reserve_mib=128, analysis_mib=512, dedicated_ollama=True),
            model=SimpleNamespace(host="http://127.0.0.1:11440", name="local", num_ctx=8192, temperature=0))
        self.mem = Capacity(2048*MIB, 2048*MIB)
        self.gate = self.new_gate()
        self.gate.session = "first"
        self.gate.resident = Mock(return_value=False)
        self.gate.cold_bytes = Mock(return_value=512*MIB)

    def new_gate(self):
        return MemoryGate(self.config, directory=self.path, sample=lambda: self.mem)

    def test_remote_model_does_not_use_local_ram_or_get_unloaded(self):
        self.config.model.placement = "remote"
        gate = self.new_gate()
        gate._api = Mock(side_effect=AssertionError("remote model lifecycle touched"))
        self.mem = Capacity(16*MIB, 16*MIB)
        with gate.admit("model") as ready:
            self.assertTrue(ready)
        with gate.admit("model", cancelled=lambda: True) as ready:
            self.assertFalse(ready)
        with gate.admit("analysis", speculative=True) as ready:
            self.assertFalse(ready)
        gate.release_idle(closing=True)
        gate._api.assert_not_called()

    def test_healthy_and_low_speculative_load(self):
        with self.gate.admit("model", speculative=True) as ready:
            self.assertTrue(ready)
        self.mem = Capacity(72*MIB, 2048*MIB)
        with self.gate.admit("model", speculative=True) as ready:
            self.assertFalse(ready)

    def test_commit_pressure_rechecks_without_holding_lease(self):
        self.mem = Capacity(2048*MIB, 16*MIB)
        pending = []
        def recover(_):
            with self.new_gate().admit("analysis", speculative=True) as held:
                self.assertEqual(held, self.mem.commit_free >= 128*MIB + 512*MIB)
            self.mem = Capacity(2048*MIB, 2048*MIB)
        with patch("mcp_server.memory.time.sleep", side_effect=recover), self.gate.admit("model", notice=pending.append):
            pass
        self.assertEqual(pending, ["Waiting for memory · Ctrl+C to cancel", "Memory available. Resuming."])

    def test_worker_excludes_model_even_in_different_instance(self):
        with self.gate.admit("analysis"):
            with self.new_gate().admit("model", speculative=True) as ok:
                self.assertFalse(ok)

    def test_unload_requires_owned_dedicated_model_and_idle_lease(self):
        self.gate.owner_file.write_text("first")
        self.mem = Capacity(80*MIB, 2000*MIB)
        self.gate.resident.return_value = True
        self.gate._api = Mock()
        self.gate.last_model_use = 0
        other = self.new_gate()
        other.resident = Mock(return_value=True)
        other.session = "other"
        self.config.memory.dedicated_ollama = False
        self.gate.release_idle()
        self.gate._api.assert_not_called()
        self.config.memory.dedicated_ollama = True
        self.mem = Capacity(1000*MIB, 2000*MIB)
        with other.admit("model"):
            self.assertFalse(self.gate.owner_file.exists())
            self.gate.owner_file.write_text("first")
            self.mem = Capacity(80*MIB, 2000*MIB)
            self.gate.release_idle()
            self.gate._api.assert_not_called()
        self.gate.release_idle()
        self.gate._api.assert_called_once()
        self.assertFalse(self.gate.owner_file.exists())

    def test_stateless_oom_retries_only_once_and_preserves_context(self):
        client = OllamaClient(self.config.model)
        client.memory_gate = self.gate
        client._chat = Mock(side_effect=[ModelError("OOM", code="memory"), "done", ModelError("OOM", code="memory")])
        self.assertEqual(client.chat([]), "done")
        self.assertEqual(client._options()["num_batch"], 64)
        self.assertEqual(client._options()["num_ctx"], 8192)
        with self.assertRaises(ModelError):
            client.chat([])
        self.assertEqual(client._chat.call_count, 3)

    def test_queued_question_follows_same_run_and_failure_is_visible(self):
        notice = Mock()
        for final in ("complete","failed"):
            agent = SimpleNamespace(state={"run_id":"one"},service=Mock())
            agent.service.call.side_effect = [{"status":"starting"},{"status":"running"},{"status":final}]
            with patch("cli.time.sleep"):
                result = _wait_for_run(agent,"question",notice)
            if final=="complete":
                self.assertIsNone(result)
            else:
                self.assertEqual(result["status"],"error")
            self.assertTrue(all(call.args[1]["run_id"]=="one" for call in agent.service.call.call_args_list))
        self.assertEqual(notice.call_count, 2)

    def test_failed_previous_run_allows_new_analysis(self):
        agent = SimpleNamespace(state={"run_id": "failed"}, service=Mock())
        agent.service.call.return_value = {"status": "failed"}
        self.assertEqual(_wait_for_run(agent, "전체 요약", Mock())["status"], "error")
        self.assertIsNone(_wait_for_run(agent, "이 메모리 분석해줘", Mock()))
        agent.service.call.assert_called_once()

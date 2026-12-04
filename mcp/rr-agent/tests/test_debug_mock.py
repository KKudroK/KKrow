import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from agent.debug_mock import DEBUG_PROGRESS_STAGES, DEBUG_RESPONSES, DebugMockAgent
from mcp_server.config import Config


class DebugMockTests(unittest.TestCase):
    def test_response_presets(self):
        self.assertEqual(DEBUG_RESPONSES, (
            "바보 멍청이 똥입니다.",
            "메롱! 바보 멍청이 똥쟁이~",
            "방금 뭐라고 했어요? 똥 얘기만 들리는데요. 바보!",
            "멍청이 똥! 똥! 똥! 오늘은 그냥 똥입니다.",
            "알겠어요 바보님. 근데 진짜 멍청이 똥이네요.",
        ))

    def test_progress_presets(self):
        self.assertEqual(DEBUG_PROGRESS_STAGES, (
            "바보 생각 굴리는 중…",
            "멍청이 머리 쓰는 중…",
            "똥 싸는 중…",
            "아무 말 고르는 중…",
        ))

    def test_no_consecutive_repeat(self):
        agent = DebugMockAgent(seed=17, delay_s=0)
        previous = None
        for _ in range(30):
            reply = agent.handle("same question")
            self.assertEqual(reply["status"], "ok")
            self.assertIs(reply["debug_mock"], True)
            self.assertIn(reply["message"], DEBUG_RESPONSES)
            self.assertNotEqual(reply["message"], previous)
            previous = reply["message"]
        self.assertTrue(agent.handle("/status")["message"].endswith("Turns: 30"))

    def test_environment_seed_and_zero_delay(self):
        with patch.dict(os.environ, {"KKROW_DEBUG_SEED": "17", "KKROW_DEBUG_DELAY_MS": "0"}):
            from_env = DebugMockAgent()
            explicit = DebugMockAgent(seed=17, delay_s=0)
            self.assertEqual(from_env.delay_s, 0)
            with patch("agent.debug_mock.time.sleep") as sleep:
                for _ in range(10):
                    self.assertEqual(from_env.handle("first"), explicit.handle("second"))
                sleep.assert_not_called()

    def test_delay_units_defaults_and_explicit_overrides(self):
        with patch.dict(os.environ, {"KKROW_DEBUG_SEED": "invalid", "KKROW_DEBUG_DELAY_MS": "125.5"}):
            self.assertEqual(DebugMockAgent().delay_s, 0.1255)
            self.assertEqual(DebugMockAgent(delay_s=0).delay_s, 0)
        for value in ("", "invalid", "-1", "nan", "inf"):
            with self.subTest(value=value), patch.dict(os.environ, {"KKROW_DEBUG_DELAY_MS": value}):
                self.assertEqual(DebugMockAgent().delay_s, 0.55)

    def test_progress_callback(self):
        agent = DebugMockAgent(seed=42, delay_s=0)
        agent.progress = Mock()
        reply = agent.handle("hello")
        self.assertIn(reply["progress_stage"], DEBUG_PROGRESS_STAGES)
        agent.progress.assert_called_once_with(reply["progress_stage"])

    def test_interrupted_delay_leaves_turn_unfinished(self):
        agent = DebugMockAgent(delay_s=1)
        with (
            patch("agent.debug_mock.time.monotonic", return_value=0),
            patch("agent.debug_mock.time.sleep", side_effect=KeyboardInterrupt) as sleep,
            self.assertRaises(KeyboardInterrupt),
        ):
            agent.handle("hello")
        sleep.assert_called_once_with(0.05)
        self.assertIsNone(agent._last_index)
        self.assertTrue(agent.handle("/status")["message"].endswith("Turns: 0"))

    def test_help_status_and_clear(self):
        agent = DebugMockAgent(seed=3, delay_s=0)
        help_reply = agent.handle("  /help\n")
        self.assertEqual(help_reply["status"], "ok")
        self.assertIn("debug mock", help_reply["message"].lower())
        for command in ("/help", "/status", "/clear", "/quit"):
            self.assertIn(command, help_reply["message"])
        status = "Mode: DEBUG (mock)\nBackend: offline random replies (5 presets, EC2 disabled)\nTurns: "
        for turn, question in enumerate(("", "/unknown", "/useful"), start=1):
            self.assertIs(agent.handle(question)["debug_mock"], True)
            self.assertEqual(agent.handle("/status"), {"status": "ok", "message": status + str(turn)})
        agent.state["pending"] = "demo"
        self.assertEqual(agent.handle("/clear"), {"status": "ok", "message": "Conversation cleared."})
        self.assertIsNone(agent._last_index)
        self.assertIsNone(agent.state["pending"])
        self.assertEqual(agent.handle("/status")["message"], status + "0")

    def test_selection_commands_only_change_display_labels(self):
        agent = DebugMockAgent(delay_s=0)
        selections = (("/case", "case_id", "Demo case"), ("/use", "run_id", "Run 7"), ("/pod", "pod", "ns/pod"))
        for command, key, label in selections:
            with self.subTest(command=command):
                self.assertEqual(agent.handle(command)["status"], "ok")
                self.assertIsNone(agent.state[key])
                reply = agent.handle(f"  {command}   {label}  ")
                self.assertEqual(reply["status"], "ok")
                self.assertIn("debug", reply["message"].lower())
                self.assertEqual(agent.state[key], label)
                self.assertIn("debug", agent.handle(command)["message"].lower())
                self.assertEqual(agent.state[key], label)
        self.assertTrue(agent.handle("/status")["message"].endswith("Turns: 0"))

    def test_lifecycle_stays_offline(self):
        with (
            patch("mcp_server.service.Service.__init__", side_effect=AssertionError("service created")),
            patch("agent.router.OllamaClient.__init__", side_effect=AssertionError("model created")),
            patch("subprocess.Popen", side_effect=AssertionError("process launched")),
            patch("socket.socket", side_effect=AssertionError("socket opened")),
        ):
            agent = DebugMockAgent(delay_s=0)
            self.assertEqual(agent.state, {"run_id": None, "case_id": None, "pod": None, "pending": None, "mode": "debug"})
            self.assertIsNone(agent.service)
            self.assertIsNone(agent.model)
            self.assertIsNone(agent.progress)
            self.assertIs(agent.warm_up(), True)
            self.assertEqual(agent.poll_notifications(), [])
            agent.handle("/case display-label")
            self.assertIs(agent.handle("analyze")["debug_mock"], True)
            for consent in (True, False):
                agent.state["pending"] = "test-approval"
                self.assertEqual(agent.resume_approval(consent), {
                    "status": "ok", "message": "Debug mode: approval step skipped.",
                })
                self.assertIsNone(agent.state["pending"])


class ExecutableConfigTests(unittest.TestCase):
    def test_executable_aliases_and_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            config_file = Path(directory) / "settings.toml"
            local = str((config_file.parent / "bin/kkrow").resolve())
            for settings, expected in (
                ("", "rrudrok"),
                ('rrudrok = "legacy"', "legacy"),
                ('kkrow = "kkrow"', "kkrow"),
                ('rrudrok = "./bin/kkrow"', local),
                ('rrudrok = "legacy"\nkkrow = "./bin/kkrow"', local),
            ):
                with self.subTest(settings=settings):
                    config_file.write_text("[paths]\n" + settings, encoding="utf-8")
                    paths = Config.load(config_file).paths
                    self.assertEqual(paths.rrudrok, expected)
                    self.assertEqual(paths.kkrow, expected)


if __name__ == "__main__":
    unittest.main()

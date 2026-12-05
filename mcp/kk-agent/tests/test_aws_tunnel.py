import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from mcp_server import aws_tunnel


class SessionManagerTests(unittest.TestCase):
    def setUp(self):
        self.settings = {"target": "i-123456789abcdef01", "region": "ap-northeast-2",
                         "document": "ModelSession", "profile": "team-profile"}
        self.config = SimpleNamespace(model=SimpleNamespace(
            ssm=self.settings, placement="remote", host="http://127.0.0.1:11434"))

    def test_session_values_are_separate_arguments(self):
        self.assertEqual(aws_tunnel._aws_command(self.settings),
                         ["aws", "--profile", "team-profile", "--region", "ap-northeast-2",
                          "--no-cli-pager", "ssm"])
        for bad in ("i-123456789", "--profile", "i-00000000 "):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                aws_tunnel._aws_command({**self.settings, "target": bad})

    def test_wait_for_boot_and_restore_host_after_caller_failure(self):
        attempts = []
        @contextmanager
        def session(command, settings):
            attempts.append(settings["target"])
            if len(attempts) == 1:
                raise aws_tunnel._Starting
            yield "http://127.0.0.1:53420"

        before = self.config.model.host
        with patch.object(aws_tunnel, "_session", session), patch.object(aws_tunnel.time, "sleep"):
            with self.assertRaisesRegex(RuntimeError, "question interrupted"):
                with aws_tunnel.model_tunnel(self.config):
                    self.assertEqual(self.config.model.host, "http://127.0.0.1:53420")
                    raise RuntimeError("question interrupted")
        self.assertEqual(len(attempts), 2)
        self.assertEqual(self.config.model.host, before)

    def test_local_placement_never_opens_aws(self):
        self.config.model.placement = "local"
        with patch.object(aws_tunnel, "_session") as session:
            with self.assertRaises(ValueError), aws_tunnel.model_tunnel(self.config):
                self.fail("unexpected session")
            session.assert_not_called()

    def test_ollama_client_picks_up_model_tunnel_host(self):
        from agent.router import OllamaClient

        self.config.model.name = "gpt-oss:20b"
        client = OllamaClient(self.config.model)
        self.assertEqual(client.url, "http://127.0.0.1:11434/api/chat")

        @contextmanager
        def session(_command, _settings):
            yield "http://127.0.0.1:53421"

        with patch.object(aws_tunnel, "_session", session):
            with aws_tunnel.model_tunnel(self.config):
                self.assertEqual(client.url, "http://127.0.0.1:53421/api/chat")
                self.assertEqual(client.generate_url, "http://127.0.0.1:53421/api/generate")
        self.assertEqual(client.url, "http://127.0.0.1:11434/api/chat")

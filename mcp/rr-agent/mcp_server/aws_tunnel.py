"""Open a private Ollama endpoint using the user's AWS CLI login."""
from __future__ import annotations

from contextlib import contextmanager
import os
import queue
import re
import subprocess
import threading
import time
from urllib import request


def _aws_command(settings):
    required = {
        "target": r"i-(?:[a-f0-9]{8}|[a-f0-9]{17})",
        "region": r"[a-z0-9-]{3,32}",
        "document": r"[A-Za-z0-9_./-]{3,128}",
    }
    optional = {"profile": r"[\w.-]{1,128}", "wsl_distribution": r"[\w.-]{1,128}"}
    if not isinstance(settings, dict) or settings.keys() - (required.keys() | optional.keys()):
        raise ValueError("Invalid model.ssm settings")
    for key, pattern in (required | optional).items():
        if key in optional and key not in settings:
            continue
        value = settings.get(key)
        if not isinstance(value, str) or not re.fullmatch(pattern, value) or value.startswith("-"):
            raise ValueError(f"Invalid model.ssm.{key}")
    aws = ["aws"]
    if "wsl_distribution" in settings:
        if os.name != "nt":
            raise ValueError("wsl_distribution requires Windows")
        # Only constant shell text is evaluated. All profile and session values are argv.
        aws = ["wsl.exe", "-d", settings["wsl_distribution"], "--exec", "sh", "-c",
               'export PATH="$HOME/.local/bin:$PATH"; exec aws "$@"', "rrudrok"]
    if "profile" in settings:
        aws += ["--profile", settings["profile"]]
    return [*aws, "--region", settings["region"], "--no-cli-pager", "ssm"]


def _drain(pipe, lines, opened):
    with pipe:
        for line in pipe:
            if not opened.is_set():
                lines.put(line)
    lines.put(None)


class _Starting(Exception):
    pass


@contextmanager
def _session(aws, settings):
    argv = [*aws, "start-session", "--target", settings["target"], "--document-name",
            settings["document"], "--parameters", "localPortNumber=0"]
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace")
    session_id = None
    lines = queue.Queue()
    opened = threading.Event()
    threading.Thread(target=_drain, args=(process.stdout, lines, opened), daemon=True).start()
    deadline = time.monotonic() + 60
    try:
        while True:
            try:
                line = lines.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                raise RuntimeError("AWS did not open the tunnel within 60 seconds") from None
            if line is None:
                raise RuntimeError("AWS tunnel closed during startup. Check the AWS CLI and Session Manager plugin.")
            if "TargetNotConnected" in line:
                raise _Starting
            if any(term in line.lower() for term in ("expired", "credentials", "aws login", "accessdenied", "not authorized")):
                raise RuntimeError("AWS sign-in or access is required. Renew the configured AWS CLI profile and check its tunnel permissions.")
            match = re.search(r"Starting session with SessionId:\s*([A-Za-z0-9_.@+=,-]+)", line)
            if match:
                session_id = match[1]
            match = re.search(r"Port (\d+) opened for sessionId", line)
            if session_id and match and 0 < int(match[1]) <= 65535:
                opened.set()
                break
        host = f"http://127.0.0.1:{match[1]}"
        # SSM can accept sessions a little before the boot-time inference service is listening.
        from agent.router import _NoRedirect
        http = request.build_opener(request.ProxyHandler({}), _NoRedirect())
        deadline = time.monotonic() + 90
        while True:
            try:
                with http.open(host + "/api/version", timeout=3):
                    break
            except OSError:
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("The AWS tunnel opened but the model service is unavailable.") from None
                time.sleep(1)
        yield host
    finally:
        if session_id:
            try:
                subprocess.run([*aws, "terminate-session", "--session-id", session_id],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=8)
            except (OSError, subprocess.TimeoutExpired):
                pass
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


@contextmanager
def model_tunnel(config):
    """Use a separate, OS-assigned local port for each authenticated session."""
    settings = config.model.ssm
    if getattr(config.model, "placement", "local") != "remote":
        raise ValueError("model.ssm requires model.placement = remote")
    aws = _aws_command(settings)
    deadline = time.monotonic() + 180
    while True:
        try:
            with _session(aws, settings) as host:
                previous_host = config.model.host
                config.model.host = host
                try:
                    yield
                finally:
                    config.model.host = previous_host
                return
        except _Starting:
            if time.monotonic() > deadline:
                raise RuntimeError("EC2 is not ready. Check that the instance is running and its SSM agent is online.") from None
            time.sleep(5)

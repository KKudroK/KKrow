#!/usr/bin/env python3
"""Read-only Linux deployment inventory. Never reads credential values."""
from __future__ import annotations

import argparse
import json
import os
import platform
from pathlib import Path
import shutil
import shlex
import subprocess
import sys
import urllib.error
import urllib.request


def command(argv, timeout=8):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, shell=False)
        return {"exit_code": result.returncode, "stdout": result.stdout[-4096:].strip(), "stderr": result.stderr[-1024:].strip()}
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"exit_code": None, "error": type(exc).__name__}


def nearest_existing(path):
    path = Path(path).absolute()
    while not path.exists() and path != path.parent:
        path = path.parent
    return path


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def ollama_json(endpoint):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open("http://127.0.0.1:11434" + endpoint, timeout=4) as response:
            data = response.read(1024 * 1024 + 1)
        if len(data) > 1024 * 1024:
            return {"error": "response_too_large"}
        return json.loads(data)
    except (OSError, ValueError, urllib.error.URLError) as exc:
        return {"error": type(exc).__name__}


def inventory(source, data_root, rrudrok, model):
    release = {}
    os_release = Path("/etc/os-release")
    if os_release.exists():
        for line in os_release.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            if key in {"ID", "VERSION_ID", "VERSION_CODENAME", "PRETTY_NAME"}:
                release[key] = value.strip('"')
    memory = {}
    meminfo = Path("/proc/meminfo")
    if meminfo.exists():
        for line in meminfo.read_text().splitlines():
            key, _, value = line.partition(":")
            if key in {"MemTotal", "MemAvailable", "SwapTotal", "SwapFree"}:
                memory[key] = int(value.split()[0]) * 1024
    disk = shutil.disk_usage(nearest_existing(data_root))
    conflicts = {}
    for name in ("docker.io", "docker-compose", "docker-compose-v2", "docker-doc", "docker-buildx", "podman-docker", "containerd", "runc"):
        check = command(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", name])
        if check.get("exit_code") == 0 and check.get("stdout", "").startswith("ii"):
            conflicts[name] = "installed"
    python_candidates = {}
    for name in ("python3.13", "python3.12", "python3.11", "python3"):
        executable = shutil.which(name)
        if executable:
            python_candidates[name] = command([executable, "-c", "import sys;print('.'.join(map(str,sys.version_info[:3])))"])
    listeners = command(["ss", "-H", "-ltn"])
    ollama_listeners = [line for line in listeners.get("stdout", "").splitlines() if ":11434" in line]
    loopback_only = bool(ollama_listeners) and all(
        len(line.split()) >= 4 and line.split()[3] in ("127.0.0.1:11434", "[::1]:11434")
        for line in ollama_listeners
    )
    environment = command(["systemctl", "show", "ollama", "--property=Environment", "--value"])
    try:
        env = dict(item.split("=", 1) for item in shlex.split(environment.get("stdout", "")) if "=" in item)
    except ValueError:
        env = {}
    tags = ollama_json("/api/tags")
    models = [{"name": row.get("name"), "size": row.get("size")} for row in tags.get("models", [])] if isinstance(tags, dict) else []
    version = ollama_json("/api/version")
    rrudrok_version = command([rrudrok, "--version"])
    docker_version = command(["docker", "version", "--format", "{{json .}}"])
    sandbox_image = command(["docker", "image", "inspect", "rr-codeact-runner:1", "--format", "{{.Id}}"])
    checks = {
        "linux": platform.system() == "Linux",
        "ubuntu": release.get("ID") == "ubuntu",
        "source_present": (source / "pyproject.toml").is_file() and (source / "sandbox" / "Dockerfile").is_file(),
        "python311_or_newer": sys.version_info >= (3, 11),
        "rrudrok_available": rrudrok_version.get("exit_code") == 0,
        "docker_cli": shutil.which("docker") is not None,
        "docker_daemon": docker_version.get("exit_code") == 0,
        "sandbox_image_present": sandbox_image.get("exit_code") == 0,
        "ollama_cli": shutil.which("ollama") is not None,
        "ollama_api": isinstance(version, dict) and isinstance(version.get("version"), str),
        "ollama_loopback_only": loopback_only,
        "ollama_cloud_disabled": env.get("OLLAMA_NO_CLOUD") == "1",
        "model_present": any(row.get("name") == model for row in models),
        "disk_4gib_available": disk.free >= 4 * 1024**3,
        "memory_2gib_available": memory.get("MemAvailable", 0) >= 2 * 1024**3,
    }
    # Resource checks are conservative deployment budgets, not claimed model minima.
    return {
        "read_only": True, "host": platform.node(), "os": release,
        "architecture": platform.machine(), "kernel": platform.release(), "cpu_count": os.cpu_count(),
        "python": sys.version.split()[0], "python_candidates": python_candidates,
        "memory": memory, "disk": {"total": disk.total, "free": disk.free, "used": disk.used},
        "k3s": {name: command(["systemctl", "is-active", name]).get("stdout") for name in ("k3s", "k3s-agent", "containerd")},
        "conflicting_docker_packages": conflicts,
        "rrudrok": rrudrok_version,
        "docker": docker_version, "sandbox_image": sandbox_image,
        "ollama_version": version, "models": models,
        "ollama_listeners": ollama_listeners, "checks": checks,
        "ready": all(checks.values()),
        "note": "No installation, service changes, model generation, dump capture or analysis was performed.",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--data-root", type=Path, default=Path("/data/rr-agent"))
    parser.add_argument("--rrudrok", default="rrudrok")
    parser.add_argument("--model", default="gpt-oss:20b")
    parser.add_argument("--require-ready", action="store_true")
    args = parser.parse_args()
    report = inventory(args.source.resolve(), args.data_root, args.rrudrok, args.model)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 1 if args.require_ready and not report["ready"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

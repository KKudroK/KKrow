#!/usr/bin/env python3
"""Transfer a local ZIP through SSM, or run one bounded shell command.

Intended for AWS CloudShell with its existing boto3 credential provider chain.
No credentials are read directly, exported, or embedded in remote commands.
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shlex
import stat
import sys
import threading
import time
import uuid
import zipfile

CHUNK_BYTES = 16 * 1024
MAX_COMMAND_BYTES = 24 * 1024
TERMINAL = {"Success", "Cancelled", "TimedOut", "Failed"}


def checked_members(archive: zipfile.ZipFile) -> None:
    """Reject path traversal, duplicate entries, and link/device entries locally."""
    seen: set[str] = set()
    for entry in archive.infolist():
        path = PurePosixPath(entry.filename)
        mode = (entry.external_attr >> 16) & 0xFFFF
        if (
            not entry.filename
            or "\\" in entry.filename
            or path.is_absolute()
            or ".." in path.parts
            or not path.parts
            or ":" in path.parts[0]
            or stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR)
        ):
            raise ValueError(f"Unsafe ZIP member: {entry.filename!r}")
        normalized = str(path)
        if normalized in seen:
            raise ValueError(f"Duplicate ZIP member: {entry.filename!r}")
        seen.add(normalized)


class Remote:
    def __init__(self, args: argparse.Namespace):
        # Import here so --help and local validation do not require boto3.
        import boto3
        from botocore.config import Config

        self.client = boto3.client(
            "ssm",
            region_name=args.region,
            config=Config(
                retries={"mode": "standard", "total_max_attempts": 8},
                connect_timeout=10,
                read_timeout=30,
                max_pool_connections=max(10, args.workers * 2),
            ),
        )
        self.instance = args.instance
        self.poll = args.poll_interval
        self.wait_timeout = args.wait_timeout
        self.execution_timeout = args.execution_timeout
        self.command_ids: list[str] = []
        self.lock = threading.Lock()

    def run(self, command: str, label: str, *, show_output: bool = False) -> dict:
        from botocore.exceptions import ClientError

        if len(command.encode("utf-8")) > MAX_COMMAND_BYTES:
            raise ValueError(f"{label}: command exceeds conservative 24 KiB limit")
        response = self.client.send_command(
            InstanceIds=[self.instance],
            DocumentName="AWS-RunShellScript",
            Comment=("rr-agent " + label)[:100],
            TimeoutSeconds=120,
            Parameters={
                "commands": [command],
                "executionTimeout": [str(self.execution_timeout)],
            },
        )
        command_id = response["Command"]["CommandId"]
        with self.lock:
            self.command_ids.append(command_id)
        if show_output:
            print(json.dumps({"label": label, "command_id": command_id, "status": "Submitted"}), flush=True)
        deadline = time.monotonic() + self.wait_timeout
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"{label}: local wait deadline exceeded; command {command_id} "
                    "may still be running. Remote staging is preserved."
                )
            try:
                result = self.client.get_command_invocation(
                    CommandId=command_id, InstanceId=self.instance
                )
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvocationDoesNotExist":
                    raise
                time.sleep(self.poll)
                continue
            status = result["Status"]
            if status in TERMINAL:
                if show_output or status != "Success" or result.get("ResponseCode") != 0:
                    self.print_result(label, result)
                if status != "Success" or result.get("ResponseCode") != 0:
                    raise RuntimeError(f"{label}: {status}, command {command_id}")
                return result
            time.sleep(self.poll)

    @staticmethod
    def print_result(label: str, result: dict) -> None:
        print(
            json.dumps(
                {
                    "label": label,
                    "command_id": result["CommandId"],
                    "status": result["Status"],
                    "response_code": result.get("ResponseCode"),
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
        for field, stream in (("StandardOutputContent", sys.stdout), ("StandardErrorContent", sys.stderr)):
            if result.get(field):
                print(result[field], file=stream, end="" if result[field].endswith("\n") else "\n", flush=True)
        for field in ("StandardOutputUrl", "StandardErrorUrl"):
            if result.get(field):
                print(f"{field}: {result[field]}", flush=True)


def upload(args: argparse.Namespace) -> None:
    source = Path(args.zip_path)
    if not source.is_file():
        raise ValueError(f"ZIP file does not exist: {source}")
    if not args.dest.startswith("/") or args.dest == "/" or ".." in PurePosixPath(args.dest).parts:
        raise ValueError("--dest must name a new absolute directory without '..'")
    with zipfile.ZipFile(source) as archive:
        checked_members(archive)
    payload = source.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()
    chunks = [payload[i : i + CHUNK_BYTES] for i in range(0, len(payload), CHUNK_BYTES)]
    if not chunks:
        raise ValueError("Empty ZIP payload")
    stage = "/var/tmp/rr-agent-upload-" + uuid.uuid4().hex
    remote = Remote(args)
    # mkdir fails on collision; no overwrite or deletion of an existing directory.
    setup = (
        "set -eu\numask 077\n"
        f"test ! -e {shlex.quote(args.dest)}\n"
        f"test ! -L {shlex.quote(args.dest)}\n"
        f"mkdir -- {shlex.quote(stage)}\n"
        "command -v python3 >/dev/null\ncommand -v base64 >/dev/null\n"
    )
    remote.run(setup, "prepare upload")
    print(f"Uploading {source.name}: {len(payload)} bytes, {len(chunks)} chunks, staging={stage}", flush=True)
    completed = 0

    def send_part(index: int) -> None:
        encoded = base64.b64encode(chunks[index]).decode("ascii")
        target = f"{stage}/part{index:06d}"
        command = (
            "set -eu\numask 077\nset -C\n"
            f"base64 -d > {shlex.quote(target)} <<'RR_AGENT_BASE64'\n"
            f"{encoded}\nRR_AGENT_BASE64\n"
        )
        remote.run(command, f"upload part {index + 1}/{len(chunks)}")

    # Keep only one wave in flight, so failure stops submission immediately.
    # Already submitted commands finish before returning; partial staging is retained.
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        pending: dict[concurrent.futures.Future, int] = {}
        next_part = 0
        failure: BaseException | None = None
        while (next_part < len(chunks) or pending) and failure is None:
            while next_part < len(chunks) and len(pending) < args.workers:
                pending[pool.submit(send_part, next_part)] = next_part
                next_part += 1
            ready, _ = concurrent.futures.wait(pending, return_when=concurrent.futures.FIRST_COMPLETED)
            for future in ready:
                index = pending.pop(future)
                try:
                    future.result()
                    completed += 1
                    if completed % 10 == 0 or completed == len(chunks):
                        print(f"Parts complete: {completed}/{len(chunks)}", flush=True)
                except BaseException as exc:
                    failure = exc
                    print(f"FAILED part {index + 1}: {exc}; stopping new submissions", file=sys.stderr, flush=True)
                    break
        if failure is not None:
            for future in pending:
                future.cancel()
            # Collect current task results; never extract after a failed upload.
            for future in pending:
                if not future.cancelled():
                    try:
                        future.result()
                    except BaseException as exc:
                        print(f"In-flight part ended: {exc}", file=sys.stderr, flush=True)
            raise RuntimeError(f"Upload incomplete; staging retained at {stage}") from failure

    # Validation and extraction happen together, after all part commands succeeded.
    # The remote repeats all path/link checks rather than trusting local validation.
    extraction = f"""set -eu
umask 077
python3 - <<'RR_AGENT_EXTRACT'
import hashlib, json, os, pathlib, shutil, stat, zipfile
stage = pathlib.Path({stage!r})
dest = pathlib.Path({args.dest!r})
expected_hash = {digest!r}
expected_size = {len(payload)}
part_count = {len(chunks)}
archive_path = stage / 'payload.zip'
h = hashlib.sha256()
with archive_path.open('xb') as out:
    for index in range(part_count):
        with (stage / ('part%06d' % index)).open('rb') as part:
            while True:
                block = part.read(1024 * 1024)
                if not block: break
                h.update(block); out.write(block)
    out.flush(); os.fsync(out.fileno())
if archive_path.stat().st_size != expected_size or h.hexdigest() != expected_hash:
    raise SystemExit('ZIP size/SHA-256 mismatch; refusing extraction')
if os.path.lexists(dest): raise SystemExit('Destination already exists; refusing overwrite')
with zipfile.ZipFile(archive_path) as archive:
    seen = set()
    for entry in archive.infolist():
        p = pathlib.PurePosixPath(entry.filename)
        mode = (entry.external_attr >> 16) & 0xffff
        if (not entry.filename or '\\\\' in entry.filename or p.is_absolute() or '..' in p.parts
            or not p.parts or ':' in p.parts[0] or stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR)):
            raise SystemExit('Unsafe ZIP member: ' + repr(entry.filename))
        if str(p) in seen: raise SystemExit('Duplicate ZIP member: ' + repr(entry.filename))
        seen.add(str(p))
    dest.mkdir(mode=0o700)
    for entry in archive.infolist():
        target = dest.joinpath(*pathlib.PurePosixPath(entry.filename).parts)
        if entry.is_dir():
            target.mkdir(mode=0o755, parents=True, exist_ok=True)
            continue
        target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        mode = 0o755 if ((entry.external_attr >> 16) & 0o111) else 0o644
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(fd, 'wb') as out, archive.open(entry) as inp:
            shutil.copyfileobj(inp, out)
print(json.dumps({{'status':'verified_and_extracted','dest':str(dest),'zip_sha256':h.hexdigest(),'bytes':expected_size,'staging_retained':str(stage)}}))
RR_AGENT_EXTRACT
"""
    remote.run(extraction, "verify and extract ZIP", show_output=True)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("zip_path", nargs="?", help="local ZIP to transfer (upload mode)")
    p.add_argument("--instance", required=True, help="existing managed EC2 instance ID")
    p.add_argument("--region", required=True)
    p.add_argument("--dest", default="/opt/rr-agent-20261124", help="new remote extraction directory")
    commands = p.add_mutually_exclusive_group()
    commands.add_argument("--command-file", type=Path, help="local UTF-8 Bash script to run instead of upload")
    commands.add_argument("--shell-command", help="Bash text to run instead of upload")
    p.add_argument("--workers", type=int, default=4, choices=range(1, 5))
    p.add_argument("--execution-timeout", type=int, default=900, help="SSM execution limit, seconds (30..172800)")
    p.add_argument("--wait-timeout", type=int, default=1080, help="local wait limit per command, seconds")
    p.add_argument("--poll-interval", type=float, default=1.0, help="poll interval, 0.25..10 seconds")
    return p


def main() -> int:
    p = parser()
    args = p.parse_args()
    command_mode = args.command_file is not None or args.shell_command is not None
    if bool(args.zip_path) == command_mode:
        p.error("provide exactly one ZIP, --command-file, or --shell-command")
    if not 30 <= args.execution_timeout <= 172800:
        p.error("--execution-timeout must be 30..172800")
    if args.wait_timeout <= 0 or not 0.25 <= args.poll_interval <= 10:
        p.error("invalid polling/wait interval")
    try:
        if command_mode:
            text = args.command_file.read_text(encoding="utf-8-sig") if args.command_file else args.shell_command
            delimiter = "RR_AGENT_BASH_" + uuid.uuid4().hex
            command = f"bash -s <<'{delimiter}'\n{text}\n{delimiter}\n"
            Remote(args).run(command, "run shell command", show_output=True)
        else:
            upload(args)
        return 0
    except KeyboardInterrupt:
        print("Interrupted locally; submitted SSM commands may still run. No remote evidence was deleted.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

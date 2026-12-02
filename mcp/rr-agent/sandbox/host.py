"""Host-side Docker lifecycle and allowlisted, run-scoped tool relay.

Build the image explicitly with ``docker build -t rr-codeact-runner:1 sandbox``.
Generated Python is sent only to the isolated container's stdin. There is no
host exec/eval, source mount, Docker socket mount, or local execution fallback.
"""

from __future__ import annotations

import hashlib
import json
import queue
import subprocess
import threading
import time
import uuid
from collections.abc import Callable

_TOOLS = frozenset({"get_result", "find_rows", "extract_iocs", "get_evidence"})
_MAX_LINE = 64 * 1024
_MAX_RESPONSE = 1024 * 1024
_MAX_SOURCE = 64 * 1024


class _Denied(ValueError):
    pass


def _deadline_call(function, deadline):
    """Bound waiting even if a pipe or read-only host tool stalls."""
    done = queue.Queue(maxsize=1)

    def work():
        try:
            done.put((True, function()))
        except Exception as exc:
            done.put((False, exc))

    threading.Thread(target=work, daemon=True).start()
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Sandbox deadline exceeded")
    try:
        success, value = done.get(timeout=remaining)
    except queue.Empty as exc:
        raise TimeoutError("Sandbox deadline exceeded") from exc
    if not success:
        raise value
    return value


class CodeActSandbox:
    def __init__(self, image="rr-codeact-runner:1", timeout_s=60, max_calls=30,
                 output_bytes=4096, docker="docker"):
        if timeout_s <= 0 or max_calls < 0 or output_bytes < 1:
            raise ValueError("Invalid sandbox resource limits")
        if not isinstance(image, str) or not image or image.startswith("-"):
            raise ValueError("Invalid Docker image")
        self.image = image
        self.timeout_s = timeout_s
        self.max_calls = max_calls
        self.output_bytes = output_bytes
        self.docker = docker

    def execute(self, code: str, run_id: str,
                call_tool: Callable[[str, dict], dict]) -> dict:
        if not isinstance(code, str) or len(code.encode("utf-8")) > _MAX_SOURCE:
            raise ValueError("Code must be a string of at most 65536 UTF-8 bytes")
        if not isinstance(run_id, str) or not run_id:
            raise ValueError("run_id is required")
        deadline = time.monotonic() + self.timeout_s
        code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
        container = "rr-codeact-" + uuid.uuid4().hex
        args = [
            self.docker, "run", "--rm", "--pull=never", "--name", container, "--interactive",
            "--network=none", "--read-only", "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m", "--user", "65534:65534",
            "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
            "--memory=512m", "--cpus=1", "--pids-limit=64",
            "--workdir", "/tmp", self.image,
        ]
        output = bytearray()
        tool_calls = []
        seen_ids = set()
        status, error = "error", None
        process = None
        stopped = threading.Event()
        events = queue.Queue(maxsize=32)
        truncated = False

        def append_output(data):
            nonlocal truncated
            available = self.output_bytes - len(output)
            output.extend(data[:max(0, available)])
            if len(data) > available:
                truncated = True

        def pump(stream, source):
            try:
                while not stopped.is_set():
                    line = stream.readline(_MAX_LINE + 1)
                    item = (source, line)
                    while not stopped.is_set():
                        try:
                            events.put(item, timeout=0.1)
                            break
                        except queue.Full:
                            continue
                    if not line:
                        return
            except (OSError, ValueError):
                pass

        def send(value):
            encoded = (json.dumps(value, ensure_ascii=True,
                                  allow_nan=False) + "\n").encode("utf-8")
            if len(encoded) > _MAX_RESPONSE:
                raise _Denied("Tool response exceeds 1 MiB relay limit")

            def write():
                process.stdin.write(encoded)
                process.stdin.flush()

            _deadline_call(write, deadline)

        try:
            process = subprocess.Popen(args, stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, shell=False)
            for stream, source in ((process.stdout, "stdout"),
                                   (process.stderr, "stderr")):
                threading.Thread(target=pump, args=(stream, source),
                                 daemon=True).start()
            send({"code": code, "run_id": run_id})
            done_status = None
            eof = set()
            while len(eof) < 2:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Sandbox deadline exceeded")
                try:
                    source, line = events.get(timeout=min(remaining, 0.1))
                except queue.Empty:
                    continue
                if not line:
                    eof.add(source)
                    continue
                if len(line) > _MAX_LINE:
                    raise _Denied("Sandbox output/protocol line exceeds 64 KiB")
                if source == "stdout" and line.startswith(b"@@TOOL "):
                    request = json.loads(line[7:])
                    if not isinstance(request, dict):
                        raise _Denied("Tool request must be an object")
                    name = request.get("name")
                    arguments = request.get("arguments")
                    request_id = request.get("id")
                    if name not in _TOOLS:
                        raise _Denied("Tool is not allowed in CodeAct")
                    if not isinstance(arguments, dict):
                        raise _Denied("Tool arguments must be an object")
                    if type(request_id) not in (str, int) or request_id in seen_ids:
                        raise _Denied("Invalid or repeated tool request id")
                    if len(tool_calls) >= self.max_calls:
                        raise _Denied("Sandbox tool-call budget exceeded")
                    if arguments.get("run_id", run_id) != run_id:
                        raise _Denied("Cross-run tool access denied")
                    arguments = dict(arguments, run_id=run_id)
                    seen_ids.add(request_id)
                    call = {"id": request_id, "name": name,
                            "arguments": arguments}
                    tool_calls.append(call)
                    result = _deadline_call(lambda: call_tool(name, arguments), deadline)
                    result_json = json.dumps(result, sort_keys=True,
                                             ensure_ascii=True, allow_nan=False)
                    call["result_sha256"] = hashlib.sha256(
                        result_json.encode("utf-8")).hexdigest()
                    send({"id": request_id, "ok": True, "result": result})
                elif source == "stdout" and line.startswith(b"@@DONE "):
                    if done_status is not None:
                        raise _Denied("Repeated sandbox completion record")
                    completion = json.loads(line[7:])
                    if completion.get("code_sha256") != code_hash:
                        raise _Denied("Sandbox source hash mismatch")
                    done_status = completion.get("status")
                    if done_status not in ("ok", "error"):
                        raise _Denied("Invalid sandbox completion status")
                else:
                    append_output(line)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Sandbox deadline exceeded")
            exit_code = process.wait(timeout=remaining)
            if exit_code == 0 and done_status is not None:
                status = done_status
            else:
                error = "Docker runner exited without a valid completion record"
        except FileNotFoundError:
            status, error = "unavailable", "Docker executable is unavailable; no host fallback"
        except (TimeoutError, subprocess.TimeoutExpired):
            status, error = "timeout", "Sandbox deadline exceeded"
        except _Denied as exc:
            status, error = "denied", str(exc)
        except Exception as exc:
            # Tool exceptions may contain credential values or backend paths.
            # Keep them out of both model output and returned audit metadata.
            status, error = "error", f"Sandbox relay failed: {type(exc).__name__}"
        finally:
            stopped.set()
            if process is not None:
                if process.poll() is None:
                    process.kill()
                    try:
                        process.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        pass
                for stream in (process.stdin, process.stdout, process.stderr):
                    try:
                        stream.close()
                    except (OSError, ValueError):
                        pass
                if status != "ok":
                    try:
                        subprocess.run([self.docker, "rm", "--force", container],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                       timeout=5, check=False, shell=False)
                    except (OSError, subprocess.SubprocessError):
                        pass
        decoded = output.decode("utf-8", errors="replace")
        # Replacement characters can use more UTF-8 bytes than the original
        # invalid byte; retain the byte budget in the returned text as well.
        decoded = decoded.encode("utf-8")[:self.output_bytes].decode("utf-8", errors="ignore")
        result = {"output": decoded,
                  "tool_calls": tool_calls, "status": status,
                  "code_sha256": code_hash, "output_truncated": truncated}
        if error:
            result["error"] = error
        canonical = json.dumps(result, sort_keys=True, ensure_ascii=True,
                               allow_nan=False).encode("utf-8")
        result["result_sha256"] = hashlib.sha256(canonical).hexdigest()
        return result

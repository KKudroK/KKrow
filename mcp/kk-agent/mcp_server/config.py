from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit
import re
import tomllib


def identifier(value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value) or ".." in value:
        raise ValueError("Invalid opaque case/run identifier")
    return value


def confined(root: Path, path: Path, *, must_exist: bool = False) -> Path:
    root = root.resolve()
    resolved = path.resolve(strict=must_exist)
    if not resolved.is_relative_to(root) or resolved == root:
        raise ValueError("Path is outside the configured root")
    # Reject symlink components even if their target happens to be within root.
    current = path.absolute()
    while current != root and current != current.parent:
        if current.is_symlink() or (hasattr(current, "is_junction") and current.is_junction()):
            raise ValueError("Symlinks and junctions are not allowed")
        current = current.parent
    return resolved


@dataclass
class Config:
    source: Path
    paths: SimpleNamespace
    model: SimpleNamespace
    limits: SimpleNamespace
    sandbox: SimpleNamespace
    cases: dict = field(default_factory=dict)
    runs: dict = field(default_factory=dict)
    memory: SimpleNamespace = field(default_factory=lambda: SimpleNamespace(
        reserve_mib=1536, analysis_mib=8192, dedicated_ollama=False, max_parallel_nodes=None))
    # How questions are answered: "react" (the model reads tools step by step,
    # agent/react.py) or "classic" (router → screens plan → cells).
    agent: SimpleNamespace = field(default_factory=lambda: SimpleNamespace(mode="react"))

    @classmethod
    def load(cls, source: str | Path) -> "Config":
        source = Path(source).resolve()
        with source.open("rb") as f:
            raw = tomllib.load(f)
        base = source.parent
        defaults = dict(dumps="data/dumps", runs="data/runs", reports="data/reports", state="data/state")
        defaults.update(raw.get("paths", {}))
        paths = {k: (base / v).resolve() for k, v in defaults.items() if k not in ("kkrow", "rrudrok")}
        executable = defaults.get("kkrow", defaults.get("rrudrok", "kkrow"))
        if "/" in executable or "\\" in executable:
            executable = str((base / executable).resolve())
        paths["kkrow"] = paths["rrudrok"] = executable
        roots = [paths[k] for k in ("dumps", "runs", "reports", "state")]
        for i, a in enumerate(roots):
            for b in roots[i + 1:]:
                if a.is_relative_to(b) or b.is_relative_to(a):
                    raise ValueError("Dump, run, report and state directories must not overlap")
        # GPU profile (g6e: L40S 48 GB): the model thinks before it answers
        # (reasoning), and the thinking needs room next to the router prompt.
        model = dict(name="gpt-oss:20b",host="http://127.0.0.1:11434",temperature=0,num_ctx=65536,confidence_threshold=0.6,
                     model_answer=True,reasoning="medium")
        model.update(raw.get("model", {}))
        if model["reasoning"] not in ("off", "low", "medium", "high"):
            raise ValueError("model.reasoning must be off, low, medium or high")
        if model.get("placement", "local") not in ("local", "remote"):
            raise ValueError("model.placement must be local or remote")
        host = urlsplit(model["host"])
        if host.hostname not in ("localhost", "127.0.0.1", "::1") or host.scheme not in ("http", "https") or host.username or host.password:
            raise ValueError("Ollama must use a local loopback endpoint")
        limits = dict(query_timeout_s=60,analysis_timeout_s=3600,max_rows=100,result_bytes=12000,raw_result_bytes=16777216,approval_ttl_s=300)
        limits.update(raw.get("limits", {}))
        for k, v in limits.items():
            if type(v) is not int or v < 1:
                raise ValueError(f"Invalid positive integer limit: {k}")
        sandbox = dict(image="rr-codeact-runner:1",timeout_s=60,max_calls=30,max_iterations=8,output_bytes=4096)
        sandbox.update(raw.get("sandbox", {}))
        for key, cap in {"timeout_s":60,"max_calls":30,"max_iterations":8,"output_bytes":4096}.items():
            value = sandbox[key]
            if type(value) is not int or not 1 <= value <= cap:
                raise ValueError(f"Sandbox {key} must be between 1 and {cap}")
        cases = {}
        for key, value in raw.get("cases", {}).items():
            cases[identifier(key)] = (base / value["case_file"]).resolve()
        runs = {}
        for key, value in raw.get("runs", {}).items():
            runs[identifier(key)] = (base / value["path"]).resolve()
        config = cls(source, SimpleNamespace(**paths), SimpleNamespace(**model), SimpleNamespace(**limits), SimpleNamespace(**sandbox), cases, runs)
        for key, value in raw.get("memory", {}).items():
            if key == "dedicated_ollama" and type(value) is bool:
                config.memory.dedicated_ollama = value
            elif key in ("reserve_mib", "analysis_mib", "max_parallel_nodes") and type(value) is int and value > 0:
                setattr(config.memory, key, value)
            else:
                raise ValueError(f"Invalid memory policy: {key}")
        agent = raw.get("agent", {})
        if set(agent) - {"mode"} or agent.get("mode", "react") not in ("react", "classic"):
            raise ValueError("agent.mode must be react or classic")
        config.agent.mode = agent.get("mode", "react")
        return config


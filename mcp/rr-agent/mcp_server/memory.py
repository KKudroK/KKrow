"""Admission of local model calls and detached analysis workers."""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import sqlite3
import sys
import time
from urllib import request
from urllib.parse import urlsplit

MIB = 1024 ** 2


@dataclass(frozen=True)
class Capacity:
    available: int
    commit_free: int | None

    def fits(self, budget):
        return self.available >= budget and (self.commit_free is None or self.commit_free >= budget)


def capacity():
    if sys.platform == "win32":
        from ctypes import wintypes
        class Performance(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD)] + [(name, ctypes.c_size_t) for name in
                ("commit", "limit", "peak", "physical", "available", "cache", "kernel", "paged", "nonpaged", "page")] + [
                (name, wintypes.DWORD) for name in ("handles", "processes", "threads")]
        data = Performance()
        if ctypes.windll.psapi.GetPerformanceInfo(ctypes.byref(data), ctypes.sizeof(data)):
            return Capacity(data.available * data.page, (data.limit - data.commit) * data.page)
    elif sys.platform.startswith("linux"):
        try:
            info = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
            available = int(info["MemAvailable"].split()[0]) * 1024
            group = Path("/sys/fs/cgroup")
            if (group / "memory.max").is_file():
                limit = (group / "memory.max").read_text().strip()
                if limit != "max":
                    available = min(available, int(limit) - int((group / "memory.current").read_text()))
            return Capacity(available, None)
        except (OSError, ValueError, KeyError):
            pass
    return None


class MemoryGate:
    def __init__(self, config, *, directory=None, sample=capacity):
        self.model = config.model.name
        self.host = config.model.host.rstrip("/")
        self.remote = getattr(config.model, "placement", "local") == "remote"
        self.policy = config.memory
        self.reserve = self.policy.reserve_mib * MIB
        self.sample = sample
        # Different state/config directories can still use the same local Ollama.
        base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_CACHE_HOME")
        root = Path(directory or base or Path.home()/".cache") / "rrudrok" / "memory"
        root.mkdir(parents=True, exist_ok=True)
        port = urlsplit(self.host).port or (443 if self.host.startswith("https:") else 80)
        self.lock_file = root / f"ollama-{port}.sqlite"
        key = hashlib.sha256(self.model.encode()).hexdigest()[:24]
        self.owner_file = root / f"{port}-{key}.owner"
        self.session = os.environ.get("RRUDROK_MEMORY_SESSION", "")
        self.size = None
        self.last_model_use = time.monotonic()

    def _api(self, route, payload=None):
        # Config.load restricts the endpoint to loopback. Do not use proxies or redirects.
        from agent.router import _NoRedirect
        opener = request.build_opener(request.ProxyHandler({}), _NoRedirect())
        data = json.dumps(payload).encode() if payload is not None else None
        req = request.Request(self.host + "/api/" + route, data, {"Content-Type": "application/json"})
        with opener.open(req, timeout=5) as response:
            return json.loads(response.read(2 * 1024 * 1024))

    def resident(self):
        try:
            names = {m["name"] for m in self._api("ps")["models"]}
            return self.model in names or self.model + ":latest" in names
        except (OSError, ValueError, KeyError):
            return None

    def cold_bytes(self):
        if self.size is None:
            try:
                self.size = next(int(m["size"]) for m in self._api("tags")["models"]
                                 if m["name"] in (self.model, self.model + ":latest"))
            except (OSError, KeyError, ValueError, StopIteration):
                return 0
        return self.size

    def _owner(self):
        try:
            return self.owner_file.read_text(encoding="ascii")
        except FileNotFoundError:
            return ""

    def _give_back(self):
        if self.remote or not self.policy.dedicated_ollama or not self.session or self._owner() != self.session:
            return
        loaded = self.resident()
        if loaded is None:
            return
        if loaded:
            try:
                self._api("generate", {"model": self.model, "keep_alive": 0, "stream": False})
            except (OSError, ValueError):
                return
        self.owner_file.unlink(missing_ok=True)

    def release_idle(self, *, closing=False):
        if self.remote or not self.policy.dedicated_ollama or (not closing and time.monotonic() - self.last_model_use < 45):
            return
        mem = self.sample()
        if mem is None or mem.fits(self.reserve) or self._owner() != self.session:
            return
        conn = sqlite3.connect(self.lock_file, timeout=0, isolation_level=None)
        try:
            conn.execute("BEGIN EXCLUSIVE")
            if closing or time.monotonic() - self.last_model_use >= 45:
                self._give_back()
        except sqlite3.OperationalError as exc:
            if exc.sqlite_errorcode not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise
        finally:
            conn.close()

    @contextmanager
    def admit(self, kind, *, notice=lambda _: None, speculative=False, cancelled=lambda: False):
        """A SQLite read transaction shares warm inference; a writer owns a cold load or analysis.
        OS process exit releases either lease, including on detached worker or terminal failure.
        """
        analysis = kind == "analysis"
        # In a tunnel only requests cross this machine. The remote host owns the model memory.
        if self.remote and not analysis:
            yield not cancelled()
            return
        conn = sqlite3.connect(self.lock_file, timeout=0, isolation_level=None)
        waiting = False
        last_message = None
        stable = 0
        exclusive = analysis
        try:
            while not cancelled():
                message = "Waiting for the current task to finish"
                try:
                    conn.execute("BEGIN EXCLUSIVE" if exclusive else "BEGIN")
                    conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
                except sqlite3.OperationalError as exc:
                    conn.rollback()
                    if getattr(exc, "sqlite_errorcode", None) not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                        raise
                    stable = 0
                else:
                    mem = self.sample()
                    loaded = None if analysis else self.resident()
                    if not analysis and loaded is False and not exclusive:
                        conn.rollback()
                        exclusive = True
                        continue
                    if analysis and mem and not mem.fits(self.reserve + self.policy.analysis_mib * MIB):
                        self._give_back()
                        mem = self.sample()
                    # Cold weights and prompt buffers need more space than an already loaded model.
                    cold = self.cold_bytes() if loaded is False else 0
                    if analysis:
                        budget = self.reserve + min(self.policy.analysis_mib, 2048) * MIB
                        fits = mem is None or mem.fits(budget)
                    elif loaded:
                        # Shared GPU weights already occupy RAM. Requiring their size twice would deadlock.
                        fits = mem is None or ((mem.commit_free is None or mem.commit_free >= self.reserve)
                                                and (mem.available >= 64 * MIB))
                    else:
                        budget = self.reserve + cold + cold // 8
                        fits = mem is None or mem.fits(budget)
                    if speculative and loaded is False and mem and not mem.fits(self.reserve + cold + cold // 4):
                        fits = False
                    if not fits and loaded and not speculative and self.policy.dedicated_ollama and self._owner() == self.session:
                        if exclusive:
                            self._give_back()
                        exclusive = True
                    stable = stable + 1 if fits else 0
                    if fits and (not waiting or stable >= 3):
                        if cancelled():
                            break
                        if waiting:
                            notice("Memory available. Resuming.")
                        if not analysis and self.policy.dedicated_ollama and self.session:
                            if loaded and self._owner() not in ("", self.session):
                                self.owner_file.unlink(missing_ok=True)
                        try:
                            yield True
                            if loaded is False and self.policy.dedicated_ollama and self.session and self.resident():
                                self.owner_file.write_text(self.session, encoding="ascii")
                        finally:
                            if not analysis:
                                self.last_model_use = time.monotonic()
                        return
                    conn.rollback()
                    message = "Waiting for memory"
                if speculative:
                    break
                waiting = True
                if not analysis:
                    message += " · Ctrl+C to cancel"
                if message != last_message:
                    notice(message)
                    last_message = message
                time.sleep(1)
            yield False
        finally:
            conn.close()

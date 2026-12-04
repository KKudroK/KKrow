"""Detached job supervisor: job state survives the interactive CLI exiting."""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
import subprocess
import sys
import time

from .config import Config, confined, identifier
from .service import Service, atomic_json
from .memory import MemoryGate, MIB


def main():
    cfg=Config.load(sys.argv[1])
    run_id=identifier(sys.argv[2])
    job=confined(cfg.paths.state/"jobs",cfg.paths.state/"jobs"/(run_id+".json"),must_exist=True)
    state=json.loads(job.read_text(encoding="utf-8"))
    state.update(status="starting",worker_pid=os.getpid())
    atomic_json(job,state)
    logs=cfg.paths.state/"logs"
    logs.mkdir(exist_ok=True)
    output=confined(cfg.paths.runs,cfg.paths.runs/run_id)
    args=[cfg.paths.rrudrok,"--color","never","analyze","--case",state["case_file"],"--out",str(output),"--timeout",str(cfg.limits.analysis_timeout_s)]
    if state["verify_hashes"]:args.append("--verify-hashes")
    try:
        def notice(message):
            state["wait_message"] = message
            atomic_json(job, state)

        gate = MemoryGate(cfg)
        with gate.admit("analysis", notice=notice), (logs/(run_id+".log")).open("wb") as log:
            if state.get("wait_message") and Service._fingerprint(Path(state["case_file"])) != state.get("fingerprint"):
                raise ValueError("Cannot match the waiting job to its approved inputs. Request analysis again.")
            env = os.environ.copy()
            cap = cfg.memory.max_parallel_nodes
            if cap is not None:
                requested = int(env.get("RRUDROK_NODE_BATCH_SIZE", cap))
                if requested < 1:
                    raise ValueError("RRUDROK_NODE_BATCH_SIZE must be a positive integer")
                env["RRUDROK_NODE_BATCH_SIZE"] = str(min(cap, requested))
            mem = gate.sample()
            if mem and not mem.fits(gate.reserve + cfg.memory.analysis_mib * MIB):
                env["RRUDROK_NODE_BATCH_SIZE"] = "1"
                # Keep parallelism within this node when there is space.
                threads = max(1, (min(mem.available, mem.commit_free) if mem.commit_free is not None
                                  else mem.available) // (1024 * MIB))
                if env.get("RAYON_NUM_THREADS", "").isdigit() and int(env["RAYON_NUM_THREADS"]):
                    threads = min(threads, int(env["RAYON_NUM_THREADS"]))
                env["RAYON_NUM_THREADS"] = str(min(threads, os.cpu_count() or 1))
            state.pop("wait_message", None)
            state.update(status="running", execution_started_at=time.time())
            if "RRUDROK_NODE_BATCH_SIZE" in env:
                state["max_parallel_nodes"] = int(env["RRUDROK_NODE_BATCH_SIZE"])
            atomic_json(job, state)
            process=subprocess.run(args,shell=False,stdout=log,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,env=env,timeout=cfg.limits.analysis_timeout_s+30)
        code=process.returncode
        state.update(exit_code=code,status="complete" if code==0 and (output/"analysis.db").is_file() else "failed")
    except subprocess.TimeoutExpired:
        state.update(status="timeout",error="Analysis exceeded the configured wall time")
    except (OSError, RuntimeError, ValueError, sqlite3.Error) as e:
        state.update(status="failed",error=str(e))
    state["completed_at"]=time.time()
    atomic_json(job,state)


if __name__=="__main__":main()

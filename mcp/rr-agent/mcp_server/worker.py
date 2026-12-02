"""Detached job supervisor: job state survives the interactive CLI exiting."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import time

from .config import Config, confined, identifier
from .service import atomic_json


def main():
    cfg=Config.load(sys.argv[1])
    run_id=identifier(sys.argv[2])
    job=confined(cfg.paths.state/"jobs",cfg.paths.state/"jobs"/(run_id+".json"),must_exist=True)
    state=json.loads(job.read_text(encoding="utf-8"))
    state.update(status="running",worker_pid=os.getpid())
    atomic_json(job,state)
    logs=cfg.paths.state/"logs"
    logs.mkdir(exist_ok=True)
    output=confined(cfg.paths.runs,cfg.paths.runs/run_id)
    args=[cfg.paths.rrudrok,"--color","never","analyze","--case",state["case_file"],"--out",str(output),"--timeout",str(cfg.limits.analysis_timeout_s)]
    if state["verify_hashes"]:args.append("--verify-hashes")
    try:
        with (logs/(run_id+".log")).open("wb") as log:
            process=subprocess.run(args,shell=False,stdout=log,stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL,timeout=cfg.limits.analysis_timeout_s+30)
        code=process.returncode
        state.update(exit_code=code,status="complete" if code==0 and (output/"analysis.db").is_file() else "failed")
    except subprocess.TimeoutExpired:
        state.update(status="timeout",error="Analysis exceeded the configured wall time")
    except OSError as e:
        state.update(status="failed",error=type(e).__name__)
    state["completed_at"]=time.time()
    atomic_json(job,state)


if __name__=="__main__":main()

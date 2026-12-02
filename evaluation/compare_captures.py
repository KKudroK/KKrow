#!/usr/bin/env python3
"""Measure paired rrudrok analyze runs on Linux with Python 3.11 or later.

The JSON manifest contains a cases array. Each case has a unique name and arrays
of absolute paths named kernel_dumps, isf, pod_manifests, core_dirs and input_files.
List every original file used by analyze in input_files to record its size and
SHA-256. Optional repeats sets the number of pairs. Optional first selects main
or candidate for the first pair. Each subsequent pair reverses the order.

Use a fresh --out directory with room for both pinned binaries and every result.
metrics.json is updated after each analysis and again after its SQLite checks.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sqlite3
import subprocess
import sys
import time


def sha256(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def save(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")
    temp.replace(path)


def input_files(case):
    paths = {Path(p).resolve() for p in case["input_files"]}
    if not case["kernel_dumps"] or not case["pod_manifests"] or not paths:
        raise ValueError("Each measured case requires a kernel, Pod manifest and explicit input file inventory")
    for key in ("isf", "pod_manifests"):
        if not all(Path(p).resolve() in paths for p in case[key]):
            raise ValueError(f"{key} entry missing from input_files")
    for p in map(Path, case["kernel_dumps"]):
        image = p / "memory.lime" if p.is_dir() else p
        if image.resolve() not in paths:
            raise ValueError(f"Missing image in input_files: {image}")
    if not all(p.is_file() for p in paths):
        raise ValueError("At least one listed input file does not exist")
    return sorted(paths)


def measure(argv, env, logdir):
    # Both output streams go to private files; only timing/status enter the public JSON.
    load = os.getloadavg()
    with (logdir / "stdout.log").open("xb") as out, (logdir / "stderr.log").open("xb") as err:
        start = time.monotonic_ns()
        with subprocess.Popen(argv, stdout=out, stderr=err, env=env, cwd=logdir) as process:
            _, status, ru = os.wait4(process.pid, 0)
            elapsed = (time.monotonic_ns() - start) / 1e9
            process.returncode = os.waitstatus_to_exitcode(status)
    return {
        "exit_code": process.returncode, "wall_seconds": elapsed, "user_seconds": ru.ru_utime,
        "system_seconds": ru.ru_stime, "peak_rss_kib": ru.ru_maxrss, "minor_faults": ru.ru_minflt,
        "major_faults": ru.ru_majflt, "input_blocks": ru.ru_inblock, "output_blocks": ru.ru_oublock,
        "voluntary_context_switches":ru.ru_nvcsw, "involuntary_context_switches":ru.ru_nivcsw,
        "loadavg_before": load, "loadavg_after": os.getloadavg(),
    }


def catalog(directory):
    path = directory / "analysis.db"
    with sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True) as db:
        db.execute("pragma query_only=on")
        tables = {r[0] for r in db.execute("select name from sqlite_schema where type='table' and name not glob 'sqlite_*'")}
        counts = {}
        for name in sorted(tables):
            ident = '"' + name.replace('"', '""') + '"'
            counts[name] = db.execute("select count(*) from " + ident).fetchone()[0]
        summary = {
            "schema_version": db.execute("pragma user_version").fetchone()[0],
            "db_bytes": path.stat().st_size, "table_count": len(tables), "table_rows": counts,
            "db_allocated_bytes": path.stat().st_blocks * 512,
            "db_page_size": db.execute("pragma page_size").fetchone()[0],
            "db_page_count": db.execute("pragma page_count").fetchone()[0],
            "db_freelist_pages": db.execute("pragma freelist_count").fetchone()[0],
            "index_count": db.execute("select count(*) from sqlite_schema where type='index'").fetchone()[0],
            "quick_check": db.execute("pragma quick_check").fetchall(),
            "foreign_key_violations": sum(1 for _ in db.execute("pragma foreign_key_check")),
            "output_bytes": sum(p.stat().st_size for p in directory.rglob("*") if p.is_file()),
            "output_files": sum(1 for p in directory.rglob("*") if p.is_file()),
        }
        if summary["schema_version"] >= 12 and "memory_extents" in tables:
            summary["memory_bytes_by_state"] = [
                dict(space=s,status=t,extents=n,bytes=b) for s,t,n,b in db.execute(
                    "select i.address_space,e.status,count(*),sum(e.byte_length) from memory_extents e "
                    "join inputs i on i.node_id=e.node_id and i.input_id=e.input_id where i.address_space is not null group by 1,2 order by 1,2"
                )
            ]
        else:
            prefix = "node_local_" if "node_local_memory_extents" in tables else ""
            if prefix + "memory_extents" in tables:
                summary["memory_bytes_by_state"] = [
                    dict(space=s,status=t,extents=n,bytes=b) for s,t,n,b in db.execute(
                        f"select s.address_space,e.status,count(*),sum(e.byte_length) from {prefix}memory_extents e "
                        f"join {prefix}memory_sources s using(input_id{',source_node_id' if prefix else ''}) group by 1,2 order by 1,2"
                    )
                ]
        return summary


def command(exe, case, out):
    args = [str(exe), "analyze", "--json", "-o", str(out)]
    for key, flag in [("kernel_dumps","--kernel-dump"), ("isf","--isf"),
                      ("pod_manifests","--pod-manifest"), ("core_dirs","--pod-core-dir")]:
        for path in case.get(key, []):
            args.extend([flag,path])
    return args


def run(args):
    os.umask(0o077)
    config = json.loads(args.manifest.read_text())
    if not config.get("cases"):
        raise ValueError("At least one capture case is required")
    path = args.out.resolve()
    path.mkdir(parents=True, exist_ok=True)
    if (path / "metrics.json").exists():
        raise FileExistsError("Select a fresh output directory; previous measurements are immutable")
    env = dict(os.environ, RAYON_NUM_THREADS=str(args.threads), MALLOC_ARENA_MAX="2")
    cand_env = dict(env)
    for item in getattr(args, "candidate_env", []) or []:
        if "=" not in item:
            raise ValueError(f"Expected KEY=VALUE for --candidate-env, got {item!r}")
        k, v = item.split("=", 1)
        cand_env[k] = v
    if args.threads < 1:
        raise ValueError("threads must be positive")
    results = {
        "host": platform.uname()._asdict(), "affinity": sorted(os.sched_getaffinity(0)),
        "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
        "ram_kib": os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") // 1024,
        "rayon_threads": args.threads, "malloc_arena_max": 2,
        "input_cache": "each input SHA-256 reread before every invocation" if args.warm_inputs else "input hashes read once before cases",
        "measurement": "Linux wait4, one analyzer at a time, output to fresh directory; catalog validation outside timing",
        "cases": {}, "executables": {}, "runs": [],
        "build": config.get("build", {}),
    }
    binaries = {}
    for name, src in [("main", args.main), ("candidate", args.candidate)]:
        pinned = path / ("rrudrok_" + name)
        if pinned.exists():
            raise FileExistsError(pinned)
        shutil.copy2(src, pinned)
        pinned.chmod(0o555)
        binaries[name] = pinned
        results["executables"][name] = {"binary": str(pinned), "source": str(src), "sha256": sha256(pinned)}
    inventories = {}
    for case in config["cases"]:
        name = case["name"]
        if not name or name in (".","..") or Path(name).name != name or name in inventories:
            raise ValueError("Case names must be unique local path components")
        if not isinstance(case.get("repeats",1),int) or case.get("repeats",1) < 1:
            raise ValueError("Each case needs at least one paired repetition")
        if case.get("first","main") not in ("main","candidate"):
            raise ValueError("First binary must be main or candidate")
        files = input_files(case)
        inventories[name] = {p: sha256(p) for p in files}
        results["cases"][name] = {
            "input_bytes": sum(p.stat().st_size for p in files), "kernel_count": len(case["kernel_dumps"]),
            "manifest_count": len(case["pod_manifests"]), "repeats": case.get("repeats",1),
            "first": case.get("first","main"),
            "input_files": [{"path":str(p),"bytes":p.stat().st_size,"sha256":digest} for p,digest in inventories[name].items()],
        }
    save(path/"metrics.json", results)
    for rep in range(1, max(c.get("repeats",1) for c in config["cases"]) + 1):
        for case in config["cases"]:
            name = case["name"]
            if rep > case.get("repeats",1):
                continue
            first = case.get("first","main")
            order = [first, "candidate" if first=="main" else "main"]
            if rep%2==0:
                order.reverse()
            for flavor in order:
                work = path / name / f"r{rep}"
                dest, logs = work/flavor,work/(flavor+"_logs")
                if dest.exists() or logs.exists():
                    raise FileExistsError(dest)
                logs.mkdir(parents=True)
                if args.warm_inputs:
                    for f,digest in inventories[name].items():
                        if sha256(f)!=digest:
                            raise ValueError(f"Input content changed: {f}")
                argv=command(binaries[flavor],case,dest)
                print(f"{name} r{rep} {flavor} started",flush=True)
                run_env = cand_env if flavor=="candidate" else env
                record={"case":name,"repetition":rep,"order":order.index(flavor)+1,"version":flavor,
                        "output":str(dest),"argv":argv,**measure(argv,run_env,logs)}
                results["runs"].append(record)
                save(path/"metrics.json", results)
                if record["exit_code"]==0:
                    try:
                        validation_start=time.monotonic_ns()
                        db=catalog(dest)
                        record["database"]=db
                        record["validation_seconds"]=(time.monotonic_ns()-validation_start)/1e9
                        record["valid"]=db["quick_check"]==[("ok",)] and db["foreign_key_violations"]==0
                    except (sqlite3.Error,OSError) as exc:
                        record["validation_error"]=str(exc)
                else:
                    record["valid"]=False
                save(path/"metrics.json",results)
                print(f"{name} r{rep} {flavor} {record['wall_seconds']:.3f}s valid={record.get('valid',False)}",flush=True)
    return int(any(not r.get("valid",False) for r in results["runs"]))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest",type=Path,required=True)
    parser.add_argument("--main",type=Path,required=True)
    parser.add_argument("--candidate",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--threads",type=int,default=2)
    parser.add_argument("--warm-inputs",action="store_true")
    parser.add_argument("--candidate-env",action="append",default=[],metavar="KEY=VALUE")
    sys.exit(run(parser.parse_args()))

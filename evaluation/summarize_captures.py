#!/usr/bin/env python3
"""Export measured analyze results with relative evidence names and exact per-run statistics."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
from statistics import median


def summarize(data):
    env = {key: data[key] for key in (
        "python", "sqlite", "ram_kib", "rayon_threads", "malloc_arena_max",
        "input_cache", "measurement", "build",
    )}
    env["kernel"] = data["host"]["release"]
    env["architecture"] = data["host"]["machine"]
    env["cpu_affinity"] = data["affinity"]
    env["binary_sha256"] = {key: row["sha256"] for key, row in data["executables"].items()}
    output = {"environment": env, "cases": {}}
    for name, info in data["cases"].items():
        case = {k: v for k, v in info.items() if k != "input_files"}
        paths = [Path(x["path"]) for x in info["input_files"]]
        base = Path(os.path.commonpath([p.parent for p in paths]))
        case["inputs"] = [
            {**f, "path": str(Path(f["path"]).relative_to(base))} for f in info["input_files"]
        ]
        case["records"] = []
        case["table_rows_by_binary"] = {}
        values = defaultdict(lambda: defaultdict(list))
        for run in data["runs"]:
            if run["case"] != name:
                continue
            record = {k: v for k, v in run.items() if k not in {"case","argv","output","database"}}
            case["records"].append(record)
            if not run.get("valid"):
                continue
            flavor = run["version"]
            db = run["database"]
            record["database"] = {k: v for k, v in db.items() if k != "table_rows"}
            baseline = case["table_rows_by_binary"].setdefault(flavor, db["table_rows"])
            if baseline != db["table_rows"]:
                record["table_rows_changed"] = {
                    k: db["table_rows"].get(k) for k in sorted(baseline.keys() | db["table_rows"].keys())
                    if baseline.get(k) != db["table_rows"].get(k)
                }
            sample = {k: run[k] for k in (
                "wall_seconds","user_seconds","system_seconds","peak_rss_kib","minor_faults",
                "major_faults","input_blocks","output_blocks",
            )}
            sample["cpu_seconds"] = run["user_seconds"] + run["system_seconds"]
            for key in ("db_bytes","output_bytes","output_files"):
                sample[key] = db[key]
            for key, val in sample.items():
                values[key][flavor].append(val)
        case["medians"] = {}
        for key, by_flavor in values.items():
            if set(by_flavor) == {"main","candidate"}:
                main, candidate = median(by_flavor["main"]), median(by_flavor["candidate"])
                case["medians"][key] = {
                    "main": main, "candidate": candidate,
                    "percent_change_from_main": (candidate / main - 1) * 100 if main else None,
                }
        output["cases"][name] = case
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("metrics", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    args.out.write_text(json.dumps(summarize(json.loads(args.metrics.read_text())), indent=2) + "\n")

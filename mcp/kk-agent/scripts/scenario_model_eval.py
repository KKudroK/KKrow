"""Ask the real router model the scenario questions; check the rrudrok argv it leads to.

Runs on the analysis server next to Ollama. No dump, no rrudrok run: the
router's plan goes through the same grounding and the real service/CLI
wrapper as scripts/scenario_plan.py, against a fake read-only rrudrok.

  python scripts/scenario_model_eval.py --out eval.json            # 83 + 45 questions
  python scripts/scenario_model_eval.py --sets rephrased --think low --out think.json

exact: the commands equal the expected ones. sent: every expected command was
sent (a screen the question names may be added next to the model's own).
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from types import SimpleNamespace
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent.router import ModelError, OllamaClient, Router  # noqa: E402
from agent.state import initial_state  # noqa: E402
from scripts.scenario_plan import FIXTURE, REPHRASED, _check, integrated_capabilities  # noqa: E402


def _items(sets):
    for label, path in (("original", FIXTURE), ("rephrased", REPHRASED)):
        if label not in sets:
            continue
        for name, suite in json.loads(path.read_text(encoding="utf-8")).items():
            for number, item in enumerate(suite, 1):
                if "repeat" in item:
                    continue  # "ask S0's questions again": the same questions, not a new one
                yield label, name, number, item


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--model", default="gpt-oss:20b")
    parser.add_argument("--host", default="http://127.0.0.1:11434")
    parser.add_argument("--num-ctx", type=int, default=65536)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--think", choices=("off", "low", "medium", "high"), default="medium")
    parser.add_argument("--sets", default="original,rephrased")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    # The production transport: with --think other than off the model thinks in
    # the analysis channel first, then answers under the schema (router.OllamaClient).
    config = SimpleNamespace(name=args.model, host=args.host, temperature=0, num_ctx=args.num_ctx,
                             timeout_s=args.timeout, keep_alive=-1, reasoning=args.think)
    client = OllamaClient(config)
    router = Router(client)
    capabilities = integrated_capabilities()
    loaded = time.monotonic()
    client.warm(prefix=Router.prefix()) if args.think == "off" else None
    warm_s = round(time.monotonic() - loaded, 1)

    rows = []
    sets = set(args.sets.split(","))
    for count, (label, name, number, item) in enumerate(_items(sets), 1):
        if args.limit and count > args.limit:
            break
        state = initial_state()
        state.update(run_id="eval-run", case_id="eval-case")
        state["catalog"] = {"cases": ["eval-case"], "runs": [{"run_id": "eval-run", "case_id": "eval-case",
                                                               "status": "complete"}], "pods": {}}
        started = time.monotonic()
        row = {"set": label, "scenario": name, "n": number, "question": item["question"], "expect": item["expect"]}
        try:
            decision = router.route(item["question"], state)
            row["seconds"] = round(time.monotonic() - started, 2)
            row["stats"] = client.last_stats
            row["route"], row["plan"] = decision.route, decision.plan
            if decision.route != "query" or not isinstance(decision.plan, dict):
                row.update(exact=False, sent=False, reason="no query plan")
            else:
                checked = _check({**item, "plan": decision.plan}, capabilities, contains=True)
                exact = _check({**item, "plan": decision.plan}, capabilities, contains=False)
                row.update(sent=checked["passed"], exact=exact["passed"], commands=checked["displayed_commands"],
                           screens=checked["screens"])
        except (ModelError, ValueError, TypeError, KeyError, OSError) as exc:
            row.update(seconds=round(time.monotonic() - started, 2), exact=False, sent=False,
                       reason=f"{type(exc).__name__}: {str(exc)[:200]}")
        rows.append(row)
        print(json.dumps({k: row.get(k) for k in ("set", "scenario", "n", "sent", "exact", "seconds")},
                         ensure_ascii=False), flush=True)
        args.out.write_text(json.dumps({"partial": True, "rows": rows}, ensure_ascii=False, indent=1), encoding="utf-8")

    def summary(selected):
        times = sorted(r["seconds"] for r in selected if isinstance(r.get("seconds"), (int, float)))
        return {"total": len(selected), "sent": sum(r["sent"] for r in selected),
                "exact": sum(r["exact"] for r in selected),
                "median_s": times[len(times) // 2] if times else None, "max_s": times[-1] if times else None}

    report = {"model": args.model, "think": args.think, "num_ctx": args.num_ctx, "warm_s": warm_s,
              "summary": {label: summary([r for r in rows if r["set"] == label]) for label in sorted(sets)},
              "rows": rows}
    args.out.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(report["summary"], ensure_ascii=False))


if __name__ == "__main__":
    main()

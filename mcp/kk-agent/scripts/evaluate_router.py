"""Repeatable router-only evaluation, never an investigation run.

Default invokes the configured loopback Ollama model. ``--offline`` measures
only the deterministic smoke router and is labeled accordingly in the output.
Fields a router version does not produce (for example ``scope`` before the
memo router) count as wrong, so older and newer routers can be compared on
the same corpus. Per-group scores and Ollama prompt sizes/timings are kept.
For result questions the combined router plan is scored first. A deferred
or legacy plan needs the scope-aware picker. Its plan fills ``need``, ``mode``,
``views`` and ``view`` (the one screen of a single-screen show, else "none").
A malformed screen plan is recorded as a clarification and counts under
``plan_errors``.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agent import query_context
from agent.cells.query import parse_plan, pick, request as pick_request
from agent.manual import VIEWS
from agent.router import ModelError, OllamaClient, Router
from agent.state import initial_state
from mcp_server.config import Config


def _matches(actual, expected):
    """Expected keys only. Dicts are subsets, lists compare as sets."""
    for key, value in expected.items():
        got = actual.get(key)
        if isinstance(value, dict):
            if not isinstance(got, dict) or any(got.get(k) != v for k, v in value.items()):
                return False
        elif isinstance(value, list):
            if not isinstance(got, list) or sorted(map(str, got)) != sorted(map(str, value)):
                return False
        elif got != value:
            return False
    return True


def _group(entry_id):
    return "".join(ch for ch in entry_id if ch.isalpha()) or "?"


_STATS = ("prompt_eval_count", "prompt_eval_duration", "eval_count", "eval_duration", "total_duration")


def evaluate(router, corpus, *, threshold):
    rows = []
    for entry in corpus["questions"]:
        state = initial_state()
        state.update(corpus.get("default_context", {}))
        state.update(entry.get("context", {}))
        expected = entry["expected"]
        started = time.perf_counter()
        row = {"id": entry["id"], "group": _group(entry["id"]), "question": entry["question"], "expected": expected}
        model = getattr(router, "model", None)
        if model is not None and hasattr(model, "last_stats"):
            model.last_stats = None
        try:
            decision = router.route(entry["question"], state)
            actual = asdict(decision)
            stats = getattr(model, "last_stats", None)
            if isinstance(stats, dict):
                row["ollama"] = {k: stats.get(k) for k in _STATS}
            asked_back = decision.confidence < threshold or bool(decision.ask_back)
            offline = getattr(router, "offline", False)
            if decision.route == "query" and not asked_back and model is not None and not offline:
                try:
                    if decision.plan is not None:
                        plan = parse_plan(json.dumps(decision.plan, ensure_ascii=False), combined=True)
                    else:
                        turn = getattr(router, "last_turn", None)
                        base = turn["messages"] if turn else router.messages(entry["question"], state)
                        model.last_stats = None
                        try:
                            plan = pick(model, base, pick_request(state, combined=True), combined=True)
                        finally:
                            picked = model.last_stats
                            if isinstance(picked, dict):
                                row["ollama_picker"] = {k: picked.get(k) for k in _STATS}
                    views = [query_context.refine(state, screen["refine"], entry["question"])["view"]
                             if "refine" in screen else screen["view"] for screen in plan["screens"]]
                    actual.update(need=plan["need"], mode=plan["mode"], views=views,
                                  view=views[0] if plan["mode"] == "fixed" and len(views) == 1 else "none")
                    row["plan"] = plan
                except (ValueError, TypeError, KeyError) as exc:
                    actual.update(need=None, mode=None, views=[], view="none")
                    asked_back = True
                    row["plan_error"] = f"{type(exc).__name__}: {exc}"
            elif offline and actual.get("view") in VIEWS:
                actual["views"] = [actual["view"]]
            matched = _matches(actual, expected) and "plan_error" not in row
            # Route when labeled; scope-only questions (X/G) are judged by scope.
            key = "route" if "route" in expected else "scope"
            row.update(actual=actual, ask_back=asked_back,
                       route_correct=actual.get(key) == expected.get(key),
                       exact_match=matched, answered_correctly=matched and not asked_back)
        except (ModelError, ValueError, KeyError, TypeError) as exc:
            row.update(error=f"{type(exc).__name__}: {exc}", route_correct=False,
                       exact_match=False, answered_correctly=False, ask_back=False)
        row["elapsed_ms"] = round((time.perf_counter() - started) * 1000, 2)
        rows.append(row)
    count = len(rows)
    answered = [row for row in rows if not row["ask_back"] and "error" not in row]
    metrics = {"questions": count,
               "route_correct": sum(row["route_correct"] for row in rows),
               "exact_match": sum(row["exact_match"] for row in rows),
               "answered_correctly": sum(row["answered_correctly"] for row in rows),
               "ask_backs": sum(row["ask_back"] for row in rows),
               "errors": sum("error" in row for row in rows),
               "plan_errors": sum("plan_error" in row for row in rows)}
    metrics.update(route_accuracy=metrics["route_correct"] / count if count else 0,
                   exact_accuracy=metrics["answered_correctly"] / count if count else 0,
                   ask_back_rate=metrics["ask_backs"] / count if count else 0,
                   error_rate=metrics["errors"] / count if count else 0,
                   answered_accuracy=sum(row["exact_match"] for row in answered) / len(answered) if answered else None,
                   total_elapsed_ms=round(sum(row["elapsed_ms"] for row in rows), 2))
    groups = {}
    for row in rows:
        g = groups.setdefault(row["group"], {"questions": 0, "answered_correctly": 0})
        g["questions"] += 1
        g["answered_correctly"] += row["answered_correctly"]
    metrics["by_group"] = groups
    timed = [row["ollama"] for row in rows if isinstance(row.get("ollama"), dict) and row["ollama"].get("prompt_eval_count")]
    if timed:
        metrics["mean_prompt_tokens"] = round(sum(t["prompt_eval_count"] for t in timed) / len(timed), 1)
        metrics["mean_prompt_eval_ms"] = round(sum(t.get("prompt_eval_duration") or 0 for t in timed) / len(timed) / 1e6, 1)
        metrics["mean_total_ms"] = round(sum(t.get("total_duration") or 0 for t in timed) / len(timed) / 1e6, 1)
    picked = [row["ollama_picker"] for row in rows if isinstance(row.get("ollama_picker"), dict)]
    if picked:
        metrics["picker_calls"] = len(picked)
        metrics["mean_picker_prompt_tokens"] = round(sum(t.get("prompt_eval_count") or 0 for t in picked) / len(picked), 1)
        metrics["mean_picker_prompt_eval_ms"] = round(sum(t.get("prompt_eval_duration") or 0 for t in picked) / len(picked) / 1e6, 1)
        metrics["mean_picker_total_ms"] = round(sum(t.get("total_duration") or 0 for t in picked) / len(picked) / 1e6, 1)
    return metrics, rows


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / "config.toml")
    parser.add_argument("--questions", type=Path, default=ROOT / "tests" / "router_questions.json")
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--output", type=Path, help="Write the complete labeled JSON result here")
    args = parser.parse_args(argv)
    cfg = Config.load(args.config)
    raw = args.questions.read_bytes()
    corpus = json.loads(raw)
    if not isinstance(corpus.get("questions"), list) or not corpus["questions"]:
        parser.error("Question corpus must contain a nonempty questions list")
    if len({entry["id"] for entry in corpus["questions"]}) != len(corpus["questions"]):
        parser.error("Question IDs must be unique")
    router = Router(None if args.offline else OllamaClient(cfg.model), offline=args.offline)
    metrics, rows = evaluate(router, corpus, threshold=cfg.model.confidence_threshold)
    result = {"schema_version": 3, "created_at": datetime.now(timezone.utc).isoformat(),
              "evaluation": "deterministic_offline_baseline" if args.offline else "ollama_router",
              "llm_exercised": not args.offline and any("error" not in row for row in rows),
              "model": None if args.offline else cfg.model.name,
              "model_options": None if args.offline else {"reasoning": cfg.model.reasoning, "temperature": cfg.model.temperature, "num_ctx": cfg.model.num_ctx},
              "corpus_sha256": hashlib.sha256(raw).hexdigest(),
              "confidence_threshold": cfg.model.confidence_threshold,
              "metrics": metrics, "questions": rows}
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: value for key, value in result.items() if key != "questions"}, ensure_ascii=False, indent=2))
    return 1 if metrics["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())

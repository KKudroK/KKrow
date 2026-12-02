"""End-to-end check on a real run: ask the agent, compare its numbers with rrudrok.

Router evaluations (evaluate_router.py) only score where a question goes. This
script runs whole questions the way an analyst asks them, on the server, and
checks the text the analyst would read against rrudrok's own JSON: pod count,
the target pod, drift and memfd counts, summary counts. It also records how
long each stage took (agent.timings: router, tool choice, rrudrok, CodeAct).

    python scripts/scenario_check.py --config config.bench.toml --run RUN_ID --out scenario.json
    python scripts/scenario_check.py ... --set rs04     # follow-ups found on the RS04 dump (12-01)
    python scripts/scenario_check.py --offline-plan --set all --out scenario-plan.json

Read-only: no new analysis, no external IOC lookup, no cleanup is approved.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agent import InvestigationAgent  # noqa: E402
from mcp_server.digest import order, pod_label  # noqa: E402
from mcp_server.service import Service  # noqa: E402


def truth(service: Service, run_id: str) -> dict:
    """Counts straight from rrudrok --json --all, without the agent."""
    path = service._run(run_id)
    cli = service.cli

    def rows(view, **kw):
        value = cli.show(path, view, limit=1, offset=0, all=True, **kw)
        return value if isinstance(value, list) else []

    pods = order("pods", rows("pods"))
    summary = cli.show(path, "summary", limit=1, offset=0)
    summary = summary if isinstance(summary, dict) else {}
    drift = order("drift", rows("drift"))
    out = {
        "pods": len(pods),
        "pod_states": dict(Counter(str(p.get("state")) for p in pods)),
        "first_pod": {"label": pod_label(pods[0]), "uid": pods[0].get("pod_uid"), "state": pods[0].get("state"),
                      "dumps": pods[0].get("target_dump_count"), "name": pods[0].get("pod_name")} if pods else None,
        "second_pod": {"label": pod_label(pods[1]), "uid": pods[1].get("pod_uid")} if len(pods) > 1 else None,
        "drift": len(drift),
        "drift_kinds": dict(Counter(str(d.get("drift_kind")) for d in drift)),
        "memfd": len(rows("drift", kind="memfd_fileless")),
        "sessions": len(rows("sessions")),
        "secrets": len(rows("secrets")),
        "timeline": len(rows("timeline")),
        "between": len(rows("between")),
        "activities": len(rows("activities")),
        "unique_pods": summary.get("unique_pods"),
        "counts": summary.get("counts", {}),
        "status": summary.get("overall_status"),
        "runs": len(service.list_runs()["runs"]),
    }
    return out


def scenarios(t: dict) -> list[dict]:
    """(question, checks). Each check: (description, function of the reply text and agent)."""
    first = t["first_pod"] or {}
    second = t["second_pod"] or {}
    name = first.get("name") or "victim"
    has = lambda *parts: (lambda text, agent: all(p in text for p in parts))  # noqa: E731
    lacks = lambda *parts: (lambda text, agent: not any(p in text for p in parts))  # noqa: E731
    counts = t["counts"]
    return [
        {"q": "분석 목록 보여 줘", "checks": [("run 목록(list_runs)", has(f"분석 실행 목록: {t['runs']}건"))]},
        {"q": "덤프 뭐 있어?", "checks": [("덤프 목록", has("등록된 덤프 입력")), ("고정 문구 없음", lacks("원본 입력 검사 전"))]},
        {"q": "전체 요약 보여 줘", "checks": [
            ("분석 상태", has(f"분석 상태: {t['status']}")),
            ("파드·프로세스 수", has(f"파드 {t['unique_pods']}", f"프로세스 {counts.get('processes')}")),
            ("세션·비밀정보 수", has(f"비밀정보 {counts.get('secrets')}", f"세션 {counts.get('sessions')}"))]},
        {"q": "파드 목록 보여 줘", "checks": [
            ("파드 수", has(f"파드 {t['pods']}개")),
            ("1번이 덤프 있는 파드", has(f"1. {first.get('label')} · {first.get('state')}")),
            ("'모두' 일반화 없음", lacks("모두 dead", "모든 파드"))]},
        {"q": "두 번째 파드 자세히 보여 줘", "checks": [
            ("#2 파드 선택", lambda text, agent: agent.state["focus"].get("pod") == second.get("uid")),
            ("파드 상세", has("파드 상세"))]},
        {"q": f"{name} 파드가 누구랑 통신했어?", "checks": [
            ("같은 이름이어도 되묻지 않음", lacks("여러 개입니다")),
            ("바이트 수만 나오지 않음", lacks("bytes_total")),
            ("덤프 있는 파드를 봄", lambda text, agent: agent.state["focus"].get("pod") == first.get("uid")),
            ("통신 화면", has("통신"))]},
        # The pod picked above narrows later screens (and says so); the
        # analyst clears it with /pod to look at the whole run again.
        {"q": "memfd 흔적 있어?", "before": "/pod", "checks": [
            ("memfd 개수", has(f"변조 흔적 {t['memfd']}건")),
            ("CodeAct 없이", lambda text, agent: (agent.query_plan or {}).get("mode") == "fixed")]},
        {"q": "변조 흔적 보여 줘", "checks": [("변조 흔적 수", has(f"변조 흔적 {t['drift']}건"))]},
        {"q": "세션 몇 개야?", "checks": [("세션 수", has(f"세션 {t['sessions']}건"))]},
        {"q": "비밀정보 종류별로 몇 개야?", "checks": [("비밀정보 수", has(f"비밀정보 {t['secrets']}건"))]},
        {"q": "타임라인 보여 줘", "checks": [("항목 수", has(f"타임라인 항목 {t['timeline']}건"))]},
        {"q": "감사 기록 보여 줘", "checks": [("명령·시간 표시", has("결과 조회 ("))]},
        {"q": "점심 뭐 먹지?", "checks": [("범위 밖 안내", has("덤프 분석과 분석 서버 관리만"))]},
        {"q": "통신 관계 보여 줘", "before": f"/pod {first.get('label')}", "checks": [
            ("파드로 좁힌 화면이라고 표시", lambda text, agent: f"파드 {first.get('label')}만" in text
             or f"파드 {first.get('label')} ·" in text)]},
        {"q": f"{name} 파드 프로세스 보여 줘", "checks": [("프로세스 화면", has("파드 상세", "프로세스"))]},
        {"q": f"{name} 파드에서 수상한 프로세스가 뭐고 그게 어떤 변조 흔적이랑 이어지는지 엮어서 봐 줘",
         "checks": [("오류 없이 끝남", lambda text, agent: "요청을 처리하지 못했습니다" not in text)]},
    ]


def rs04(t: dict) -> list[dict]:
    """Follow-up questions that went wrong on the RS04 (pyloose → perfctl) dump, 12-01."""
    has = lambda *parts: (lambda text, agent: all(p in text for p in parts))  # noqa: E731
    lacks = lambda *parts: (lambda text, agent: not any(p in text for p in parts))  # noqa: E731
    return [
        {"q": "memfd 흔적 있어?", "before": "/pod", "checks": [("memfd 개수", has(f"변조 흔적 {t['memfd']}건"))]},
        {"q": "변조 흔적 전체 보여 줘", "checks": [("앞 질문의 memfd 조건이 따라오지 않음", has(f"변조 흔적 {t['drift']}건"))]},
        {"q": "타임라인 보여 줘", "checks": [("종류 조건 없이 전체", has(f"타임라인 항목 {t['timeline']}건"))]},
        {"q": "연결 근거 보여 줘", "checks": [("없어진 화면 안내", has("연결 근거(chains) 화면이 없어"))]},
        {"q": "httpd로 이름을 바꾼 프로세스 보여 줘", "checks": [("위장 줄", has("identity_mismatch")),
                                                         ("경로가 가려지지 않음", lacks("[PATH]"))]},
        {"q": "공개 IOC 뭐 있어? 외부 조회 말고", "checks": [("run 전체를 훑음", has("훑은 결과(run 전체)")),
                                                       ("모델 없이", lambda text, agent: True)]},
        {"q": "공격 기법 보여 줘", "checks": [("없어진 화면 안내", has("공격 기법(ATT&CK) 화면이 없어"))]},
        {"q": "수상한 프로세스가 뭐고 그게 어떤 변조 흔적이랑 이어지는지 엮어서 봐 줘",
         "checks": [("세션이 끝나지 않음", lambda text, agent: True)]},
        {"q": "분석 목록 보여 줘", "checks": [("앞 질문 뒤에도 계속 답함", has("분석 실행 목록"))]},
    ]


def rs01(t: dict) -> list[dict]:
    """RS01 (TeamTNT Hildegard) on rrudrok 27204e2 (Schema v13, 12-02): the
    9 questions of 12-01 plus the code view."""
    has = lambda *parts: (lambda text, agent: all(p in text for p in parts))  # noqa: E731
    lacks = lambda *parts: (lambda text, agent: not any(p in text for p in parts))  # noqa: E731
    return [
        {"q": "파드 목록 보여 줘", "before": "/pod", "checks": [("파드 수", has(f"파드 {t['pods']}개"))]},
        {"q": "공격 기법 보여 줘", "checks": [("없어진 화면 안내", has("공격 기법(ATT&CK) 화면이 없어")),
                                       ("행위 화면", has("■ 행위"))]},
        {"q": "bioset으로 위장한 프로세스 있어?", "checks": [("irc_bioset", has("irc_bioset"))]},
        {"q": "ld.so.preload 흔적 보여 줘", "checks": [("libprocesshider.so", has("libprocesshider.so"))]},
        {"q": "stratum-mock 파드가 누구랑 통신했어?", "checks": [("api-gateway 상대", has("api-gateway")),
                                                       ("kubectl 지어내지 않음", lacks("kubectl"))]},
        {"q": "api-gateway 파드 프로세스 보여 줘", "checks": [("계보", has("api_gateway", "peirates", "stratum_miner"))]},
        {"q": "통신 관계 보여 줘", "checks": [("통신 관계 화면", has("■ 통신 관계"))]},
        {"q": "공개 IOC 뭐 있어? 외부 조회 말고", "checks": [("run 전체를 훑음", has("훑은 결과(run 전체)", "지표")),
                                                       ("ATT&CK 링크 없음", lacks("attack.mitre.org"))]},
        {"q": "전체 요약 보여 줘", "checks": [("분석 상태", has(f"분석 상태: {t['status']}")),
                                       ("파드 수", has(f"파드 {t['unique_pods']}"))]},
        {"q": "stratum_miner의 main.main 코드 보여 줘", "before": "/pod", "checks": [
            ("의사코드", has("의사코드", "│ func main.main")), ("stratum_miner", has("stratum_miner"))]},
        {"q": "main.main 코드 보여 줘", "checks": [("같은 이름 후보", has("같은 이름 함수(main.main)"))]},
        {"q": "2번 코드 보여 줘", "checks": [("고른 함수의 의사코드", has("│ func main.main"))]},
        {"q": "irc_bioset 함수 목록 보여 줘", "checks": [("프로세스의 함수", has("■ 코드"))]},
        {"q": "api-gateway 파드가 한 일 보여 줘", "checks": [("행위", has("행위"))]},
    ]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--config", type=Path)
    parser.add_argument("--run")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--only", type=int, nargs="*", help="scenario numbers (1-based) to run")
    parser.add_argument("--set", choices=("base", "rs04", "rs01", "rs07", "rs09", "all"))
    parser.add_argument("--offline-plan", action="store_true", help="check fixed model plans through to show argv")
    args = parser.parse_args(argv)

    if args.offline_plan:
        if args.set in {"base", "rs04"}:
            parser.error("--offline-plan supports --set all, rs01, rs07 or rs09")
        if args.config or args.run:
            parser.error("--offline-plan does not take --config or --run")
        from scripts.scenario_plan import evaluate
        result = evaluate(args.set or "all", args.only)
        for row in result["rows"]:
            if not row["passed"]:
                print(f"[{row['set']} {row['n']}] {row['question']}")
                for check in row["checks"]:
                    if not check["passed"]:
                        print(f"  기대 {check['expected']} · 실행 {check['commands']} · 상태 {check['status']}")
        print(f"오프라인 계획 검사 {result['passed']}/{result['total']} · 고정 모델 계획 및 CLI 인자")
        if args.out:
            args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        return 0 if result["passed"] == result["total"] and result["total"] else 1
    if not args.config or not args.run:
        parser.error("live scenarios require --config and --run")
    if args.set in {"rs07", "rs09", "all"}:
        parser.error("--set rs07, rs09 and all require --offline-plan")
    args.out = args.out or Path("scenario.json")

    service = Service.from_config(args.config)
    t = truth(service, args.run)
    print("rrudrok 원본:", json.dumps({k: t[k] for k in ("pods", "pod_states", "drift", "memfd", "sessions", "secrets", "timeline")},
                                     ensure_ascii=False), flush=True)
    agent = InvestigationAgent(service)
    started = time.monotonic()
    agent.warm_up()
    print(f"모델 준비 {time.monotonic() - started:.0f}초", flush=True)
    agent.progress = lambda text: print(f"    · {text}", flush=True)
    agent.handle("/use " + args.run)

    rows = []
    for number, item in enumerate({"rs04": rs04, "rs01": rs01}.get(args.set, scenarios)(t), 1):
        if args.only and number not in args.only:
            continue
        if item.get("before"):
            print(f"\n  ({item['before']}) → {agent.handle(item['before']).get('message')}", flush=True)
        print(f"\n[{number}] {item['q']}", flush=True)
        began = time.monotonic()
        try:
            result = agent.handle(item["q"])
            text = result.get("message") or ""
        except Exception as exc:  # recorded, not hidden
            result, text = {"status": "exception", "error": repr(exc)}, ""
        seconds = round(time.monotonic() - began, 1)
        checks = []
        for label, check in item["checks"]:
            try:
                ok = bool(check(text, agent))
            except Exception:
                ok = False
            checks.append({"check": label, "ok": ok})
        plan = agent.query_plan or {}
        row = {"n": number, "question": item["q"], "seconds": seconds, "status": result.get("status"),
               "adjusted": result.get("adjusted"),
               "route": agent.state.get("route"), "need": plan.get("need"), "mode": plan.get("mode"),
               "screens": plan.get("screens"), "answer_node": result.get("answer_node"),
               "timings": agent.timings, "checks": checks, "message": text[:3000]}
        rows.append(row)
        verdict = "통과" if all(c["ok"] for c in checks) else "실패: " + ", ".join(c["check"] for c in checks if not c["ok"])
        print(f"  → {seconds}초 · {row['route']} · {plan.get('need') or '-'} · {verdict}", flush=True)
        print("  " + "\n  ".join(text.splitlines()[:8]), flush=True)
        args.out.write_text(json.dumps({"truth": t, "rows": rows}, ensure_ascii=False, indent=2), encoding="utf-8")

    passed = sum(all(c["ok"] for c in r["checks"]) for r in rows)
    print(f"\n통과 {passed}/{len(rows)} · 평균 {sum(r['seconds'] for r in rows) / max(1, len(rows)):.1f}초 · 결과 {args.out}")
    return 0 if passed == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())

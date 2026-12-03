import re


def _registered_case_names(agent):
    listed = agent.call("list_dumps", {})
    cases = listed.get("cases") if isinstance(listed, dict) else None
    if not isinstance(cases, list):
        return None
    return [c["case_id"] for c in cases if isinstance(c, dict) and c.get("available") is True and isinstance(c.get("case_id"), str)]


def _which_case(agent, action):
    """Guide with the real registered names instead of a fixed example."""
    names = _registered_case_names(agent)
    if names:
        if len(names) == 1:
            message = f"등록된 덤프는 {names[0]} 하나입니다."
        else:
            message = "어느 덤프를 분석할까요?\n" + "\n".join(
                "  " + ", ".join(names[i:i+4]) for i in range(0, len(names), 4))
    else:
        message = "등록된 목록에 분석할 수 있는 덤프가 없습니다." if names == [] else "어느 덤프를 분석할까요?"
    return {"status": "clarification", "input_request": "analysis_case", "action": action,
            "cases": names or [], "message": message + "\n덤프 이름이나 case.json 경로를 입력하세요. 현재 폴더의 case.json은 . 으로 선택합니다. 빈 입력은 취소합니다."}


def read_coverage(agent):
    """Read coverage of the selected run, distinguishing job status from evidence."""
    from ..screens import render_screens
    from ..router import safe_text

    run_id = agent.state["run_id"]
    if not run_id:
        return agent.need_run()
    status = agent.call("get_status", {"run_id": run_id})
    if status.get("status") != "complete":
        return status

    evidence = []
    lines = [f"분석 작업 {safe_text(run_id)} 완료"]
    coverage_state = "unavailable"
    for view, label in (("summary", "분석 요약을"), ("coverage", "수집 범위를")):
        result = agent.call("get_result", {"run_id": run_id, "view": view, "limit": 10, "offset": 0})
        source = result.get("evidence")
        if result.get("status") not in ("ok", "limited") or not isinstance(source, dict):
            lines.append(f"{label} 조회하지 못했습니다.")
            continue
        evidence.append(source)
        if view == "coverage":
            table = source.get("digest") if isinstance(source.get("digest"), dict) else {}
            total, rows = table.get("total"), source.get("data")
            omitted = type(total) is int and isinstance(rows, list) and len(rows) < total
            if result.get("status") == "limited" or table.get("partial") or source.get("truncated") or omitted:
                coverage_state = "partial"
                lines.append("지금 표시된 수집 범위는 일부입니다. 확인하지 못한 노드·파드가 있는지 판단할 수 없습니다.")
            elif type(total) is int and total == 0 and isinstance(rows, list) and not rows:
                coverage_state = "not_recorded"
                lines.append("누락 범위를 특정할 수집 범위 기록이 없습니다.")
            elif isinstance(rows, list) and rows:
                coverage_state = "observed"
            else:
                lines.append("조회 결과에서 수집 범위 기록 여부를 판정할 수 없습니다.")
    if evidence:
        lines.append(render_screens(evidence))
    return {**status, "message": "\n".join(lines), "evidence": evidence, "coverage_state": coverage_state}


def run(agent, decision):
    action = decision.action or "start_analysis"
    if action == "get_status":
        if not agent.state["run_id"]:
            return agent.need_run()
        question = agent.state.get("question", "")
        if re.search(r"빠진|누락|수집\s*범위|커버리지|partial", question, re.I):
            return read_coverage(agent)
        return agent.call("get_status", {"run_id": agent.state["run_id"]})
    case_id = agent.state["case_id"]
    if not case_id:
        return _which_case(agent, action)
    return run_selected(agent, case_id, action)


def run_selected(agent, case_id, action):
    checked = agent.call("check_case", {"case_id": case_id})
    if action == "check_case" or checked.get("status") in ("error", "invalid", "failed") or checked.get("passed") is False:
        return checked
    return agent.call("start_analysis", {"case_id": case_id, "verify_hashes": False, "fresh": True})

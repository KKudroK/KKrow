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


def run(agent, decision):
    action = decision.action or "start_analysis"
    if action == "get_status":
        if not agent.state["run_id"]:
            return agent.need_run()
        run_id = agent.state["run_id"]
        status = agent.call("get_status", {"run_id": run_id})
        question = agent.state.get("question", "")
        if status.get("status") != "complete" or not re.search(r"빠진|누락|수집\s*범위|커버리지|partial", question, re.I):
            return status
        from ..screens import render_screens
        from ..router import safe_text

        results = [agent.call("get_result", {"run_id": run_id, "view": view, "limit": 10, "offset": 0})
                   for view in ("summary", "coverage")]
        evidence = [item["evidence"] for item in results if item.get("status") == "ok" and isinstance(item.get("evidence"), dict)]
        lines = [f"분석 작업 {safe_text(run_id)}: 완료"]
        if len(evidence) != len(results):
            lines.append("일부 분석 상태 또는 수집 범위를 조회하지 못했습니다.")
        if results[-1].get("status") == "ok" and (results[-1].get("evidence") or {}).get("digest", {}).get("total") == 0:
            lines.append("누락 범위를 특정할 수집 범위 기록이 없습니다.")
        if evidence:
            lines.append(render_screens(evidence))
        return {**status, "message": "\n".join(lines), "evidence": evidence}
    case_id = agent.state["case_id"]
    if not case_id:
        return _which_case(agent, action)
    return run_selected(agent, case_id, action)


def run_selected(agent, case_id, action):
    checked = agent.call("check_case", {"case_id": case_id})
    if action == "check_case" or checked.get("status") in ("error", "invalid", "failed") or checked.get("passed") is False:
        return checked
    return agent.call("start_analysis", {"case_id": case_id, "verify_hashes": False})

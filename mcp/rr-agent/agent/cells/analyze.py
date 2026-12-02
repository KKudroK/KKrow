def _registered_case_names(agent):
    listed = agent.call("list_dumps", {})
    cases = listed.get("cases") if isinstance(listed, dict) else None
    if not isinstance(cases, list):
        return None
    return [c["case_id"] for c in cases if isinstance(c, dict) and c.get("available") is True and isinstance(c.get("case_id"), str)]


def _which_case(agent):
    """Guide with the real registered names instead of a fixed example."""
    names = _registered_case_names(agent)
    if names is None:
        return {"status": "clarification", "message": "분석할 덤프 이름을 알려 주세요. '덤프 목록'으로 등록된 이름을 볼 수 있습니다."}
    if not names:
        return {"status": "clarification", "message": "분석할 수 있는 덤프가 없습니다. 서버의 dumps 폴더(config.toml [paths].dumps)나 [cases] 등록을 확인해 주세요."}
    if len(names) == 1:
        return {"status": "clarification", "message": f"분석할 덤프를 정해 주세요. 등록된 덤프는 {names[0]} 하나입니다. '{names[0]} 분석해 줘'라고 하거나 /case {names[0]} 로 고를 수 있습니다."}
    shown = ", ".join(names[:10]) + (f" 외 {len(names) - 10}개" if len(names) > 10 else "")
    return {"status": "clarification", "message": f"어느 덤프를 분석할까요? 등록된 덤프: {shown}. 이름을 넣어 다시 말씀하거나 /case 이름 으로 골라 주세요."}


def run(agent, decision):
    action = decision.action or "start_analysis"
    if action == "get_status":
        if not agent.state["run_id"]:
            return agent.need_run()
        return agent.call("get_status", {"run_id": agent.state["run_id"]})
    case_id = agent.state["case_id"]
    if not case_id:
        return _which_case(agent)
    checked = agent.call("check_case", {"case_id": case_id})
    if action == "check_case" or checked.get("status") in ("error", "invalid", "failed"):
        return checked
    return agent.call("start_analysis", {"case_id": case_id, "verify_hashes": False})

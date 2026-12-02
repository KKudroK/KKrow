def run(agent, decision):
    if not agent.state["run_id"]:
        return agent.need_run()
    result = agent.call("extract_iocs", {"run_id": agent.state["run_id"]})
    if decision.action == "extract_iocs" or result.get("status") == "error":
        return result
    items = result.get("items", result.get("data", []))
    if not isinstance(items, list) or not items:
        return {"status": "ok", "message": "외부 조회에 사용할 공개 지표가 없습니다.", "items": []}
    # "아까 그 IP": only the indicator the analyst pointed at or named.
    wanted = set((getattr(agent, "targets", None) or {}).get("iocs", []))
    if wanted:
        items = [item for item in items if isinstance(item, dict) and item.get("value") in wanted]
        if not items:
            return {"status": "ok", "items": [],
                    "message": "가리킨 지표가 이번 결과의 공개 지표 목록에 없습니다. 공개 IP·도메인·해시만 외부로 조회할 수 있습니다."}
    return agent.call("lookup_iocs", {"items": items, "run_id": agent.state["run_id"]})

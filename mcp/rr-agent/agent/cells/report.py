def run(agent, decision):
    run_id = agent.state["run_id"]
    if not run_id:
        return agent.need_run()
    if decision.action == "list_reports":
        return agent.call("list_reports", {"run_id": run_id})
    evidence = agent.call("get_evidence", {"run_id": run_id})
    if evidence.get("status") == "error":
        return evidence
    summary = agent.explain(evidence, purpose="report") if not agent.offline else ""
    if not summary and not agent.offline:
        summary = agent.explain(evidence, purpose="report", retry=True)
    format_name = "html" if "html" in agent.state["question"].lower() else "pdf"
    result = agent.call("build_report", {"run_id": run_id, "format": format_name, "summary_text": summary})
    # A rejected model summary gets one retry, then a deterministic report.
    if result.get("status") == "error" and summary:
        summary = agent.explain(evidence, purpose="report", retry=True)
        result = agent.call("build_report", {"run_id": run_id, "format": format_name, "summary_text": summary})
        if result.get("status") == "error":
            result = agent.call("build_report", {"run_id": run_id, "format": format_name, "summary_text": ""})
    return result

def run(agent, decision):
    run_id = agent.state["run_id"]
    if not run_id:
        return agent.need_run()
    if decision.action == "list_reports":
        return agent.call("list_reports", {"run_id": run_id})
    format_name = "html" if "html" in agent.state["question"].lower() else "pdf"
    # The report tool reads stored evidence and builds the report from its template.
    return agent.call("build_report", {"run_id": run_id, "format": format_name, "summary_text": ""})

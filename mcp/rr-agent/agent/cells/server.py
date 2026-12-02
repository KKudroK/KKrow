def run(agent, decision):
    action = decision.action or "list_dumps"
    args = {}
    if action == "get_audit":
        if not agent.state["run_id"]:
            return agent.need_run()
        args["run_id"] = agent.state["run_id"]
    elif action == "cleanup":
        target = "logs" if any(word in agent.state["question"].lower() for word in ("로그", "log")) else "reports"
        args = {"target": target, "dry_run": True}
        preview = agent.call("cleanup", args)
        # Service creates a concrete approval from the same target when execution
        # is requested; the model never supplies an approval flag or token.
        if preview.get("status") == "error":
            return preview
        return agent.call("cleanup", {"target": target, "dry_run": False})
    return agent.call(action, args)

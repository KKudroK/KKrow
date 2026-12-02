from typing import TypedDict


class AgentState(TypedDict):
    question: str
    route: str | None
    case_id: str | None
    run_id: str | None
    focus: dict
    evidence: list[dict]
    pending: dict | None
    # What the router reads about the conversation (agent/memo.py).
    memo: dict
    # Real dump/run names from the server; None until loaded.
    catalog: dict


def initial_state() -> AgentState:
    return {"question": "", "route": None, "case_id": None, "run_id": None,
            "focus": {}, "evidence": [], "pending": None,
            "memo": {"last": None, "asked": None, "items": [], "history": []},
            "catalog": {"cases": None, "runs": None, "pods": {}}}

"""Compare memory observations with the reputation already stored for them."""

from ..router import RouteDecision
from . import query_fixed


def _without_reputation(selectors):
    base = dict(selectors)
    options = [option for option in base.pop("option", ()) if option != "with_reputation"]
    if options:
        base["option"] = options
    return base


def _checked_read(result):
    check = next(iter(result.get("answer_checks", ())), {})
    envelope = result.get("evidence")
    if (check.get("status") not in ("ok", "limited") or not check.get("evidence_id")
            or not isinstance(envelope, dict) or envelope.get("id") != check["evidence_id"]):
        envelope = None
    count = check.get("count")
    if envelope is None or check.get("complete") is not True or type(count) is not int:
        count = None
    return count, envelope, check


def run(agent, screens):
    """Read both totals under the same scope, using one native page per lookup."""
    if not agent.state.get("run_id"):
        return {**agent.need_run(), "checked_response": True}
    if len(screens) > 1 or (screens and screens[0].get("view") != "indicators"):
        return {"status": "clarification", "checked_response": True,
                "message": "IOC 저장 현황을 확인할 지표 범위를 하나 지정해 주세요."}

    screen = screens[0] if screens else {}
    filters = _without_reputation({key: screen[key] for key in query_fixed.FIXED_SELECTORS if screen.get(key)})
    stored_filters = {**filters, "option": [*filters.get("option", ()), "with_reputation"]}
    observed_result = query_fixed.run(
        agent, RouteDecision("query", view="indicators", filters=filters),
        whole_run=not screens, infer_pid=False, answer_role="indicator_observations",
    )
    if observed_result.get("status") == "clarification":
        return {**observed_result, "checked_response": True}
    stored_result = query_fixed.run(
        agent, RouteDecision("query", view="indicators", filters=stored_filters),
        whole_run=not screens, infer_pid=False, answer_role="indicator_reputation",
    )
    if stored_result.get("status") == "clarification":
        return {**stored_result, "checked_response": True}
    observed, observed_evidence, observed_check = _checked_read(observed_result)
    stored, stored_evidence, stored_check = _checked_read(stored_result)
    if observed_evidence is not None and stored_evidence is not None and (
            observed_check["run_id"] != stored_check["run_id"]
            or observed_check["selector"] != _without_reputation(stored_check["selector"])
            or observed is not None and stored is not None and stored > observed):
        stored, stored_evidence = None, None

    distinct = "distinct" in filters.get("option", ())
    label = "고유 지표" if distinct else "지표 관측"
    unit = "개" if distinct else "건"
    observed_text = f"{observed:,}{unit}" if observed is not None else "수 미확인"
    stored_text = f"{stored:,}{unit}" if stored is not None else "수 미확인"
    lead = f"조회 범위의 {label} {observed_text} · 저장된 평판이 있는 {label} {stored_text}."
    evidence = [env for env in (observed_evidence, stored_evidence) if env is not None]
    return {
        "status": "ok" if observed is not None and stored is not None else "limited",
        "indicator_status": {"observed": observed, "with_reputation": stored, "distinct": distinct},
        "checked_response": True,
        **({"checked_lead": lead, "evidence": evidence} if evidence else {"message": lead}),
    }

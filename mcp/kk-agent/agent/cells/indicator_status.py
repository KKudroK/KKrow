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


def _read(agent, filters, role, *, whole_run=False):
    return query_fixed.run(
        agent, RouteDecision("query", view="indicators", filters=filters),
        whole_run=whole_run, infer_pid=False, answer_role=role,
    )


def run(agent, screens, *, stored_result=None):
    """Read both totals under the same scope, using one native page per lookup."""
    if not agent.state.get("run_id"):
        return {**agent.need_run(), "checked_response": True}
    if len(screens) > 1 or (screens and screens[0].get("view") != "indicators"):
        return {"status": "clarification", "checked_response": True,
                "message": "IOC 저장 현황을 확인할 지표 범위를 하나 지정해 주세요."}

    screen = screens[0] if screens else {}
    filters = _without_reputation({key: screen[key] for key in query_fixed.FIXED_SELECTORS if screen.get(key)})
    stored_filters = {**filters, "option": [*filters.get("option", ()), "with_reputation"]}
    observed_result = _read(agent, filters, "indicator_observations", whole_run=not screens)
    if observed_result.get("status") == "clarification":
        return {**observed_result, "checked_response": True}
    if stored_result is None:
        stored_result = _read(agent, stored_filters, "indicator_reputation", whole_run=not screens)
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


def show_ranked(agent, screen):
    """Use native reputation order. Count unranked observations only if the ranked set is empty."""
    filters = {key: screen[key] for key in query_fixed.FIXED_SELECTORS if screen.get(key)}
    ranked = _read(agent, filters, "indicator_reputation")
    count, envelope, _ = _checked_read(ranked)
    if count is None:
        if ranked.get("status") not in ("ok", "limited"):
            return ranked
        if envelope is None:
            return {"status": "limited", "message": "요청한 범위의 저장 평판을 확인하지 못했습니다.",
                    "checked_response": True}
        return {**ranked, "status": "limited", "checked_response": True,
                "checked_lead": "전체 저장 평판 건수는 확인하지 못했습니다. 확인된 행을 보여 줍니다."}

    distinct = "distinct" in filters.get("option", ())
    scope = "공인 IP 지표" if filters.get("kind") == "ip" and filters.get("scope") == "public" else "지표"
    label = scope if distinct else f"{scope} 관측"
    unit = "개" if distinct else "건"
    if count:
        lead = (f"저장된 VirusTotal 평판이 있는 {label} {count:,}{unit}입니다. "
                "악성 판정 수가 높은 순이며, 같으면 의심 판정 수로 정렬했습니다.")
        return {**ranked, "checked_lead": lead, "checked_response": True}

    coverage = run(agent, [screen], stored_result=ranked)
    counts = coverage.get("indicator_status") or {}
    if counts.get("with_reputation") != 0:
        return coverage
    observed = counts.get("observed")
    seen = (f"조회 범위에서 {label} {observed:,}{unit} 확인됐습니다. " if observed is not None
            else "조회 범위의 전체 관측 건수는 확인하지 못했습니다. ")
    return {**coverage, "checked_lead": seen + "저장된 평판이 0" + unit
            + "여서 위험도 순위를 매길 수 없습니다."}

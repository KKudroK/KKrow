"""Interpret a validated network-scope choice without guessing cluster membership."""

from .grounded import checked


NETWORK_SCOPE_CHOICES = ("public_destination", "cluster_boundary", "external_unspecified")
SCOPE_QUESTION = "공인 목적지만 볼까요, 클러스터 밖 사설망도 포함할까요?"


def resolve(plan: dict) -> dict | None:
    """Apply a public-destination filter, or stop before an unsupported read."""
    scope = plan.get("network_scope")
    if scope is None:
        return None
    if scope == "external_unspecified":
        return checked(
            {"status": "clarification", "clarification_kind": "network_scope", "message": SCOPE_QUESTION},
            None,
        )
    if scope == "cluster_boundary":
        return checked(
            {"status": "limited",
             "message": "이 분석에서 클러스터 밖 목적지를 판별할 수 없습니다. "
                        "현재 조회할 수 있는 연결 튜플과 파드 목록에는 클러스터 네트워크 경계가 기록되어 있지 않습니다."},
            None,
        )
    if scope != "public_destination":
        raise ValueError("Invalid network scope")

    screens = plan.get("screens") or ()
    if not screens or plan.get("intent") or any(screen["view"] != "conntrack" for screen in screens):
        return checked(
            {"status": "clarification", "clarification_kind": "network_scope",
             "message": "공인 목적지 조건은 연결 추적의 원래 목적지 IP에 적용할 수 있습니다. 연결 목록을 볼까요?"},
            None,
        )
    if any(screen.get("destination_scope") not in (None, "public") for screen in screens):
        return checked(
            {"status": "clarification", "clarification_kind": "network_scope", "message": SCOPE_QUESTION},
            None,
        )
    plan["screens"] = [{**screen, "destination_scope": "public"} for screen in screens]
    return None

"""Verified memory observations used by explanation and provenance turns."""
from __future__ import annotations

import re

from .router import safe_evidence


INCIDENT_VIEWS = frozenset({"activities", "anomalies", "between", "chains", "conntrack", "diagnostics",
                            "drift", "indicators", "sessions", "sockets", "timeline"})
PURPOSE_VIEWS = ("processes", "sessions", "activities", "indicators")
_EVIDENCE_ID = re.compile(r"E-[a-f0-9]{16}")
_MAX_RECEIPT = 6
_MAX_CLAIMS = 24
_PROCESS_IDENTITY_FIELDS = ["host_pid", "node_id", "process_key", "comm", "exe_path", "parent_comm", "ppid",
                            "pod_uid", "pod_name", "lifecycle"]
_SCOPES = {"private": "사설", "public": "공인", "loopback": "루프백", "link_local": "링크 로컬", "other": "기타"}
_VIEW_FIELDS = {
    "activities": (("verb", "행위"), ("certainty", "확실성"), ("temporal_state", "상태"), ("object_label", "대상")),
    "anomalies": (("kind", "관측 종류"), ("severity", "심각도")),
    "between": (("relation_kind", "관계"), ("confidence", "신뢰도"), ("dst_endpoint", "상대")),
    "chains": (("chain_kind", "묶인 근거 종류"), ("confidence", "신뢰도")),
    "conntrack": (("protocol", "프로토콜"), ("orig_dst_ip", "연결 대상"), ("orig_dst_port", "포트")),
    "diagnostics": (("code", "진단"), ("severity", "심각도")),
    "drift": (("drift_kind", "변조 관측 분류"), ("path", "경로"), ("lifecycle", "상태")),
    "indicators": (("indicator_value", "지표"), ("source_table", "출처 화면"), ("source_key", "출처 키")),
    "processes": (("comm", "프로세스"), ("host_pid", "PID"), ("exe_path", "실행 파일 경로"),
                  ("parent_comm", "부모"), ("ppid", "부모 PID")),
    "sessions": (("protocol", "복원 데이터 종류"), ("source_kind", "복원 출처"), ("direction", "방향"),
                 ("remote_endpoint", "상대 주소"), ("status_code", "복원 응답 코드")),
    "sockets": (("protocol", "프로토콜"), ("state", "상태"), ("dst_ip", "목적지 주소"), ("dst_port", "포트")),
    "timeline": (("verb", "행위"), ("entry_kind", "종류"), ("temporal_state", "상태")),
}


def _text(value, limit=95):
    if type(value) not in (str, int, float) or not str(value).strip():
        return ""
    if str(value) in ("[REDACTED]", "[LOCAL_PATH]", "[PATH]"):
        return ""
    return " ".join(safe_evidence(str(value)).split())[:limit]


def observations(result, run_id, *, row_limit=8):
    """Project exact loaded rows, with original JSON pointers and no generated assertions."""
    if not run_id or result.get("status") not in {"ok", "limited"}:
        return []
    evidence = result.get("evidence")
    envelopes = evidence if isinstance(evidence, list) else [evidence]
    claims = []
    for envelope in envelopes:
        if not isinstance(envelope, dict) or envelope.get("run_id") != run_id:
            continue
        eid, view, data = (envelope.get(field) for field in ("id", "view", "data"))
        if not isinstance(eid, str) or not _EVIDENCE_ID.fullmatch(eid) or view not in _VIEW_FIELDS:
            continue
        scope = envelope.get("scope") or {}
        if not isinstance(scope, dict) or scope.get("unscoped_pod"):
            continue
        digest = envelope.get("digest") or {}
        single_result = (isinstance(digest, dict) and type(digest.get("total")) is int and digest["total"] == 1
                         and (digest.get("partial") is not True or digest.get("known_total") is True))
        for index, row in enumerate(data[:row_limit] if isinstance(data, list) else []):
            if not isinstance(row, dict):
                continue
            projected = []
            endpoints = row.get("endpoint_scopes")
            source_ref = row.get("source_ref") if view == "indicators" else None
            if isinstance(source_ref, dict):
                row = {**row, "source_table": source_ref.get("table") or row.get("source_table"),
                       "source_key": source_ref.get("row_id") or row.get("source_key")}
            for field, caption in _VIEW_FIELDS[view]:
                if not (value := _text(row.get(field))):
                    continue
                ip_scope = endpoints.get(field) if isinstance(endpoints, dict) else None
                suffix = f" ({_SCOPES[ip_scope]} IP)" if isinstance(ip_scope, str) and ip_scope in _SCOPES else ""
                projected.append(f"{caption} {value}{suffix}")
            if not projected:
                continue
            process_key = row.get("subject_id") if view == "activities" and row.get("subject_kind") == "process" else row.get("process_key")
            claims.append({"view": view, "evidence_id": eid, "path": f"/{index}", "run_id": run_id,
                           "node": _text(row.get("node_id")), "pid": row.get("host_pid"),
                           "process_key": _text(process_key), "comm": _text(row.get("comm")),
                           "exe_path": _text(row.get("exe_path")), "pod_uid": _text(row.get("pod_uid") or row.get("subject_pod_uid")),
                           "pod": _text(row.get("pod_name")), "single_result": single_result, "label": " · ".join(projected)})
            if len(claims) >= _MAX_CLAIMS:
                return claims
    return claims


def remember(memo, run_id, result):
    if result.get("status") in ("clarification", "error", "approval_required"):
        return
    claims = result.get("checked_claims")
    if claims is None:
        claims = observations(result, run_id)
    if claims:
        memo["last_receipt"] = [claim for claim in claims[:_MAX_RECEIPT] if claim.get("run_id") == run_id]
    else:
        memo.pop("last_receipt", None)


def previous_receipt(state):
    run_id = state.get("run_id")
    return [claim for claim in (state.get("memo") or {}).get("last_receipt", ()) if claim.get("run_id") == run_id]


def subject_claims(agent, plan):
    """Narrow a prior receipt only by the explicit subject or a resolved screen row."""
    receipt = previous_receipt(agent.state)
    pod = (agent.targets.get("pod") or {}).get("uid") or (agent.state.get("focus") or {}).get("pod")
    if pod:
        receipt = [claim for claim in receipt if claim.get("pod_uid") == pod]
    refs = agent.targets.get("items") or ()
    if refs:
        if len(refs) != 1:
            return []
        target = refs[0].get("target") or {}
        process = target.get("process") or {}
        key = process.get("key") or process.get("process_key")
        ref_id = target.get("evidence_id") or refs[0].get("evidence_id")
        if (plan.get("intent") != "process_purpose" and ref_id and target.get("evidence_path")
                and target.get("evidence_run") == agent.state.get("run_id")):
            receipt = [claim for claim in receipt if claim["evidence_id"] == ref_id
                       and claim["path"] == target["evidence_path"]]
        elif key and process.get("node") and process.get("run_id") == agent.state.get("run_id"):
            receipt = [claim for claim in receipt if claim["process_key"] == key and claim["node"] == process["node"]]
        else:
            return []
    if pid := plan.get("process_pid"):
        receipt = [claim for claim in receipt if claim.get("pid") == pid]
        if len({(claim["node"], claim["process_key"]) for claim in receipt}) > 1:
            return []
    if name := plan.get("process_name"):
        receipt = [claim for claim in receipt if _matches_name(claim, name)]
    return receipt


def identity(claims):
    identities = {(item["node"], item["pid"], item["process_key"]) for item in claims
                  if item["node"] and item["process_key"] and type(item["pid"]) is int}
    return next(iter(identities)) if len(identities) == 1 else None


def _matches_name(claim, name):
    return name.casefold() in {claim["comm"].casefold(),
                              claim["exe_path"].replace("\\", "/").rsplit("/", 1)[-1].casefold()}


def render_claims(claims):
    return "\n".join(f"· {claim['label']} [{claim['evidence_id']}]"
                     + (f" · {claim['node']}" if claim["node"] else "")
                     for claim in claims)


def checked(result, lead, claims=()):
    claims = list(claims)[:_MAX_RECEIPT]
    if not lead:
        return {**result, "checked_response": True}
    return {**result, "checked_response": True, "checked_lead": lead, "checked_claims": claims,
            "evidence_ids": list(dict.fromkeys(claim["evidence_id"] for claim in claims))}


def explain_previous(agent, plan):
    if plan.get("basis") == "current":
        return checked({"status": "clarification", "message": "다시 확인할 직전 근거 또는 화면 번호를 지정해 주세요."}, None)
    claims = subject_claims(agent, plan)
    if not claims:
        return checked({"status": "clarification", "message": "이 범위의 직전 근거를 특정하지 못했습니다. 파드, 프로세스 또는 화면 번호를 지정해 주세요."}, None)
    lead = "직전 답변에서 다시 확인할 수 있는 메모리 근거입니다."
    if all(claim["view"] == "processes" for claim in claims):
        lead = "직전 근거로 프로세스 식별 정보와 부모 관계를 확인했습니다. 수행 목적을 확인하려면 해당 프로세스의 행위나 복원 데이터를 확인해야 합니다."
    elif any(claim["view"] == "indicators" for claim in claims):
        lead = "지표는 아래 출처에서 관측됐습니다. 지표에 나온 사실만으로 악성이나 수행 목적을 판정할 수 없습니다."
    return checked({"status": "ok", "message": render_claims(claims)}, lead, claims)


def _behavior_claims(envelope, reference, name):
    """Summarize separate evidence types without claiming a code path executed."""
    data = envelope["data"]
    result = []
    calls_by_caller = {}
    for row in data.get("code_calls") or []:
        caller, callee = _text(row["caller"], 100), _text(row["callee"], 100)
        if caller and callee:
            scope = f" ({row['owners']}/{data['owners']}개 프로세스)" if row["owners"] < data["owners"] else ""
            calls_by_caller.setdefault(caller, []).append(callee + scope)
    if calls_by_caller:
        details = [f"{caller} → {', '.join(callees)}" for caller, callees in calls_by_caller.items()]
        result.append({**reference, "view": "code", "evidence_id": envelope["id"], "path": "/code_calls",
                       "comm": name or reference["comm"], "label": "복원 코드의 직접 호출 중 일부 · " + " / ".join(details)})
    for key, view, title, limit in (("sockets", "sockets", "소유 소켓에서 관측", 4),
                                     ("activities", "activities", "프로세스별 행위 기록", 4)):
        details = []
        for row in (data.get(key) or [])[:limit]:
            if key == "sockets":
                detail = (f"{_text(row['protocol'])} {_text(row['state'])} {row['count']}개"
                          f" · 송신량 양수 {row['sent_owners']}개 프로세스 · 수신량 양수 {row['received_owners']}개 프로세스")
            else:
                detail = (f"{_text(row['verb'])} {row['count']}건 · {_text(row['certainty'])}"
                          f" · {_text(row['temporal_state'])} · 출처 {_text(row['basis'])}")
            details.append(detail)
        if details:
            result.append({**reference, "view": view, "evidence_id": envelope["id"], "path": "/" + key,
                           "comm": name or reference["comm"], "label": title + " 중 일부 · " + " / ".join(details)})
    return result


def _read_purpose_behavior(agent, result, claims, name, *, unique):
    from .resolve import pod_scope

    owners = sorted({(claim["node"], claim["process_key"]) for claim in claims
                     if claim["node"] and claim["process_key"]})
    pod, _ = pod_scope(agent, "processes")
    if (len(owners) != len(claims) or not owners or (unique and len(owners) != 1)
            or (pod and any(claim["pod_uid"] != pod for claim in claims))):
        return {**result, "status": "limited"}, claims
    arguments = [{"node_id": node, "process_key": key} for node, key in owners]
    run_id = agent.state["run_id"]
    found = agent.call("process_behavior", {"run_id": run_id, "owners": arguments})
    evidence = found.get("evidence") or {}
    if (found.get("status") != "ok" or evidence.get("run_id") != run_id
            or evidence.get("view") != "process_behavior" or evidence.get("truncated")
            or (evidence.get("selector") or {}).get("owners") != arguments
            or not _EVIDENCE_ID.fullmatch(str(evidence.get("id") or ""))
            or not isinstance(data := evidence.get("data"), dict) or data.get("owners") != len(owners)):
        return {**result, "status": "limited"}, claims
    # A group receipt names only its common scope. It must not inherit one
    # member's node, PID, or process key and masquerade as a single owner.
    reference = {key: value if len({row[key] for row in claims}) == 1 else ""
                 for key, value in claims[0].items() if key not in {"label", "path"}}
    if len(owners) != 1:
        reference.update(node="", pid=None, process_key="", single_result=False)
    summary = _behavior_claims(evidence, reference, name)
    current = result.get("evidence")
    return {**result, "evidence": [*([current] if current else []), evidence],
            "purpose_behavior": bool(summary)}, [*summary, *claims]


def purpose_sources(agent, plan):
    """Read the subject before any behavioral screens, without widening an ambiguous PID.

    The subject is the plan's: one exact process (node, PID and key, resolved
    from the memo's current subject or a #ref), a PID, or a name. None of them
    is checked against the question's wording (12-08: "pid 6189" fetched the
    right row and then dropped it, because a copied "6189" was also used as a
    name). A PID names one process; a name is a condition only without one."""
    from .cells.lookup import comm_prefix
    from .cells.query_fixed import run as fixed_read
    from .resolve import pod_scope
    from .router import RouteDecision
    from mcp_server.session_fragments import MAX_OWNERS

    run_id = agent.state["run_id"]
    name = plan.get("process_name")
    pid = plan.get("process_pid")
    node, key = plan.get("process_node"), plan.get("process_key")
    result = {"status": "ok"}
    collect_group = getattr(agent, "scoped_process_evidence", False)
    exact = bool(pid and node and key)
    prior = not exact and (plan.get("basis") == "previous" or (
        bool(agent.targets.get("items")) and (not collect_group or plan.get("basis") != "current")))
    if exact:
        result = agent.call("find_rows", {"run_id": run_id, "view": "processes", "pid": pid, "node": node,
                                          "where": {"process_key": {"op": "eq", "value": key}},
                                          "fields": _PROCESS_IDENTITY_FIELDS, "limit": 2})
        claims = [claim for claim in observations(result, run_id)
                  if claim["node"] == node and claim["process_key"] == key and claim["pid"] == pid]
        owner = (node, pid, key) if claims else None
    elif prior:
        claims = subject_claims(agent, {**plan, "process_pid": pid})
        claims = [claim for claim in claims if claim["view"] == "processes"]
        exact_reference = bool(agent.targets.get("items"))
        owner = identity(claims) if exact_reference or any(claim["single_result"] for claim in claims) else None
    else:
        select = next((screen for screen in plan["screens"] if screen["view"] == "processes"), {})
        name = name or select.get("process_comm") or select.get("query")
        if not pid and not name:
            claims, owner = [], None
        else:
            filters = {"pid": pid} if pid else {"query": comm_prefix(name)}
            if collect_group:
                pod, scope = pod_scope(agent, "processes")
                if pod:
                    filters["pod"] = pod
                result = agent.call("find_rows", {"run_id": run_id, "view": "processes", "limit": MAX_OWNERS + 1,
                                                  "fields": _PROCESS_IDENTITY_FIELDS, **filters})
                envelope = result.get("evidence")
                if isinstance(envelope, dict) and scope:
                    envelope["scope"] = scope
            else:
                result = fixed_read(agent, RouteDecision("query", view="processes", filters=filters), infer_pid=False)
            claims = observations(result, run_id, row_limit=MAX_OWNERS if collect_group else 8)
            if name and not pid:
                claims = [claim for claim in claims if _matches_name(claim, name)]
            owner = identity(claims) if any(claim["single_result"] for claim in claims) else None
    if not claims:
        return checked({**result, "status": "clarification", "message": "해당 범위의 프로세스 근거를 확인하지 못했습니다. 이름, 파드 또는 PID를 지정해 주세요."}, None), []
    if pid is not None and owner is None:
        return checked({**result, "status": "clarification", "message": "해당 PID의 프로세스를 하나로 확인하지 못했습니다. 파드 또는 노드를 지정해 주세요."}, None), []
    if owner and isinstance(agent.targets, dict):
        row = next((claim for claim in claims if claim["view"] == "processes"), claims[0])
        agent.targets["subject"] = {key: value for key, value in {
            "run_id": run_id, "node": owner[0], "pid": owner[1], "process_key": owner[2],
            "name": row.get("comm") or None, "pod": row.get("pod") or None}.items() if value}

    if collect_group:
        if not prior:
            envelope = result.get("evidence") or {}
            digest = envelope.get("digest") or {}
            rows = envelope.get("data")
            if (result.get("complete") is not True or not isinstance(rows, list) or len(rows) > MAX_OWNERS
                    or digest.get("total") != len(rows) or envelope.get("truncated")):
                return checked({**result, "status": "clarification",
                                "message": "일치한 프로세스 전체를 확인하지 못했습니다. 파드나 PID로 좁혀 주세요."}, None), []
        return _read_purpose_behavior(agent, result, claims, name, unique=prior or pid is not None)

    envelopes = [result["evidence"]] if "evidence" in result else []
    if owner:
        node, host_pid, process_key = owner
        # The behavior screens the plan names, or all of them: the app reads
        # what a role question needs when the plan leaves screens empty.
        views = [screen["view"] for screen in plan["screens"]] or list(PURPOSE_VIEWS[1:])
        for view in dict.fromkeys(views):
            if view not in PURPOSE_VIEWS[1:]:
                continue
            pod, scope = pod_scope(agent, view)
            if scope.get("unscoped_pod"):
                continue
            selector = ({"where": {"subject_kind": "process", "subject_id": process_key}} if view == "activities"
                        else {"pid": host_pid, "where": {"process_key": {"op": "eq", "value": process_key}}})
            more = agent.call("find_rows", {"run_id": run_id, "view": view, "node": node, **selector, "limit": 6,
                              **({"pod": pod} if pod else {})})
            observed = observations(more, run_id)
            linked = [claim for claim in observed if claim["node"] == node
                      and claim["process_key"] == process_key]
            if linked:
                claims.extend(linked)
                rows = more["evidence"].get("data")
                if isinstance(rows, list) and len(rows) == len(linked):
                    envelopes.append(more["evidence"])
    if envelopes:
        result = {**result, "evidence": envelopes}
    return result, claims

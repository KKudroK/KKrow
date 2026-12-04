"""Render selections from actual tool evidence without trusting model prose."""
from __future__ import annotations

import json
import math
import re

from .router import safe_model_data, safe_text
from mcp_server.shaping import redact


_ID = re.compile(r"^(?:E-[a-f0-9]{16}|[DCS]-[A-Za-z0-9_-]+)$")
_INDEX = re.compile(r"^(?:0|[1-9][0-9]*)$")
_VIEWS = {"summary": "전체 요약", "nodes": "노드", "pods": "파드 목록", "pod": "파드 상세", "diff": "레플리카 비교",
          "processes": "프로세스", "code": "코드", "sockets": "소켓", "between": "통신 관계", "sessions": "세션",
          "secrets": "비밀정보", "drift": "변조 흔적", "host-accesses": "호스트 접근", "indicators": "지표",
          "activities": "행위", "timeline": "타임라인", "log": "커널 로그", "find": "전체 검색"}
_LABELS = {"session_id": "세션 ID", "drift_id": "변조 항목 ID", "node_name": "노드",
           "process_key": "프로세스 키", "byte_length": "바이트 길이", "host_pid": "호스트 PID",
           "comm": "프로세스 이름", "drift_kind": "관측 유형", "protocol": "프로토콜",
           "pod_name": "파드", "pod_namespace": "네임스페이스", "confidence": "신뢰도",
           "wire": "통신 관측", "size_bytes": "크기(바이트)", "recovered_bytes": "복원 바이트",
           "reconstruction_status": "복원 상태", "elf_classification": "분류"}
_PREFERRED = ("session_id", "drift_id", "comm", "host_pid", "process_key", "drift_kind",
              "byte_length", "node_name", "confidence", "wire", "protocol", "pod_name")
_CONSTRAINT = re.compile(r"(?i)(?:confidence|tier|wire|coverage|partial|reconstruction_status|capture_scope)")
_PRESENTATION_KEYS = frozenset({"run_id", "view", "limit", "offset", "fields"})


class EvidenceValidationError(ValueError):
    pass


def semantic_selector(selector):
    """Compare scope without pagination or MCP's inactive detail default."""
    return {key: value for key, value in selector.items()
            if key not in _PRESENTATION_KEYS and not (key == "detail" and value is False)}


def _sources(observations, run_id):
    """Only evidence returned by a successful relay in this investigation."""
    sources = {}
    for result in observations:
        if not isinstance(result, dict) or result.get("status") != "ok":
            continue
        envelope = result.get("evidence")
        envelopes = envelope if isinstance(envelope, list) else [envelope]
        for source in envelopes:
            if (not isinstance(source, dict) or "data" not in source
                    or not isinstance(source.get("id"), str) or not _ID.fullmatch(source["id"])):
                continue
            # Some old in-process fixtures omit run_id; the relay already enforces it.
            if source.get("run_id", run_id) != run_id:
                continue
            clean = safe_model_data(redact(source))
            previous = sources.get(source["id"])
            if previous is not None and previous != clean:
                raise EvidenceValidationError("conflicting_evidence_id")
            sources[source["id"]] = clean
    return sources


def _pointer(data, pointer):
    if not isinstance(pointer, str) or len(pointer) > 300 or (pointer and not pointer.startswith("/")):
        raise EvidenceValidationError("invalid_pointer")
    if not pointer:
        return data
    value = data
    for encoded in pointer[1:].split("/"):
        if re.search(r"~(?![01])", encoded):
            raise EvidenceValidationError("invalid_pointer_escape")
        key = encoded.replace("~1", "/").replace("~0", "~")
        if key in (".", ".."):
            raise EvidenceValidationError("invalid_pointer")
        if isinstance(value, list):
            if not _INDEX.fullmatch(key) or int(key) >= len(value):
                raise EvidenceValidationError("pointer_missing")
            value = value[int(key)]
        elif isinstance(value, dict) and key in value:
            value = value[key]
        else:
            raise EvidenceValidationError("pointer_missing")
    return value


def _scalar(value):
    if value is None:
        return "값 없음(null)"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            raise EvidenceValidationError("non_finite_value")
        return str(value)
    if isinstance(value, str):
        # JSON escaping makes newlines/terminal controls visible rather than active.
        return json.dumps(safe_text(redact(value)), ensure_ascii=False)[1:-1]
    if isinstance(value, list) and not value:
        return "이번 조회 범위에서 0건"
    if isinstance(value, dict) and not value:
        return "이번 조회에 반환된 필드 없음"
    raise EvidenceValidationError("select_scalar_or_empty_result")


def _constraints(value, path="", depth=0):
    if depth > 6:
        return []
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            current = path + "/" + str(key)
            if _CONSTRAINT.search(str(key)) and (not isinstance(item, (dict, list)) or not item):
                found.append((current, _scalar(item)))
            else:
                found.extend(_constraints(item, current, depth + 1))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_constraints(item, path + "/" + str(index), depth + 1))
    return found


def render_verified_facts(facts, observations, run_id):
    """Resolve pointers and render source values; model-provided values/prose are forbidden."""
    if not isinstance(facts, list) or not 1 <= len(facts) <= 8:
        raise EvidenceValidationError("facts_required")
    sources = _sources(observations, run_id)
    selected = []
    seen = set()
    for fact in facts:
        if not isinstance(fact, dict) or set(fact) != {"evidence_id", "path"}:
            raise EvidenceValidationError("invalid_fact_fields")
        evidence_id, pointer = fact["evidence_id"], fact["path"]
        if not isinstance(evidence_id, str) or evidence_id not in sources:
            raise EvidenceValidationError("unknown_evidence")
        if not isinstance(pointer, str):
            raise EvidenceValidationError("invalid_pointer")
        if (evidence_id, pointer) in seen:
            continue
        seen.add((evidence_id, pointer))
        value = _pointer(sources[evidence_id]["data"], pointer)
        text = _scalar(value)
        source = sources[evidence_id]
        if isinstance(value, (list, dict)) and not value and (source.get("truncated") or (source.get("digest") or {}).get("partial")):
            text = "반환된 표시 항목 없음; 결과가 잘려 있어 부재를 판정할 수 없습니다"
        if len(text.encode("utf-8")) > 1200:
            raise EvidenceValidationError("fact_value_too_large")
        selected.append((evidence_id, pointer, text))
    lines = ["조회한 근거에서 확인한 값:"]
    source_ids = list(dict.fromkeys(row[0] for row in selected))
    for evidence_id in source_ids:
        source = sources[evidence_id]
        view = str(source.get("view", "조회 결과"))
        label = _VIEWS.get(view, _scalar(view))
        lines.append(f"{label} [{evidence_id}]")
        for fact_id, pointer, text in selected:
            if fact_id != evidence_id:
                continue
            key = pointer.rsplit("/", 1)[-1].replace("~1", "/").replace("~0", "~") if pointer else "조회 결과"
            lines.append(f"- {_LABELS.get(key, _scalar(key))}: {text}")
        selector = source.get("selector", {})
        selector = selector if isinstance(selector, dict) else {}
        scope = ", ".join(f"{key}={_scalar(selector[key])}" for key in ("limit", "offset") if key in selector)
        if scope:
            lines.append("조회 범위: " + scope)
        if source.get("truncated"):
            lines.append("범위 제한: 반환된 근거가 잘려 있어 전체 결과를 나타내지 않습니다.")
        # Preserve caveats from selected records and global envelope metadata.
        constraints = _constraints(source["data"])
        if constraints:
            lines.append("원본 판정·범위: " + "; ".join(f"{_scalar(key)}={text}" for key, text in constraints))
        if source.get("interpretation"):
            lines.append("해석 범위: " + _scalar(source["interpretation"]))
    lines.append("위 값은 개별 관측입니다. 기록 사이의 실행·인과관계를 추가로 판정하지 않습니다.")
    message = "\n".join(lines)
    if len(message.encode("utf-8")) > 10000:
        raise EvidenceValidationError("facts_output_too_large")
    return {"message": message, "facts": [{"evidence_id": i, "path": p} for i, p, _ in selected],
            "evidence_ids": source_ids,
            # Values the agent code read from the sources (not the model or the
            # sandbox); the answer node may phrase them, never replace them.
            "values": [{"evidence_id": i, "path": p, "value": t} for i, p, t in selected]}


def evidence_catalog(observations, run_id):
    """Short actual field inventory for the next model step, never invented selectors."""
    out = []
    for evidence_id, source in list(_sources(observations, run_id).items())[-2:]:
        data = source["data"]
        if isinstance(data, list):
            row, prefix = (data[0], "/0") if data else (None, "")
        else:
            row, prefix = data, ""
        if isinstance(row, dict) and row:
            keys = [key for key in _PREFERRED if key in row]
            keys.extend(key for key in row if key not in keys)
            paths = [prefix + "/" + str(key).replace("~", "~0").replace("/", "~1")
                     for key in keys if not isinstance(row[key], (dict, list)) or not row[key]][:7]
        elif row is None or not isinstance(row, (dict, list)) or not row:
            paths = [prefix]
        else:
            paths = []
        out.append({"evidence_id": evidence_id, "view": _scalar(str(source.get("view", "")))[:40], "paths": paths,
                    "truncated": bool(source.get("truncated"))})
    while len(json.dumps(out, ensure_ascii=False).encode("utf-8")) > 800:
        longest = max(out, key=lambda row: len(json.dumps(row["paths"])))
        if longest["paths"]:
            longest["paths"].pop()
        else:
            out.remove(longest)
    return out

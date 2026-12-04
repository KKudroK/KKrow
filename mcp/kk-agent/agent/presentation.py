"""Human-readable views of trusted tool results, without model-made claims.

The structured result is never changed here. JSON mode can keep returning it.
Evidence values remain observations; formatting does not prove causality.
"""
from __future__ import annotations

import math
import re

from mcp_server.ioc import REPUTATION_NOT_STORED, STORED_REPUTATION_LOOKUP
from mcp_server.shaping import SENSITIVE, redact
from .router import safe_evidence, safe_text

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$")
_EVIDENCE = re.compile(r"^(?:E-[a-f0-9]{16}|[DCS]-[A-Za-z0-9_-]+)$")
_STATUSES = {
    "starting": "시작 준비 중", "started": "시작됨", "running": "진행 중",
    "complete": "완료", "failed": "실패", "interrupted": "중단됨",
    "missing": "결과 파일 없음", "error": "조회 실패", "partial": "일부 결과",
    "denied": "승인 거절", "cancelled": "취소됨", "expired": "승인 만료",
}
_VIEWS = {"summary": "전체 요약", "nodes": "노드", "pods": "파드 목록", "pod": "파드 상세", "diff": "레플리카 비교",
          "processes": "프로세스", "code": "코드", "sockets": "소켓", "between": "통신 관계", "sessions": "세션",
          "secrets": "비밀정보", "drift": "변조 흔적", "host-accesses": "호스트 접근", "indicators": "지표",
          "activities": "행위", "timeline": "타임라인", "log": "커널 로그", "find": "전체 검색"}
_SAFE_METADATA = {"process_key", "object_key", "thread_key", "container_key",
                  "key_sha256", "key_label", "secret_id", "token_id", "secrets",
                  "payload_hash_verified"}
_HIDDEN_KEYS = {"paths", "directory", "command", "argv", "code",
                "partial_json_preview", "log_tail"}


def _name(value):
    return value if isinstance(value, str) and _NAME.fullmatch(value) else "(이름 확인 불가)"


def _number(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _size(value):
    if not _number(value):
        return "확인 불가"
    return f"{value / (1024 ** 3):.2f} GiB"


def _status(value):
    return _STATUSES.get(value, "상태 확인 필요")


def _label(value):
    return " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", value).split())[:80]


def _value(value):
    if value is None:
        return "미기록(null)"
    if type(value) is bool:
        return "true" if value else "false"
    if type(value) in (int, float):
        return str(value) if math.isfinite(value) else "유효하지 않은 숫자"
    if isinstance(value, str):
        # Values are quoted as observations, never presented as instructions.
        text = re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", safe_evidence(redact(value)))
        text = " ".join(text.split())
        if text.startswith(("{", "[")) and text not in {"[REDACTED]", "[PATH]"}:
            return "(구조화된 문자열 생략)"
        return '"' + text[:180] + ('…"' if len(text) > 180 else '"')
    return "(값 생략)"


def _fields(value, prefix="", depth=0):
    """Yield scalar observations only; do not infer totals from a page."""
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                continue
            lower = key.lower()
            if (lower in _HIDDEN_KEYS or lower.endswith(("_paths", "_argv", "_command"))
                    or "preview" in lower
                    or (SENSITIVE.search(key) and lower not in _SAFE_METADATA)):
                continue
            visible_key = _label(key)
            label = f"{prefix}.{visible_key}" if prefix else visible_key
            if depth >= 3 and isinstance(item, (dict, list)):
                yield label, "(하위 항목 생략)"
            else:
                yield from _fields(item, label, depth + 1)
    elif isinstance(value, list):
        if not value:
            yield prefix or "값", "빈 목록"
        for index, item in enumerate(value):
            if index >= 5:
                yield prefix or "목록", "(나머지 항목 생략)"
                break
            yield from _fields(item, f"{prefix}[{index}]", depth + 1)
    else:
        yield prefix or "값", _value(value)


def render_evidence(evidence: dict, *, max_rows=5, max_fields=12) -> str | None:
    """Render an actual evidence envelope as bounded, attributed field values."""
    if (not isinstance(evidence, dict) or not _EVIDENCE.fullmatch(str(evidence.get("id", "")))
            or "data" not in evidence):
        return None
    if type(max_rows) is not int or type(max_fields) is not int or max_rows < 1 or max_fields < 1:
        raise ValueError("Presentation limits must be positive integers")
    view = _VIEWS.get(evidence.get("view"), "관측 결과")
    reference = f"[{evidence['id']}]"
    data = redact(evidence["data"])
    truncated = evidence.get("truncated") is True
    lines = [f"{view} 조회 {reference}"]
    rows = data if isinstance(data, list) else [data]
    if not rows:
        lines.append("이 조회 범위에서 반환된 항목은 0건입니다." if not truncated else
                     "결과가 잘려 표시할 항목을 확인할 수 없습니다.")
    else:
        if isinstance(data, list):
            lines.append(f"반환된 {len(rows)}건 중 최대 {max_rows}건을 표시합니다.")
        for index, row in enumerate(rows[:max_rows], 1):
            fields = list(_fields(row))
            if isinstance(data, list):
                lines.append(f"관측 {index}:")
            if not fields:
                lines.append("  표시할 수 있는 관측 필드가 없습니다.")
            for label, value in fields[:max_fields]:
                lines.append(f"  {label}: {value}")
            if len(fields) > max_fields:
                lines.append("  일부 필드는 생략했습니다.")
        if len(rows) > max_rows:
            lines.append("나머지 반환 항목은 생략했습니다.")
    notes = []
    if truncated:
        notes.append("원본 도구 응답이 잘렸습니다. 표시하지 않은 결과의 부재를 뜻하지 않습니다.")
    if isinstance(data, dict) and "partial_json_preview" in data:
        notes.append("도구 응답은 부분 결과입니다. 원문 전체를 복원한 결과가 아닙니다.")
    notes.append("조회한 관측값이며 실행·성공·인과관계를 별도로 입증하지 않습니다.")
    tail = "\n".join(notes)
    budget = 10000 - len(tail.encode("utf-8")) - 150
    shown, used = [], 0
    for line in lines:
        size = len(line.encode("utf-8")) + 1
        if used + size > budget:
            shown.append("표시 길이 한도로 일부 관측값을 생략했습니다.")
            break
        shown.append(line)
        used += size
    return "\n".join([*shown, *notes])


_IOC_LABELS = {"ip": "IP", "domain": "도메인", "md5": "해시", "sha1": "해시", "sha256": "해시"}
_PROVIDERS = {"show_indicators": "kkrow", "virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB", "malwarebazaar": "MalwareBazaar"}
_IOC_VALUE = re.compile(r"^[A-Za-z0-9.:_-]{1,253}$")


def _count(value):
    return type(value) is int and value >= 0


def _ioc_value(item):
    if not isinstance(item, dict):
        return "(값 확인 불가)", "기타"
    value = item.get("value")
    text = value if isinstance(value, str) and _IOC_VALUE.fullmatch(value) else "(값 확인 불가)"
    return text, _IOC_LABELS.get(item.get("type"), "기타")


_IOC_VIEWS = {"indicators": "지표", "between": "통신 관계", "sessions": "세션", "drift": "변조 흔적"}


def render_ioc_items(items: list, result: dict | None = None) -> str:
    """Indicators extracted locally (nothing was sent out). Code-written, no model (12-01: 86 s)."""
    result = result if isinstance(result, dict) else {}
    scanned = [_IOC_VIEWS.get(v, v) for v in result.get("scanned") or [] if isinstance(v, str)]
    failed = [_IOC_VIEWS.get(v, v) for v in result.get("failed") or [] if isinstance(v, str)]
    lines = []
    if scanned:
        lines.append("훑은 결과(run 전체): " + ", ".join(scanned))
    if failed:
        lines.append("읽지 못한 결과: " + ", ".join(failed) + " — 이 부분은 확인하지 못했습니다.")
    count = result.get("private_ip_count")
    if type(count) is int and count > 0:
        examples = [k for k in (result.get("private_ips") or {}) if isinstance(k, str) and re.fullmatch(r"[0-9.]{7,15}", k)][:5]
        lines.append(f"공개 지표 목록에서 제외한 내부·사설 IP {count}개" + (f" (예: {', '.join(examples)})" if examples else "") + ".")
    if not items:
        lines.insert(0, "관측된 공개 지표(공인 IP·도메인·해시)가 없습니다.")
        return "\n".join(lines)
    lines.insert(0, f"관측된 공개 지표: {len(items)}개")
    for number, item in enumerate(items[:30], 1):
        value, label = _ioc_value(item)
        refs = item.get("evidence_ids") if isinstance(item, dict) and isinstance(item.get("evidence_ids"), list) else []
        lines.append(f"{number}. {label}: {value}" + (f" (근거 {len(refs)}건)" if refs else ""))
    if len(items) > 30:
        lines.append("나머지 항목은 생략했습니다.")
    lines.append("저장된 평판을 보려면 '지표의 평판을 보여 줘'라고 요청해 주세요.")
    return "\n".join(lines)


def render_iocs(results: list) -> str:
    """Show the provider's recorded counts for each observed indicator."""
    lines = [f"{STORED_REPUTATION_LOOKUP} · {len(results)}건"]
    for number, row in enumerate(results[:30], 1):
        if not isinstance(row, dict):
            lines.append(f"{number}. 항목 구성을 확인할 수 없습니다.")
            continue
        value, label = _ioc_value(row.get("item"))
        provider_key = row.get("provider")
        provider = _PROVIDERS.get(provider_key, "평판 출처 미상")
        status = row.get("status")
        data = row.get("data") if isinstance(row.get("data"), dict) else {}
        if status == "ok" and provider_key == "virustotal":
            stats = data.get("last_analysis_stats") if isinstance(data.get("last_analysis_stats"), dict) else {}
            parts = [f"{name} {stats[key]}" for key, name in (("malicious", "악성"), ("suspicious", "의심"),
                                                              ("harmless", "정상"), ("undetected", "미탐지"))
                     if _count(stats.get(key))]
            detail = " · ".join(parts) or "판정 수치 없음"
            extra = [_label(data[k]) for k in ("country", "as_owner") if isinstance(data.get(k), str)]
            if extra:
                detail += " · " + " ".join(extra)
        elif status == "ok" and provider_key == "abuseipdb":
            score, total = data.get("abuseConfidenceScore"), data.get("totalReports")
            detail = (f"신고 점수 {score}" if _count(score) else "신고 점수 없음") + (f" · 신고 {total}건" if _count(total) else "")
        elif status == "ok" and provider_key == "malwarebazaar":
            matches = data.get("matches") if isinstance(data.get("matches"), list) else []
            signatures = [_label(m["signature"]) for m in matches if isinstance(m, dict) and isinstance(m.get("signature"), str)]
            detail = f"등록된 샘플 {len(matches)}건" + (f" · {signatures[0]}" if signatures else "")
        elif status == "not_found":
            detail = "기록 없음"
        elif status == "unavailable":
            detail = REPUTATION_NOT_STORED if row.get("reason") == "reputation_not_stored" else "평판을 읽을 수 없습니다"
        elif status == "unsupported":
            detail = "이 서비스에서 조회하지 않는 종류"
        else:
            detail = "조회 실패" + (f" (HTTP {row['http_status']})" if _count(row.get("http_status")) else "")
        lines.append(f"{number}. {value} ({label}) · {provider}: {detail}")
    if len(results) > 30:
        lines.append("나머지 항목은 생략했습니다.")
    lines.append("※ 평판은 각 서비스가 기록한 판정입니다. 실행이나 침해 여부는 분석 근거와 함께 확인하세요.")
    return "\n".join(lines)


_AUDIT_TOOLS = {"list_dumps": "덤프 목록", "list_runs": "분석 목록", "server_status": "서버 상태", "list_pods": "파드 목록 확인",
                "check_case": "입력 검사", "start_analysis": "분석 시작 요청", "get_status": "상태 확인",
                "get_result": "결과 조회", "get_audit": "감사 기록", "cleanup": "정리",
                "extract_iocs": "지표 추출", "lookup_iocs": STORED_REPUTATION_LOOKUP, "get_evidence": "근거 조회",
                "build_report": "보고서 생성", "list_reports": "보고서 목록", "human_approval": "사람 승인",
                "codeact": "CodeAct 코드 실행"}
_AUDIT_STATUS = {"ok": "성공", "error": "실패", "approval_required": "승인 대기", "denied": "거절",
                 "rejected": "검증 거부", "started": "시작됨", "preview": "미리보기", "expired": "만료"}


def _audit_detail(tool, arguments) -> str:
    """Which analyzer command a result query ran: '(파드 상세 · section=net)'."""
    import json
    if tool != "get_result":
        return ""
    try:
        args = json.loads(arguments) if isinstance(arguments, str) else arguments
    except ValueError:
        return ""
    if not isinstance(args, dict) or not isinstance(args.get("view"), str):
        return ""
    parts = [_VIEWS.get(args["view"], _label(args["view"])[:30])]
    for key in ("kind", "query", "section"):
        value = args.get(key)
        if isinstance(value, str) and value:
            parts.append(f"{key}={_label(value)[:40]}")
    if isinstance(args.get("pod"), str) and args["pod"]:
        parts.append("파드 지정")
    return " (" + " · ".join(parts) + ")"


def render_audit(records: list, truncated: bool = False) -> str:
    """Audit rows as time · action · status; arguments, hashes and code stay in --json."""
    from datetime import datetime, timedelta, timezone
    if not records:
        return "감사 기록이 없습니다."
    kst = timezone(timedelta(hours=9))
    lines = [f"감사 기록: 최근 {len(records)}건 (KST)"]
    for row in records[:20]:
        if not isinstance(row, dict):
            lines.append("- 항목 구성을 확인할 수 없습니다.")
            continue
        at = row.get("at")
        when = datetime.fromtimestamp(at, kst).strftime("%m-%d %H:%M:%S") if _number(at) else "시각 확인 불가"
        tool = row.get("tool")
        label = _AUDIT_TOOLS.get(tool, _label(tool) if isinstance(tool, str) else "작업")
        status = row.get("status")
        state = _AUDIT_STATUS.get(status, _label(status) if isinstance(status, str) else "상태 확인 불가")
        run = row.get("run_id")
        detail = _audit_detail(tool, row.get("arguments"))
        took = row.get("elapsed_ms")
        lines.append(f"- {when} {label}{detail}: {state}"
                     + (f" · {took / 1000:.1f}초" if type(took) is int and took >= 0 else "")
                     + (f" · {_name(run)}" if isinstance(run, str) and run else ""))
    if truncated or len(records) > 20:
        lines.append("나머지 기록은 생략했습니다.")
    lines.append("인자·결과 해시·생성 코드는 --json으로 볼 수 있습니다.")
    return "\n".join(lines)


def _when(at):
    from datetime import datetime, timedelta, timezone
    return datetime.fromtimestamp(at, timezone(timedelta(hours=9))).strftime("%m-%d %H:%M") if _number(at) else "시각 미상"


def _case_state(entry: dict) -> str:
    """Registered dump: its last input check and its runs, as recorded by the service."""
    if entry.get("available") is not True:
        return "입력 구성을 확인할 수 없음"
    parts = ["등록됨"]
    check = entry.get("check")
    if isinstance(check, dict):
        outcome = "통과" if check.get("passed") is True else "문제 있음" if check.get("passed") is False else "결과 미상"
        parts.append(f"입력 검사 {outcome}({_when(check.get('at'))})")
    elif "check" in entry:
        parts.append("입력 검사 기록 없음")
    runs = entry.get("runs")
    latest = entry.get("latest_run")
    if type(runs) is int:
        if runs and isinstance(latest, dict):
            parts.append(f"분석 {runs}건(최근: {_status(latest.get('status'))})")
        elif not runs:
            parts.append("분석 기록 없음")
    return " · ".join(parts)


def last_stage(tail) -> str | None:
    """The last non-empty line of the analyzer log, masked and shortened."""
    if not isinstance(tail, str):
        return None
    for raw in reversed(re.split(r"[\r\n]+", tail)):
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", raw)
        text = " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", safe_text(redact(text))).split())
        if text:
            return text if len(text) <= 120 else text[:119] + "…"
    return None


def status_label(status) -> str:
    return _status(status)


_FINDING_LABELS = {
    "tcp_socket": "TCP 소켓 기록",
    "tcp_conntrack": "TCP 연결 추적 기록",
    "http_request": "복원된 HTTP 요청",
    "send_activity": "전송 행위",
    "file_trace": "파일 흔적",
    "file_read": "읽기 행위",
    "file_write": "쓰기 행위",
}
_FINDING_LIMITS = {
    "incomplete": "일부 범위만 확인 · 전체 건수 미확인",
    "scope_unresolved": "조회 범위를 확정할 수 없어 미조회",
    "scope_mismatch": "요청한 조회 범위와 근거가 일치하지 않습니다.",
    "not_run": "미조회",
    "failed": "조회 실패",
    "unverified": "근거 미확인",
}


def _render_findings(findings):
    from .screens import TITLES, UNITS

    roles = {item["role"] for item in findings}
    cross_run = len({item["run_id"] for item in findings}) > 1
    # Lead with the observed TCP trail. The per-view screens and row numbering
    # retain execution order, and the socket and conntrack counts remain separate.
    ordered = sorted(findings, key=lambda item: not (
        item["role"] == "tcp_conntrack" and item["state"] in ("observed", "lower_bound")))
    lines = []
    for item in ordered:
        role, view, state = item["role"], item["view"], item["state"]
        label = _FINDING_LABELS.get(role) or TITLES.get(view, "조회 결과")
        if cross_run:
            label += f" ({_name(item['run_id'])})"
        unit = UNITS.get(view, "건") if role == "view" else "건"
        if state == "observed":
            line = f"{label} {item['count']}{unit} 확인"
        elif state == "empty":
            line = f"{label} · 해당 조회 범위에서 0{unit}"
        elif state == "lower_bound":
            line = f"{label} · 조회한 범위에서 {item['count']}{unit} 확인 · 전체 건수 미확인"
        else:
            line = f"{label} · {_FINDING_LIMITS[state]}"
        evidence_id = item.get("evidence_id")
        lines.append(f"{line} [{evidence_id}]" if isinstance(evidence_id, str) and _EVIDENCE.fullmatch(evidence_id) else line)
    if {"http_request", "send_activity"} <= roles and any(
        item["view"] in ("sockets", "conntrack") for item in findings
    ):
        send_observed = any(item["role"] == "send_activity" and item["state"] in ("observed", "lower_bound")
                            for item in findings)
        lines.append("데이터 전송 성공 여부는 이 근거만으로 판단할 수 없습니다." if send_observed
                     else "데이터 전송 여부는 이 근거만으로 판단할 수 없습니다.")
    return "\n".join(lines)


def render_result(result: dict, *, detail_notes=()) -> str | None:
    if isinstance(result, dict) and result.get("status") in ("ok", "limited") and result.get("answer_findings"):
        summary = _render_findings(result["answer_findings"])
        details = _render_result_details({**result, "message": None})
        notes = [*detail_notes]
        if result.get("message"):
            notes.append(str(result["message"]))
        if details:
            notes.append(details)
        elif result.get("notes"):
            notes.extend(note for note in result["notes"] if isinstance(note, str))
        return "\n\n".join([summary, "\n".join(notes)]) if notes else summary
    return _render_result_details(result)


def _render_result_details(result: dict) -> str | None:
    """Return a human view for known shapes; leave existing messages/approvals alone."""
    if not isinstance(result, dict) or result.get("message") or result.get("status") == "approval_required":
        return None
    status = result.get("status")
    if status == "error":
        return "요청 처리에 실패했습니다. 조회 실패이므로 결과가 없다고 판단할 수 없습니다."
    if status in {"ok", "limited"}:
        envelopes = result.get("evidence")
        envelopes = [envelopes] if isinstance(envelopes, dict) else envelopes
        if isinstance(envelopes, list) and any(isinstance(env, dict) and "digest" in env for env in envelopes):
            # Analyzer command screens: digest and numbered rows (screens.py).
            from .screens import render_screens
            notes = [str(note) for note in result.get("notes", []) if isinstance(note, str)]
            return "\n".join([*notes, render_screens(envelopes, result.get("failed"))])
        if isinstance(result.get("evidence"), dict):
            return render_evidence(result["evidence"])
        if isinstance(result.get("evidence"), list):  # need=show with several screens
            parts = [render_evidence(env) for env in result["evidence"] if isinstance(env, dict)]
            parts = [part for part in parts if part is not None]
            for failed in result.get("failed") or []:
                if isinstance(failed, dict):
                    parts.append(f"※ {_VIEWS.get(failed.get('view'), '일부')} 화면은 조회하지 못했습니다. "
                                 "조회 실패라서 결과가 없다고 판단할 수 없습니다.")
            if parts:
                return "\n\n".join(parts)[:12000]
        if isinstance(result.get("rows"), list):
            parts = [render_evidence({"id": row["evidence_id"], "data": row})
                     for row in result["rows"] if isinstance(row, dict) and "evidence_id" in row]
            parts = [part for part in parts if part is not None]
            if parts:
                return "\n\n".join(parts)[:12000]
        if "disk" in result:
            disk = result["disk"]
            if not isinstance(disk, dict):
                return "디스크 사용량을 확인할 수 없습니다."
            lines = [f"디스크: 남은 공간 {_size(disk.get('free'))} / 전체 {_size(disk.get('total'))}",
                     f"사용 중인 공간: {_size(disk.get('used'))}"]
            memory = result.get("memory")
            if isinstance(memory, dict):
                lines.append(f"메모리: 사용 가능 {_size(memory.get('MemAvailable'))} / 전체 {_size(memory.get('MemTotal'))}")
            elif memory is None:
                lines.append("메모리 사용량은 이번 조회에서 확인할 수 없습니다.")
            if isinstance(result.get("jobs"), list):
                active = sum(isinstance(j, dict) and j.get("status") in {"starting", "started", "running"} for j in result["jobs"])
                lines.append(f"진행 중인 분석 작업: {active}건")
            rrudrok = result.get("rrudrok")
            if isinstance(rrudrok, dict):
                version = rrudrok.get("schema_version")
                head = f"kkrow: 스키마 v{version}" if type(version) is int else "kkrow: 스키마 확인 불가"
                if type(rrudrok.get("commands")) is int and rrudrok["commands"]:
                    head += f" · show 화면 {rrudrok['commands']}개"
                missing = [m for m in rrudrok.get("missing") or [] if isinstance(m, str) and _NAME.fullmatch(m)]
                if isinstance(rrudrok.get("missing"), list):
                    head += (" · kk-agent가 쓰는 화면 중 없는 것: " + ", ".join(missing[:10])) if missing else " · kk-agent가 쓰는 화면 모두 있음"
                elif rrudrok.get("error"):
                    head += " · 화면 목록(capabilities)을 읽지 못해 기본 목록을 씁니다"
                lines.append(head)
            return "\n".join(lines)
        if isinstance(result.get("cases"), list):
            cases = result["cases"]
            if not cases:
                return "조회된 덤프 목록이 비어 있습니다. 기존 분석 결과는 '분석 목록'으로 확인할 수 있습니다."
            lines = [f"등록된 덤프 입력: {len(cases)}건"]
            for number, entry in enumerate(cases[:20], 1):
                if not isinstance(entry, dict):
                    lines.append(f"{number}. 항목 구성을 확인할 수 없습니다.")
                    continue
                counts = []
                for key, label in (("nodes", "노드"), ("pod_dumps", "Pod 덤프")):
                    if type(entry.get(key)) is int and entry[key] >= 0:
                        counts.append(f"{label} {entry[key]}개")
                lines.append(f"{number}. {_name(entry.get('case_id'))}: {_case_state(entry)}" + (" · " + ", ".join(counts) if counts else ""))
            if len(cases) > 20:
                lines.append("나머지 항목은 생략했습니다.")
            return "\n".join(lines)
        if isinstance(result.get("runs"), list):
            rows = result["runs"]
            if not rows:
                return "조회된 분석 결과 목록이 비어 있습니다."
            lines = [f"분석 실행 목록: {len(rows)}건"]
            lines.extend(f"{number}. {_name(row.get('run_id'))}: {_status(row.get('status'))}" if isinstance(row, dict)
                         else f"{number}. 항목 상태를 확인할 수 없습니다." for number, row in enumerate(rows[:20], 1))
            if len(rows) > 20:
                lines.append("나머지 항목은 생략했습니다.")
            lines.append("결과 선택: /use RUN_ID")
            return "\n".join(lines)
        if isinstance(result.get("reports"), list):
            reports = result["reports"]
            if not reports:
                return "저장된 보고서가 없습니다."
            lines = [f"저장된 보고서: {len(reports)}건"]
            shown = [row for row in reports[:20] if isinstance(row, dict)]
            lines.extend(f"{number}. {_name(row.get('filename'))}" for number, row in enumerate(shown, 1))
            return "\n".join(lines)
        if result.get("report_id") and result.get("filename"):
            text = f"보고서를 생성했습니다: {_name(result['filename'])}"
            if result.get("summary_omitted") is True:
                text += "\n모델 요약은 근거 검증을 통과하지 못해 제외했습니다."
            return text
        if type(result.get("quarantined")) is int:
            return f"파일 {result['quarantined']}개를 복구 가능한 보관 위치로 이동했습니다."
        if isinstance(result.get("records"), list):
            return render_audit(result["records"], result.get("truncated") is True)
        if "check" in result and isinstance(result.get("case_id"), str):
            return (f"{_name(result['case_id'])} 덤프의 입력 검사가 오류 없이 끝났습니다. "
                    "분석을 시작하려면 '분석 시작해'라고 말씀해 주세요. 검사 원문은 --json으로 볼 수 있습니다.")
        if isinstance(result.get("results"), list):
            return render_iocs(result["results"])
        if isinstance(result.get("items"), list) and "run_id" in result:
            return render_ioc_items(result["items"], result)
    if status == "existing_run" and isinstance(result.get("run"), dict):
        run = result["run"]
        return f"기존 분석 실행을 사용합니다: {_name(run.get('run_id'))} ({_status(run.get('status'))})"
    if status in _STATUSES and "run_id" in result:
        text = f"분석 {_name(result['run_id'])}: {_status(status)}"
        stage = last_stage(result.get("log_tail"))
        if stage and status in {"starting", "started", "running", "failed", "interrupted"}:
            # 12-01: only "진행 중" was shown; the analyzer's own last log line says where it is.
            text += f"\n지금 단계(분석기 로그 마지막 줄): {stage}"
        if status == "failed" and type(result.get("exit_code")) is int:
            text += f"\n종료 코드 {result['exit_code']}"
        return text
    if status == "not_ready":
        return f"분석 결과를 아직 조회할 수 없습니다. 작업 상태: {_status(result.get('job_status'))}"
    if status in {"denied", "cancelled", "expired"}:
        return _status(status) + "."
    return None

"""Only terminal/application input may resolve an approval."""
from __future__ import annotations

import re

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,199}$")
_IOC_LABELS = {"ip": "IP", "domain": "도메인", "md5": "해시(MD5)", "sha1": "해시(SHA1)", "sha256": "해시(SHA256)"}


def _name(value):
    return value if isinstance(value, str) and _NAME.fullmatch(value) else "(이름 확인 불가)"


def _size(value):
    if type(value) not in (int, float) or value < 0:
        return "크기 확인 불가"
    for unit, scale in (("GiB", 1024 ** 3), ("MiB", 1024 ** 2), ("KiB", 1024)):
        if value >= scale:
            return f"{value / scale:.1f} {unit}"
    return f"{int(value)} B"


def _start_analysis(details):
    check = details.get("check")
    check_ok = isinstance(check, dict) and check.get("status") == "ok"
    lines = ["[승인 필요] 새 분석을 시작합니다.",
             f"- 덤프: {_name(details.get('case_id'))}",
             "- 입력 검사: " + ("통과 (rrudrok 입력 확인)" if check_ok else "확인 필요"),
             "- 원본 해시 재검증: " + ("함" if details.get("verify_hashes") is True else "안 함"),
             "- 예상 시간: 덤프 크기에 따라 다름 (측정값 없음)",
             "- 결과는 새 분석 폴더에 저장되고, 기존 결과와 덤프 원본은 바꾸지 않습니다."]
    return lines


def _cleanup(details):
    files = [f for f in details.get("files", []) if isinstance(f, dict)]
    target = {"logs": "에이전트 로그", "reports": "보고서"}.get(details.get("target"), "파일")
    names = ", ".join(_name(f.get("name")) for f in files[:5])
    lines = [f"[승인 필요] {target} {len(files)}개({_size(details.get('bytes'))})를 정리합니다.",
             "- 지우지 않고 복구할 수 있는 보관 위치로 옮깁니다.",
             "- 분석 결과와 덤프는 정리 대상이 아닙니다."]
    if names:
        lines.append(f"- 대상: {names}" + (f" 외 {len(files) - 5}개" if len(files) > 5 else ""))
    return lines


def _lookup_iocs(details):
    items = [i for i in details.get("items", []) if isinstance(i, dict)]
    groups = {}
    for item in items:
        groups.setdefault(_IOC_LABELS.get(item.get("type"), "기타"), []).append(str(item.get("value", ""))[:80])
    lines = [f"[승인 필요] 공개 지표 {len(items)}개를 외부 평판 서비스(VirusTotal)에 조회합니다."]
    for label, values in groups.items():
        lines.append(f"- {label} {len(values)}개: " + ", ".join(values[:5]) + (f" 외 {len(values) - 5}개" if len(values) > 5 else ""))
    lines.append("- 지표 값만 보내고, 덤프 원본이나 파일은 보내지 않습니다.")
    return lines


def approval_prompt(approval: dict, ttl_s=None) -> str:
    """Korean description of exactly what the application will do after 'y'."""
    action = approval.get("action")
    details = approval.get("details") if isinstance(approval.get("details"), dict) else {}
    builders = {"start_analysis": _start_analysis, "cleanup": _cleanup, "lookup_iocs": _lookup_iocs}
    if action in builders:
        lines = builders[action](details)
    else:
        lines = [f"[승인 필요] {_name(action)} 작업을 실행합니다.",
                 "- 세부 항목은 --json으로 확인할 수 있습니다."]
    if type(ttl_s) is int and ttl_s > 0:
        lines.append(f"- {ttl_s}초 안에 답하지 않으면 승인이 만료됩니다.")
    return "\n".join(lines)


def interrupt_for_approval(approval: dict) -> bool:
    from langgraph.types import interrupt
    response = interrupt({"approval": approval})
    # Strings such as 'approved', dictionaries supplied by a model, etc. are
    # never interpreted as terminal consent.
    return response is True

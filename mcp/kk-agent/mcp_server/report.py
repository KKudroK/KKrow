"""Deterministic, escaped reports built from stored kkrow evidence."""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import report_facts as facts
from .ioc import REPUTATION_NOT_STORED, STORED_REPUTATION_LOOKUP

_SAFE_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z")
_SECRET_KEY = re.compile(r"secret|token|password|credential|authorization|api[_-]?key|private[_-]?key", re.I)
_SECRET_TEXT = re.compile(r"(?i)(bearer\s+)[a-z0-9._~+/-]+=*|\beyJ[a-zA-Z0-9_-]{8,}\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_-]+|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----")


def _safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): "[REDACTED]" if _SECRET_KEY.search(str(key)) else _safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe(item) for item in value]
    if isinstance(value, str):
        return _SECRET_TEXT.sub("[REDACTED]", value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)


def validate_summary(summary_text: str, evidence_ids: set[str], evidence: list[dict] | None = None) -> tuple[bool, str]:
    """Validate citations and, when supplied, require source-extracted prose.

    Model-written claims cannot be verified by the mere presence of an ID.
    ReportBuilder therefore supplies evidence and admits only text excerpts
    copied from the cited payload. Unsupported summaries are omitted.
    """
    if not summary_text.strip():
        return True, ""
    if len(summary_text) > 12000:
        return False, "summary_too_long"
    paragraphs = [part for part in re.split(r"\n\s*\n", summary_text) if part.strip()]
    for paragraph in paragraphs:
        groups = re.findall(r"\[([^\[\]]+)\]", paragraph)
        if not groups:
            return False, "missing_evidence_reference"
        ids = [part.strip() for group in groups for part in group.split(",")]
        if any(identifier not in evidence_ids for identifier in ids):
            return False, "unknown_evidence_reference"
        if evidence is not None:
            excerpt = re.sub(r"\[[^\[\]]+\]", "", paragraph).strip().strip('"\u201c\u201d')
            excerpt = re.sub(r"\s+", " ", excerpt)
            source_rows = [entry for entry in evidence if entry.get("id") in ids]

            def strings(node):
                if isinstance(node, dict):
                    for value in node.values():
                        yield from strings(value)
                elif isinstance(node, list):
                    for value in node:
                        yield from strings(value)
                elif isinstance(node, str):
                    yield re.sub(r"\s+", " ", node)

            sources = [text for row in source_rows for text in strings(_safe(row.get("data", {})))]
            if not excerpt or not any(excerpt in source for source in sources):
                return False, "summary_not_extractive"
    return True, ""


class ReportBuilder:
    """Build a report a person can read top to bottom.

    The finding comes first, then the connection flow, the outside addresses,
    the questions asked in the session with their answers, the lookups that
    came back empty, and last the stored evidence itself. Every section is
    fixed code over stored evidence (mcp_server.report_facts); the only prose
    from a model is the answers already shown, and checked, during the session.
    """

    def __init__(self, reports_dir: Path):
        self.reports_dir = Path(reports_dir).resolve()

    def build(self, run_id: str, evidence: list[dict], summary_text: str = "", format: str = "pdf", audit: list[dict] | None = None,
              iocs: list[dict] | None = None, turns: list[dict] | None = None, overview: dict | None = None) -> dict:
        if not _SAFE_ID.fullmatch(run_id) or ".." in run_id:
            raise ValueError("Invalid run ID")
        if format not in {"pdf", "html"}:
            raise ValueError("Report format must be pdf or html")
        if not evidence:
            raise ValueError("A report requires stored evidence")
        ids = set()
        rows = []
        for entry in evidence:
            identifier = entry.get("id")
            if not isinstance(identifier, str) or not identifier or identifier in ids or len(identifier) > 128:
                raise ValueError("Evidence IDs must be nonempty and unique")
            if entry.get("run_id", run_id) != run_id:
                raise ValueError("Evidence belongs to another run")
            ids.add(identifier)
            payload={"coverage":{"truncated":entry.get("truncated",False),"selector":entry.get("selector",{}),"interpretation":entry.get("interpretation","")},"data":entry.get("data",{})}
            view = str(entry.get("view", ""))
            rows.append({"id": identifier, "view": view, "view_name": facts.VIEW_NAMES.get(view, view),
                         "selector": facts.selector_text(_safe(entry.get("selector", {}))), "total": facts.row_total(entry),
                         "truncated": bool(entry.get("truncated")), "sha256": str(entry.get("sha256", "")),
                         "text": json.dumps(_safe(payload), ensure_ascii=False, indent=2, sort_keys=True)})
        valid, reason = validate_summary(summary_text, ids, evidence)
        report_id = f"{run_id}-{uuid.uuid4().hex[:12]}"
        ioc_rows = [{**row, "error": REPUTATION_NOT_STORED}
                    if isinstance(row, dict) and row.get("reason") == "reputation_not_stored" else row
                    for row in iocs or ()]
        safe_evidence = [_safe(entry) for entry in evidence]
        context = self._sections(run_id, safe_evidence, rows, self._turns(turns, rows), overview if isinstance(overview, dict) else None)
        now = datetime.now(timezone.utc)
        context.update({"run_id": run_id, "report_id": report_id, "created_at": now.astimezone().isoformat(timespec="minutes").replace("T", " "),
                        "summary_text": _safe(summary_text) if valid else "", "summary_omitted": not valid, "evidence": rows,
                        "ioc_heading": STORED_REPUTATION_LOOKUP, "iocs": json.dumps(_safe(ioc_rows), ensure_ascii=False, indent=2) if ioc_rows else "",
                        "audit": json.dumps(_safe(audit), ensure_ascii=False, indent=2) if audit else "", "audit_count": len(audit or ())})
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        target = self.reports_dir / f"{report_id}.{format}"
        descriptor, temporary = tempfile.mkstemp(prefix=".rr-report-", suffix=f".{format}", dir=self.reports_dir)
        os.close(descriptor)
        try:
            if format == "html":
                Path(temporary).write_text(self._html(context), encoding="utf-8")
            else:
                self._pdf(Path(temporary), context)
            digest = hashlib.sha256(Path(temporary).read_bytes()).hexdigest()
            os.replace(temporary, target)
        finally:
            Path(temporary).unlink(missing_ok=True)
        return {"report_id": report_id, "run_id": run_id, "filename": target.name, "path": str(target), "format": format, "sha256": digest,
                "evidence_count": len(rows), "question_count": len(context["turns"]), "summary_omitted": not valid, "summary_reason": reason,
                "created_at": now.isoformat(timespec="seconds")}

    @staticmethod
    def _turns(turns, rows) -> list[dict]:
        views = {row["id"]: row["view_name"] for row in rows}
        kept = []
        for turn in turns or ():
            if not isinstance(turn, dict) or not isinstance(turn.get("question"), str) or not turn["question"].strip():
                continue
            cited = [i for i in turn.get("evidence_ids") or () if isinstance(i, str) and i in views]
            answer = turn.get("answer") if isinstance(turn.get("answer"), str) else ""
            kept.append({"question": _safe(turn["question"].strip()[:300]), "answer": _safe(answer.strip()[:2000]),
                         "evidence_ids": cited, "views": " · ".join(dict.fromkeys(views[i] for i in cited))})
        return kept

    @staticmethod
    def _sections(run_id: str, evidence: list[dict], rows: list[dict], turns: list[dict], overview: dict | None) -> dict:
        collected = facts.collect(evidence)
        links = collected["links"]
        title, lede = facts.headline(collected, len(turns), len(rows))
        live_endpoints = sorted({item["endpoint"] for item in links if item["live"]})
        endpoints = sorted({item["endpoint"] for item in links})
        zeros = facts.zero_results(evidence)
        meta = [{"label": "분석 결과", "value": run_id, "mono": True}]
        overview = overview or {}
        if isinstance(overview.get("overall_status"), str):
            meta.append({"label": "분석 상태", "value": overview["overall_status"], "badge": True})
        scale = [f"{label} {overview[key]}" for key, label in (("total_nodes", "노드"), ("unique_pods", "파드"), ("total_processes", "프로세스"))
                 if type(overview.get(key)) is int]
        if scale:
            meta.append({"label": "규모", "value": " · ".join(scale)})
        if isinstance(overview.get("tool_version"), str):
            meta.append({"label": "분석기", "value": overview["tool_version"], "mono": True})
        if isinstance(overview.get("finished_at"), str):
            meta.append({"label": "분석 완료", "value": overview["finished_at"][:19].replace("T", " ")})
        meta.append({"label": "근거", "value": f"{len(rows)}건 · 질문 {len(turns)}개"})
        external_title = (f"클러스터 밖 주소 {len(endpoints)}곳 중 {len(live_endpoints)}곳은 수집 순간에도 연결돼 있었습니다"
                          if live_endpoints else f"클러스터 밖 주소 {len(endpoints)}곳")
        return {"title": title, "lede": lede, "meta": meta,
                "figures": [{"value": sum(1 for i in links if i["live"]), "label": "열려 있던 외부 연결"},
                            {"value": len(endpoints), "label": "클러스터 밖 주소"},
                            {"value": len(turns), "label": "질문"},
                            {"value": len(zeros), "label": "0건이었던 조회"}],
                "flow": facts.flow_groups(collected), "external": links[:30], "external_title": external_title,
                "turns": turns, "zeros": zeros, "cautions": facts.cautions(collected, evidence, overview)}

    @staticmethod
    def _html(context: dict) -> str:
        package_root = Path(__file__).resolve().parent
        template = package_root / "templates" / "report.html.j2"
        if not template.is_file():
            template = package_root.parent / "templates" / "report.html.j2"
        try:
            from jinja2 import Environment, FileSystemLoader, select_autoescape
        except ImportError as exc:
            raise RuntimeError("HTML reporting requires jinja2; install kk-agent report dependencies") from exc
        env = Environment(loader=FileSystemLoader(template.parent), autoescape=select_autoescape(default=True))
        return env.get_template(template.name).render(**context)

    @staticmethod
    def _pdf(path: Path, context: dict) -> None:
        try:
            from reportlab.lib import colors
            from reportlab.lib.enums import TA_LEFT
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import ParagraphStyle
            from reportlab.lib.units import mm
            from reportlab.pdfbase import pdfmetrics
            from reportlab.pdfbase.cidfonts import UnicodeCIDFont
            from reportlab.pdfbase.ttfonts import TTFont
            from reportlab.platypus import HRFlowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
        except ImportError as exc:
            raise RuntimeError("PDF reporting requires reportlab; install kk-agent report dependencies") from exc
        font_name = "RR-Korean"
        candidates = [os.environ.get("RR_AGENT_REPORT_FONT", ""), "/usr/share/fonts/truetype/noto/NotoSerifKR-Regular.ttf",
                      "C:/Windows/Fonts/NotoSerifKR-Regular.ttf", "/usr/share/fonts/truetype/nanum/NanumMyeongjo.ttf", "C:/Windows/Fonts/malgun.ttf"]
        font_path = next((item for item in candidates if item and Path(item).is_file()), None)
        if font_path:
            if font_name not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont(font_name, font_path))
        else:
            font_name = "HYSMyeongJo-Medium"
            if font_name not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(UnicodeCIDFont(font_name))
        grey = colors.HexColor("#5c5c5c")
        body = ParagraphStyle("Body", fontName=font_name, fontSize=9.5, leading=15, alignment=TA_LEFT, wordWrap="CJK", spaceAfter=4)
        cell = ParagraphStyle("Cell", parent=body, fontSize=8.5, leading=12, spaceAfter=0)
        heading = ParagraphStyle("Heading", parent=body, fontSize=14, leading=20, spaceBefore=14, spaceAfter=6)
        title = ParagraphStyle("Title", parent=heading, fontSize=19, leading=27, spaceBefore=4)
        small = ParagraphStyle("Meta", parent=body, fontSize=8, leading=12, textColor=grey)
        story = []

        def text(value) -> str:
            return html.escape(str(value)).replace("\n", "<br/>")

        def paragraph(value, style=body):
            story.append(Paragraph(text(value), style))

        def rule(width=0.6):
            story.append(HRFlowable(width="100%", thickness=width, color=colors.black, spaceBefore=4, spaceAfter=6))

        def table(head, lines, widths):
            data = [[Paragraph(text(h), small) for h in head]] + [[Paragraph(text(v), cell) for v in line] for line in lines]
            grid = Table(data, colWidths=widths, repeatRows=1)
            grid.setStyle(TableStyle([("LINEBELOW", (0, 0), (-1, 0), 1, colors.black), ("LINEBELOW", (0, 1), (-1, -1), 0.3, colors.HexColor("#bbbbbb")),
                                      ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 2), ("RIGHTPADDING", (0, 0), (-1, -1), 4)]))
            story.append(grid)

        def json_lines(value: str):
            # Split long unbroken tokens as well as lines so hashes/JSON cannot
            # overflow the page width. The values are not reinterpreted.
            for line in value.splitlines():
                for chunk in [line[index:index + 82] for index in range(0, len(line), 82)] or [""]:
                    paragraph(chunk, small)

        paragraph(f"kk-agent 조사 보고서 · {context['report_id']}", small)
        paragraph(context["title"], title)
        paragraph(" ".join(context["lede"]))
        if context["summary_text"]:
            paragraph(context["summary_text"])
        if context["summary_omitted"]:
            paragraph("근거 참조 검사를 통과하지 못한 요약은 제외했습니다.", small)
        paragraph("  ".join(f"{item['label']} {item['value']}" for item in context["meta"]), small)
        rule(1.4)
        paragraph("   ".join(f"{f['label']} {f['value']}" for f in context["figures"]))
        if context["flow"]:
            paragraph("연결 흐름", heading)
            for group in context["flow"]:
                parents = ", ".join(f"pid {p['pid']} {p['name']}".strip() for p in group["parents"])
                paragraph(f"파드 {group['pod']}" + (f" ({group['pod_ip']})" if group["pod_ip"] else "") + (f" · 부모 {parents}" if parents else ""))
                for branch in group["branches"]:
                    who = (f"pid {branch['child']['pid']} {branch['child']['name']}".strip() if branch["child"]
                           else branch["subject"] or "주체 프로세스 남아 있지 않음")
                    use = f" ({branch['use']})" if branch["use"] else ""
                    paragraph(f"    {who} → {branch['edge2']} → {branch['endpoint']}{use} · {branch['state']} [{', '.join(branch['ids'])}]")
        if context["external"]:
            paragraph(context["external_title"], heading)
            table(["상대 주소", "포트 용도", "주체", "파드", "상태", "근거"],
                  [[x["endpoint"], x["use"] or "—", f"{x['pid']} {x.get('name', '')}".strip() if x["pid"] is not None else (x["subject"] or "남아 있지 않음"),
                    x["pod"] or "—", x["state"] or "—", ", ".join(x["ids"])] for x in context["external"]],
                  [32 * mm, 22 * mm, 38 * mm, 30 * mm, 22 * mm, 30 * mm])
        if context["turns"]:
            paragraph("조사 기록", heading)
            for turn in context["turns"]:
                paragraph("Q. " + turn["question"], ParagraphStyle("Q", parent=body, spaceBefore=6))
                paragraph(turn["answer"] or "(답 문장 없이 결과 화면만 보여 준 질문입니다.)")
                if turn["evidence_ids"]:
                    paragraph("근거 " + ", ".join(turn["evidence_ids"]) + (f" · {turn['views']}" if turn["views"] else ""), small)
        if context["zeros"]:
            paragraph("조회했지만 나오지 않은 것", heading)
            for zero in context["zeros"]:
                paragraph(f"· {zero['view']} {zero['selector']} — 0건 [{zero['id']}]")
            paragraph("0건은 수집된 메모리 안에서 관측되지 않았다는 뜻이며, 그런 일이 없었다는 뜻은 아닙니다.", small)
        if context["cautions"]:
            paragraph("읽을 때 주의할 점", heading)
            for note in context["cautions"]:
                paragraph("· " + note)
        paragraph("kkrow 근거", heading)
        table(["근거", "화면", "조건", "행", "결과 해시"],
              [[row["id"], row["view_name"], row["selector"] or "—", "—" if row["total"] is None else str(row["total"]) + (" (앞부분만)" if row["truncated"] else ""),
                row["sha256"][:12]] for row in context["evidence"]],
              [36 * mm, 24 * mm, 62 * mm, 20 * mm, 32 * mm])
        for row in context["evidence"]:
            paragraph(f"[{row['id']}] {row['view_name']}", ParagraphStyle("E", parent=body, spaceBefore=10))
            paragraph("결과 해시: " + row["sha256"], small)
            json_lines(row["text"])
            story.append(Spacer(1, 3 * mm))
        for key, label in (("iocs", context["ioc_heading"]), ("audit", "감사 기록")):
            if context[key]:
                paragraph(label, heading)
                json_lines(context[key])
        rule(1.4)
        paragraph("값과 판정은 kkrow 결과에서 그대로 가져왔고, 표와 흐름은 앱의 고정 코드가 만들었습니다. 문장은 답변 노드가 쓴 답 가운데 값 검사를 거친 것만 실었습니다. 생성 " + context["created_at"], small)
        document = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=16 * mm, leftMargin=16 * mm, topMargin=18 * mm, bottomMargin=18 * mm, title="kk-agent 조사 보고서", author="kk-agent")

        def page_number(canvas, doc):
            canvas.setFont(font_name, 8)
            canvas.drawRightString(A4[0] - 16 * mm, 10 * mm, str(doc.page))

        document.build(story, onFirstPage=page_number, onLaterPages=page_number)

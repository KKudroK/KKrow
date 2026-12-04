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
    def __init__(self, reports_dir: Path):
        self.reports_dir = Path(reports_dir).resolve()

    def build(self, run_id: str, evidence: list[dict], summary_text: str = "", format: str = "pdf", audit: list[dict] | None = None, iocs: list[dict] | None = None) -> dict:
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
            rows.append({"id": identifier, "view": str(entry.get("view", "")), "sha256": str(entry.get("sha256", "")), "text": json.dumps(_safe(payload), ensure_ascii=False, indent=2, sort_keys=True)})
        valid, reason = validate_summary(summary_text, ids, evidence)
        report_id = f"{run_id}-{uuid.uuid4().hex[:12]}"
        ioc_rows = [{**row, "error": REPUTATION_NOT_STORED}
                    if isinstance(row, dict) and row.get("reason") == "reputation_not_stored" else row
                    for row in iocs or ()]
        context = {"run_id": run_id, "report_id": report_id, "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                   "summary_text": _safe(summary_text) if valid else "", "summary_omitted": not valid, "evidence": rows,
                   "ioc_heading": STORED_REPUTATION_LOOKUP, "iocs": json.dumps(_safe(ioc_rows), ensure_ascii=False, indent=2) if ioc_rows else "",
                   "audit": json.dumps(_safe(audit), ensure_ascii=False, indent=2) if audit else ""}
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
        return {"report_id": report_id, "run_id": run_id, "filename": target.name, "path": str(target), "format": format, "sha256": digest, "evidence_count": len(rows), "summary_omitted": not valid, "summary_reason": reason, "created_at": context["created_at"]}

    @staticmethod
    def _html(context: dict) -> str:
        package_root = Path(__file__).resolve().parent
        template = package_root / "templates" / "report.html.j2"
        if not template.is_file():
            template = package_root.parent / "templates" / "report.html.j2"
        try:
            from jinja2 import Environment, FileSystemLoader, select_autoescape
        except ImportError:
            # The deterministic report still works with the standard library;
            # Jinja2 enables the shipped, customizable template when installed.
            escape = lambda text: html.escape(str(text))
            parts = ['<!doctype html><html lang="ko"><meta charset="utf-8"><title>kk-agent 조사 보고서</title><style>body{font-family:"Noto Serif KR",serif;line-height:1.65;max-width:900px;margin:2rem auto}pre{white-space:pre-wrap;overflow-wrap:anywhere}article{border-bottom:1px solid #ddd}h2{border-bottom:1px solid #333}</style><body><h1>kk-agent 조사 보고서</h1>', f'<p>{escape(context["run_id"])} · {escape(context["report_id"])} · {escape(context["created_at"])}</p>']
            if context["summary_text"]:
                parts.append(f'<h2>요약</h2><p>{escape(context["summary_text"])}</p>')
            if context["summary_omitted"]:
                parts.append('<p>근거 참조 검사를 통과하지 못한 요약은 제외했습니다.</p>')
            parts.append('<h2>kkrow 근거</h2>')
            for row in context["evidence"]:
                parts.append(f'<article><h3>[{escape(row["id"])}] {escape(row["view"])}</h3><p>결과 해시 {escape(row["sha256"])}</p><pre>{escape(row["text"])}</pre></article>')
            for key, label in (("iocs", context["ioc_heading"]), ("audit", "감사 기록")):
                if context[key]:
                    parts.append(f'<h2>{label}</h2><pre>{escape(context[key])}</pre>')
            return "\n".join(parts) + '</body></html>'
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
            from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
        except ImportError as exc:
            raise RuntimeError("PDF reporting requires reportlab; install kk-agent report dependencies") from exc
        font_name = "RR-Korean"
        candidates = [os.environ.get("RR_AGENT_REPORT_FONT", ""), "/usr/share/fonts/truetype/nanum/NanumMyeongjo.ttf", "/usr/share/fonts/truetype/noto/NotoSerifKR-Regular.ttf", "C:/Windows/Fonts/malgun.ttf"]
        font_path = next((item for item in candidates if item and Path(item).is_file()), None)
        if font_path:
            if font_name not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont(font_name, font_path))
        else:
            font_name = "HYSMyeongJo-Medium"
            if font_name not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(UnicodeCIDFont(font_name))
        body = ParagraphStyle("Evidence", fontName=font_name, fontSize=9, leading=14, alignment=TA_LEFT, wordWrap="CJK", spaceAfter=5)
        heading = ParagraphStyle("Heading", parent=body, fontSize=15, leading=21, spaceBefore=12, spaceAfter=8)
        title = ParagraphStyle("Title", parent=heading, fontSize=23, leading=30)
        small = ParagraphStyle("Meta", parent=body, fontSize=8, textColor=colors.HexColor("#444444"))
        story = []

        def paragraph(text: str, style=body):
            story.append(Paragraph(html.escape(text).replace("\n", "<br/>"), style))

        def json_lines(text: str):
            # Split long unbroken tokens as well as lines so hashes/JSON cannot
            # overflow the page width. The values are not reinterpreted.
            for line in text.splitlines():
                chunks = [line[index:index + 82] for index in range(0, len(line), 82)] or [""]
                for chunk in chunks:
                    paragraph(chunk)

        paragraph("kk-agent 조사 보고서", title)
        paragraph(f"분석 결과: {context['run_id']}\n보고서: {context['report_id']}\n생성: {context['created_at']}", small)
        if context["summary_text"]:
            paragraph("요약", heading)
            paragraph(context["summary_text"])
        if context["summary_omitted"]:
            paragraph("근거 참조 검사를 통과하지 못한 요약은 제외했습니다.", small)
        paragraph("kkrow 근거", heading)
        for row in context["evidence"]:
            paragraph(f"[{row['id']}] {row['view']}", heading)
            paragraph("결과 해시: " + row["sha256"], small)
            json_lines(row["text"])
            story.append(Spacer(1, 3 * mm))
        for key, label in (("iocs", context["ioc_heading"]), ("audit", "감사 기록")):
            if context[key]:
                paragraph(label, heading)
                json_lines(context[key])
        document = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm, topMargin=20 * mm, bottomMargin=20 * mm, title="kk-agent 조사 보고서", author="kk-agent")

        def page_number(canvas, doc):
            canvas.setFont(font_name, 8)
            canvas.drawRightString(A4[0] - 18 * mm, 11 * mm, str(doc.page))

        document.build(story, onFirstPage=page_number, onLaterPages=page_number)

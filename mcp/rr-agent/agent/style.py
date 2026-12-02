"""How the CLI prints an answer: one rule for every answer.

Only the terminal output changes. result["message"] (JSON mode, tests, the
memo, reports) stays plain text. Color follows --color (auto: only on a
terminal and when NO_COLOR is not set).

Layout
    rr> 변조 흔적 전체 보여 줘          the question, as typed
      ·   21초  분석기 명령 고르는 중    progress (gray)
                                        a blank line: where the answer starts
    [답변]                              the kind of answer, in its color
    ■ 변조 흔적 [E-…]                   lines of the answer, a blank line between them
No line across the screen (12-01: the user dropped it; the blank line and the
label are enough to tell the question from the answer).

Palette: one accent (steel blue), three grade colors, gray. 256-color codes
so the tones look the same on every terminal theme (12-01: the 16-color
cyan/magenta/yellow mix looked off).

    role                                   color
    [답변] [알림]                          steel blue
    [확인 필요] [승인 필요]                amber
    [처리 못 함]                           soft red
    screen title ■, row numbers            bold
    category values of this screen         steel blue, every value the same
      (the values in this screen's 요약표: drift_kind, chain_kind, protocol, state, ...)
    grades written by rrudrok / the job    HIGH·CRITICAL·failed·observed·실패 soft red,
                                           MEDIUM·partial·insufficient_evidence·일부 결과 amber,
                                           complete·완료 sage green (LOW stays plain)
    a sentence about the answer's limits   amber (0건, 조회 실패, 일부만, 버전·형식 안내)
    notes ※, evidence IDs, progress        gray
    everything else                        plain
Color never says that we think a value is good or bad: only grades rrudrok
or the job wrote are red, amber or green.

Code (lines that start with CODE_PREFIX "│ ", screens.code_lines): rrudrok
prints pseudocode as plain text (only its header is colored), so rr-agent
colors it here, like an editor, and keeps the block together: no blank line
between code lines, no wrapping (a long line is cut with …).

    keyword (func if else for goto return …)   steel blue
    label loc_4ecda0 (and goto targets)        bold steel blue
    called function  flag.(*FlagSet).String(   bold
    string "127.0.0.1:3333"                    sage green
    number 0x1180, 16                          amber
    comment // source: …                       gray
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import unicodedata

RESET = "\x1b[0m"
ACCENT, AMBER, RED, GREEN, GRAY = "38;5;110", "38;5;179", "38;5;167", "38;5;108", "38;5;245"
CODE_PREFIX = "│ "
CODES = {"code_keyword": ACCENT, "code_label": "1;" + ACCENT, "code_call": "1", "code_string": GREEN,
         "code_number": AMBER, "code_comment": GRAY, "code_bar": GRAY,
         "accent": ACCENT, "prompt": "1;" + ACCENT, "title": "1", "number": "1", "category": ACCENT,
         "high": "1;" + RED, "medium": AMBER, "done": GREEN, "limit": AMBER, "dim": GRAY, "progress": GRAY,
         "error": "1;" + RED, "label": "1;" + ACCENT, "label_warn": "1;" + AMBER}
# The kind of answer: its label under the answer line, and the label's color.
TONES = {"ok": "label", "clarification": "label_warn", "approval_required": "label_warn", "error": "error",
         "notice": "label"}
LABELS = {"ok": "답변", "clarification": "확인 필요", "approval_required": "승인 필요", "error": "처리 못 함",
          "notice": "알림"}

# Grades rrudrok or the job wrote, by level. Word boundaries keep them from matching inside names.
GRADE_WORDS = (("high", ("HIGH", "CRITICAL", "failed", "observed", "실패", "중단됨")),
               ("medium", ("MEDIUM", "partial", "insufficient_evidence", "일부 결과")),
               ("done", ("complete", "완료")))
_GRADES = tuple((re.compile(r"(?<![\w-])(" + "|".join(map(re.escape, words)) + r")(?![\w-])"), role)
                for role, words in GRADE_WORDS)
_GRADE_VALUES = frozenset(w for _, words in GRADE_WORDS for w in words)
_EVIDENCE_ID = re.compile(r"\[(?:E-[0-9a-f]{16}|[DCS]-[A-Za-z0-9_-]+)\]")
# Sentences that state a limit of this answer (all fixed texts of screens.py,
# presentation.py and answer.py). Matched on the whole line.
_LIMIT = re.compile(r"0건입니다|조회하지 못했습니다|처리하지 못했습니다|읽지 못한|확인하지 못했습니다|"
                    r"완료되지 않은 엔진|일부만|맞지 않습니다|이 조회가 없습니다|빠졌습니다|읽지 못합니다|"
                    r"좁힐 수 없습니다|찾지 못했습니다|아직 다 저장되지 않았습니다|조회 실패")


def use_color(mode: str = "auto", stream=None) -> bool:
    if mode == "always":
        return True
    if mode == "never" or os.environ.get("NO_COLOR"):
        return False
    stream = stream or sys.stdout
    return bool(getattr(stream, "isatty", lambda: False)())


def paint(text: str, role: str, color: bool) -> str:
    return f"\x1b[{CODES[role]}m{text}{RESET}" if color and text else text


def categories(result) -> set[str]:
    """The category values of the screens in this result: the values counted in each 요약표."""
    found: set[str] = set()
    envelopes = result.get("evidence") if isinstance(result, dict) else None
    envelopes = [envelopes] if isinstance(envelopes, dict) else envelopes if isinstance(envelopes, list) else []
    for env in envelopes:
        table = env.get("digest") if isinstance(env, dict) and isinstance(env.get("digest"), dict) else {}
        for counts in (table.get("groups") or {}).values():
            if isinstance(counts, dict):
                found.update(k for k in counts if isinstance(k, str))
        for key in ("drift_kinds", "socket_protocols"):
            if isinstance(table.get(key), dict):
                found.update(k for k in table[key] if isinstance(k, str))
    found.discard("기타")
    # A grade (HIGH, partial, ...) keeps its grade color even when it is counted in a 요약표.
    return {c for c in found if 2 <= len(c) <= 60 and c not in _GRADE_VALUES}


def _values(text: str, cats: set[str], base: str | None) -> str:
    """Grades and this screen's category values inside one line (color on)."""
    resume = f"\x1b[{CODES[base]}m" if base else ""
    spans = []  # (start, end, role); grades win over categories
    for pattern, role in _GRADES:
        spans += [(m.start(1), m.end(1), role) for m in pattern.finditer(text)]
    for cat in sorted(cats, key=len, reverse=True):
        # A 요약표 line shortens long values to 39 characters and "…" (screens._groups).
        form = re.escape(cat) + (r"|" + re.escape(cat[:39]) + "…" if len(cat) > 40 else "")
        for m in re.finditer(r"(?<![\w/.:-])(?:" + form + r")(?![\w/.:-])", text):
            spans.append((m.start(), m.end(), "category"))
    spans += [(m.start(), m.end(), "dim") for m in _EVIDENCE_ID.finditer(text)]
    rank = {"high": 0, "medium": 0, "done": 0, "dim": 1, "category": 2}
    out, at = [], 0
    for start, end, role in sorted(spans, key=lambda s: (s[0], rank[s[2]], -s[1])):
        if start < at:
            continue  # overlaps an earlier span
        out.append(text[at:start] + paint(text[start:end], role, True) + resume)
        at = end
    out.append(text[at:])
    joined = "".join(out)
    return paint(joined, base, True) if base else joined


def line_role(line: str) -> str | None:
    """The role of a whole answer line; wrapped parts of it keep the same role."""
    if line.startswith("※"):
        return "dim"
    if line.startswith("■"):
        return "title"
    if re.match(r"^\d+\.\s", line):
        return None
    if _LIMIT.search(line):
        return "limit"
    return None


def style_line(line: str, color: bool, cats: set[str] = frozenset(), role: str | None = "auto") -> str:
    """One answer line (or one wrapped part of it), colored by its role."""
    if not color or not line.strip():
        return line
    role = line_role(line) if role == "auto" else role
    if role == "dim":
        return paint(line, "dim", True)
    numbered = re.match(r"^(\d+\.)(\s+)(.*)$", line)
    if numbered and role is None:
        return paint(numbered.group(1), "number", True) + numbered.group(2) + _values(numbered.group(3), cats, None)
    return _values(line, cats, role)


_CODE_TOKENS = re.compile(
    r"(?P<comment>//.*$|/\*.*?\*/)"
    r"|(?P<string>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])')"
    r"|(?P<label>\b(?:loc|block|bb|label)_[0-9A-Fa-f]+\b:?)"
    r"|(?P<keyword>\b(?:func|fn|if|else|for|while|do|return|goto|switch|case|default|break|continue|var|let|mut|"
    r"defer|go|struct|match|loop|unsafe|const|static|void|nil|null|true|false)\b)"
    r"|(?P<call>[A-Za-z_$][\w$]*(?:(?:\.|::)(?:\(\*?[\w$]+\)|[\w$]+))*(?=\())"
    r"|(?P<number>\b0x[0-9A-Fa-f]+\b|\b\d+\b)")


def style_code(line: str, color: bool) -> str:
    """One code line (CODE_PREFIX + text), colored by token (color on)."""
    if not color:
        return line
    body = line[len(CODE_PREFIX):] if line.startswith(CODE_PREFIX) else line
    out, at = [paint(CODE_PREFIX.rstrip(), "code_bar", True), " "], 0
    for m in _CODE_TOKENS.finditer(body):
        out.append(body[at:m.start()] + paint(m.group(0), "code_" + m.lastgroup, True))
        at = m.end()
    out.append(body[at:])
    return "".join(out)


def clip(line: str, width: int) -> str:
    """Cut a line to width columns with … (code lines are not wrapped)."""
    if cells(line) <= width:
        return line
    used, out = 0, []
    for ch in line:
        used += cells(ch)
        if used > width - 1:
            break
        out.append(ch)
    return "".join(out) + "…"


def cells(text: str) -> int:
    """Terminal columns a string takes: Hangul and other wide characters count 2."""
    return sum(2 if unicodedata.east_asian_width(c) in ("W", "F") else 0 if unicodedata.combining(c) else 1
               for c in text)


def _split_words(segment: str, width: int, indent: str) -> list[str]:
    out, current = [], ""
    for word in re.split(r"(\s+)", segment):
        if not word:
            continue
        if current.strip() and cells(current + word) > width and not word.isspace():
            out.append(current.rstrip())
            current = indent + word
        else:
            current += word
        while cells(current) > width:  # one very long token (a path, a hash)
            cut, used = 0, 0
            for i, ch in enumerate(current):
                used += cells(ch)
                if used > width:
                    break
                cut = i + 1
            out.append(current[:cut])
            current = indent + current[cut:]
    if current.strip():
        out.append(current.rstrip())
    return out


def wrap(line: str, width: int) -> list[str]:
    """Wrap by terminal columns, between " · " fields first, so a value stays with its count.

    textwrap counts characters, so Korean lines overflowed; a plain word wrap
    put "memfd_fileless" and its "1" on different lines."""
    if width < 20 or cells(line) <= width:
        return [line]
    indent = " " * len(re.match(r"^(\d+\.\s+|\s*)", line).group(0))
    fields = re.split(r"(?= · | → )", line)
    out, current = [], ""
    for field in fields:
        if current and cells(current + field) > width:
            out.append(current.rstrip())
            current = indent + field.lstrip()
        else:
            current += field
        if cells(current) > width:
            parts = _split_words(current, width, indent)
            out.extend(parts[:-1])
            current = parts[-1] if parts else ""
    if current.strip():
        out.append(current.rstrip())
    return out


def header(tone: str, color: bool, width: int | None = None) -> list[str]:
    """A blank line, then [답변] / [확인 필요] / ... in its color."""
    return ["", paint(f"[{LABELS.get(tone, tone)}]", TONES.get(tone, "label"), color)]


def tone_of(result) -> str:
    status = result.get("status") if isinstance(result, dict) else None
    return status if status in TONES else "ok"


def render(text: str, *, color: bool = False, spaced: bool = True, width: int | None = None,
           tone: str = "ok", cats: set[str] = frozenset()) -> str:
    """The whole answer: a blank line and the label, then each line (a blank line between lines when spaced)."""
    width = width or shutil.get_terminal_size((100, 24)).columns
    out = header(tone, color, width)
    previous_blank, previous_code = True, False
    for line in (text or "").splitlines():
        if line.startswith(CODE_PREFIX):
            # A code block stays together: no blank line inside, cut instead of wrapped.
            if spaced and not previous_blank and not previous_code:
                out.append("")
            out.append(style_code(clip(line, max(20, width - 1)), color))
            previous_blank, previous_code = False, True
            continue
        previous_code = False
        if not line.strip():
            if not previous_blank:
                out.append("")
                previous_blank = True
            continue
        if spaced and not previous_blank:
            out.append("")
        role = line_role(line)
        out.extend(style_line(part, color, cats, role if index else "auto")
                   for index, part in enumerate(wrap(line, max(20, width - 1))))
        previous_blank = False
    return "\n".join(out)

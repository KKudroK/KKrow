"""Terminal formatting for questions, progress and evidence.

Only the terminal output changes. result["message"] (JSON mode, tests, the
memo, reports) stays plain text. Color follows --color (auto: only on a
terminal and when NO_COLOR is not set).

Layout
    rr> 변조 흔적 전체 보여 줘          the question, as typed

      [*]   21초  분석기 명령 고르는 중  progress
                                        a blank line: where the answer starts
    [답변]                              the kind of answer, in its color

    ■ 변조 흔적 [E-…]                   screen title

    1. …
    2. …

Add space at section boundaries. Keep counts, numbered rows and nested
evidence tight. Use the rrudrok CLI palette and bold the prompt and answer label.

    role                                   color
    rr> [답변] [알림]                      bold white
    [확인 필요] [승인 필요]                bold yellow
    [처리 못 함]                           bold red
    screen title, field labels, row numbers bold
    screen square and known pod names      bold cyan
    grades written by rrudrok / the job    HIGH·CRITICAL·failed·observed·실패 red,
                                           MEDIUM·partial·insufficient_evidence·일부 결과 yellow,
                                           complete·완료 green (LOW stays plain)
    a sentence about the answer's limits   yellow (0건, 조회 실패, 일부만, 버전·형식 안내)
    notes ※ and evidence IDs               dim
    progress marker / text                 green / white
    everything else                        plain
Color never says that we think a value is good or bad: only grades rrudrok
or the job wrote are red, yellow or green.

Code (lines that start with CODE_PREFIX "│ ", screens.code_lines): rrudrok
prints pseudocode as plain text (only its header is colored), so rr-agent
colors it here, like an editor, and keeps the block together: no blank line
between code lines, no wrapping (a long line is cut with …).

    keyword (func if else for goto return …)   cyan
    label loc_4ecda0 (and goto targets)        cyan
    called function  flag.(*FlagSet).String(   bold
    string "127.0.0.1:3333"                    green
    number 0x1180, 16                          yellow
    comment // source: …                       dim
"""
from __future__ import annotations

import os
import re
import shutil
import sys
import unicodedata

RESET = "\x1b[0m"
# Match rrudrok-cli/src/render.rs (Colorizer, rrudrok 27204e2).
BOLD, DIM, CYAN, YELLOW, RED, GREEN = "1", "2", "36", "33", "31", "32"
CODE_PREFIX = "│ "
CODES = {"code_keyword": CYAN, "code_label": CYAN, "code_call": BOLD, "code_string": GREEN,
         "code_number": YELLOW, "code_comment": DIM, "code_bar": DIM, "code_lineno": DIM,
         "accent": f"{BOLD};{CYAN}", "prompt": BOLD, "title": BOLD, "field": BOLD, "number": BOLD,
         "branch": BOLD,
         "high": f"{BOLD};{RED}", "medium": YELLOW, "done": GREEN, "limit": YELLOW, "dim": DIM,
         "progress": DIM,
         "error": f"{BOLD};{RED}", "label": BOLD, "label_warn": f"{BOLD};{YELLOW}"}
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
_EVIDENCE_ID = re.compile(r"\[(?:E-[0-9a-f]{16}|[DCS]-[A-Za-z0-9_-]+)\]")
_ROW = re.compile(r"^(\d+\.)(\s+)(.*)$")
_BRANCH = re.compile(r"^- (?:참|거짓)일 때$")
_FIELD = re.compile(r"^([가-힣][가-힣0-9() /·-]{0,22}:)(?=\s)")
_CODE_LINE_NUMBER = re.compile(r"^L\d+(?=  )")
# Sentences that state a limit of this answer (all fixed texts of screens.py,
# presentation.py and answer.py). Matched on the whole line.
_LIMIT = re.compile(r"0건입니다|조회하지 못했습니다|처리하지 못했습니다|읽지 못한|확인하지 못했습니다|"
                    r"완료되지 않은 엔진|일부만|일부 결과만|맞지 않습니다|이 조회가 없습니다|빠졌습니다|읽지 못합니다|"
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


def progress_line(seconds: float, stage: str, color: bool) -> str:
    mark = paint("[*]", "done", color)
    return f"  {mark} {seconds:4.0f}초  {stage}"


def _values(text: str, names: re.Pattern[str] | None, base: str | None) -> str:
    """Grades, evidence references and known pod names inside one line."""
    resume = f"\x1b[{CODES[base]}m" if base else ""
    spans = []  # (start, end, role)
    for pattern, role in _GRADES:
        spans += [(m.start(1), m.end(1), role) for m in pattern.finditer(text)]
    if names is not None:
        spans += [(m.start(), m.end(), "accent") for m in names.finditer(text)]
    spans += [(m.start(), m.end(), "dim") for m in _EVIDENCE_ID.finditer(text)]
    rank = {"high": 0, "medium": 0, "done": 0, "dim": 1, "accent": 2}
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
    if line.startswith("■"):
        return "title"
    if _BRANCH.fullmatch(line):
        return "branch"
    if _ROW.match(line):
        return None
    if _LIMIT.search(line):
        return "limit"
    if line.startswith("※"):
        return "dim"
    return None


def style_line(line: str, color: bool, names: re.Pattern[str] | None = None, role: str | None = "auto") -> str:
    """One answer line (or one wrapped part of it), colored by its role."""
    if not color or not line.strip():
        return line
    role = line_role(line) if role == "auto" else role
    if role == "dim":
        return paint(line, "dim", True)
    if role == "title" and line.startswith("■"):
        return paint("■", "accent", True) + _values(line[1:], names, role)
    if role is None and (numbered := _ROW.match(line)):
        return paint(numbered.group(1), "number", True) + numbered.group(2) + _values(numbered.group(3), names, None)
    if role is None and (field := _FIELD.match(line)):
        return paint(field[1], "field", True) + _values(line[field.end():], names, None)
    return _values(line, names, role)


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
    if number := _CODE_LINE_NUMBER.match(body):
        out.append(paint(number[0], "code_lineno", True))
        at = number.end()
    for m in _CODE_TOKENS.finditer(body, at):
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
            if current[:cut].strip():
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
    indent = " " * min(len(re.match(r"^(\d+\.\s+|\s*)", line).group(0)), width // 3)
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


def _group(line: str, role: str | None) -> str:
    if line.startswith(CODE_PREFIX):
        return "code"
    if role in ("title", "branch"):
        return role
    if role in ("dim", "limit"):
        return "note"
    return "rows" if _ROW.match(line) else "text"


def _section_gap(previous: str, current: str) -> bool:
    return (previous == "title" or current in ("title", "branch") or (current == "note" and previous != "note")
            or (current == "rows" and previous == "text") or (previous == "code" and current != "code"))


def render(text: str, *, color: bool = False, spaced: bool = True, width: int | None = None,
           tone: str = "ok", pod_names: frozenset[str] = frozenset()) -> str:
    """Render contiguous answer rows, with space at section boundaries."""
    width = width or shutil.get_terminal_size((100, 24)).columns
    width = max(20, width - 1)
    out = header(tone, color, width)
    names = None
    if color and pod_names:
        alternatives = "|".join(map(re.escape, sorted(pod_names, key=len, reverse=True)))
        names = re.compile(r"(?<![\w/.:-])(?:" + alternatives + r")(?![\w/.:-])")
    previous = None
    blank = False
    for line in (text or "").splitlines():
        if not line.strip():
            blank = True
            continue
        role = line_role(line)
        group = _group(line, role)
        section_break = spaced and (previous is None or _section_gap(previous, group))
        if section_break or (previous is not None and blank):
            out.append("")
        if group == "code":
            out.append(style_code(clip(line, width), color))
        else:
            out.extend(style_line(part, color, names, role) for part in wrap(line, width))
        previous, blank = group, False
    return "\n".join(out)

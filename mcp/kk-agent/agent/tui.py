"""Full-screen terminal conversation for kkrow MCP."""
from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import unicodedata
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from functools import partial
from itertools import groupby, zip_longest

from prompt_toolkit.application import Application
from prompt_toolkit.buffer import Buffer
from prompt_toolkit.document import Document
from prompt_toolkit.filters import Condition
from prompt_toolkit.formatted_text import ANSI, to_formatted_text
from prompt_toolkit.key_binding import KeyBindings, KeyPress
from prompt_toolkit.keys import Keys
from prompt_toolkit.layout import ConditionalContainer, Dimension, HSplit, Layout, VSplit, Window
from prompt_toolkit.layout.controls import BufferControl, FormattedTextControl, UIContent, UIControl
from prompt_toolkit.layout.margins import Margin
from prompt_toolkit.layout.processors import AfterInput
from prompt_toolkit.mouse_events import MouseButton, MouseEventType, MouseModifier
from prompt_toolkit.output import ColorDepth
from prompt_toolkit.styles import Style

from . import style
from .approve import approval_prompt
from .router import safe_text
from .screens import visible_pod_names


THEME = Style.from_dict({
    "": "bg:#0B111A #E2E8F0",
    "header": "bg:#111827 #94A3B8",
    "brand": "bold #4DA3FF", "muted": "#64748B", "secondary": "#94A3B8",
    "debug": "bold #111827 bg:#F59E0B", "live": "bold #0B1320 bg:#34D399",
    "offline": "bold #CBD5E1 bg:#334155",
    "ready": "#34D399", "amber": "bold #FBBF24", "hint": "#7DD3FC",
    "card": "bg:#0F1724 #CBD5E1", "card-border": "#2C4466",
    "question": "bg:#172334 #F8FAFC",
    "author": "bold #E2E8F0", "reply": "#F1F5F9", "evidence": "#E2E8F0", "rail": "#273850", "rule": "#1C293B",
    "answer": "bold #7DD3FC bg:#132B45", "clarify": "bold #FDE68A bg:#3B2B0F",
    "error": "bold #FCA5A5 bg:#3F161D", "notice": "bold #6EE7B7 bg:#0E3328",
    "scrolled": "#7DD3FC bg:#162436", "menu": "#94A3B8 bg:#101B2B",
    "menu-border": "#334E6E", "command": "#93C5FD",
    "menu-selected": "bg:#1D3554 #F8FAFC", "menu-selected-command": "bold #7DD3FC bg:#1D3554",
    "composer": "bg:#111B29 #F8FAFC", "active": "#4DA3FF", "awaiting": "#F59E0B",
    "busy": "#334155", "placeholder": "#526580", "footer": "#5B6E87",
    "selection": "bg:#1E4273 #F8FAFC",
})

# The same ANSI cells as kkrow_mascot_compact.json, including background-only spaces.
_PIXELS = {
    "a": "\x1b[38;2;15;58;122;48;2;20;77;158m▀", "b": "\x1b[38;2;136;201;255;48;2;28;108;214m▀",
    "c": "\x1b[38;2;136;201;255;48;2;59;158;255m▀", "d": "\x1b[38;2;136;201;255;48;2;214;228;245m▀",
    "e": "\x1b[48;2;20;77;158m ", "f": "\x1b[48;2;28;108;214m ", "g": "\x1b[48;2;59;158;255m ",
    "h": "\x1b[48;2;255;255;255m ", "i": "\x1b[38;2;11;18;32;48;2;249;168;212m▀",
    "j": "\x1b[48;2;214;228;245m ", "k": "\x1b[49;38;2;15;58;122m▀", "l": "\x1b[49;38;2;20;77;158m▀",
}
FALLBACK_MASCOT = tuple("".join(_PIXELS[cell] for cell in row) + "\x1b[0m" for row in (
    "abcdccccccdcba", "efghgggggghgfe", "efghgiggighgfe", "efgjggggggjgfe", "kleelllllleelk",
))
# Widen the body symmetrically on macOS, keeping each eye and cheek at one cell.
MAC_MASCOT_COLUMNS = (0, 1, 1, 2, 3, 3, 4, 5, 6, 6, 7, 7, 8, 9, 10, 10, 11, 12, 12, 13)
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_MCP_DISCONNECT = re.compile(r"Local MCP (?:transport (?:is )?closed|request timed out or disconnected)")
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
BADGES = {
    "ok": ("answer", "ANSWER"), "clarification": ("clarify", "CLARIFY"),
    "approval_required": ("clarify", "APPROVAL"), "error": ("error", "ERROR"),
    "notice": ("notice", "NOTICE"),
}
Line = list[tuple[str, str]]


def _plain(text):
    return _CONTROLS.sub("", _ANSI.sub("", text).replace("\r\n", "\n")).expandtabs(4)


def _cell(char):
    if unicodedata.category(char) in ("Mn", "Me", "Cf") or unicodedata.combining(char):
        return 0
    return 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1


def display_width(text: str) -> int:
    """Number of terminal cells in a line, independent of ANSI color."""
    return sum(_cell(char) for char in _plain(text))


@dataclass(frozen=True)
class _RowMeta:
    content_start: int = 0
    content_end: int = 0
    soft_wrapped: bool = False


def _wrapped_meta(fragments, width, *, first_width=None):
    """Wrap styled cells like _wrapped, also reporting whether each row soft-wrapped from the previous."""
    width = max(1, width)
    limit = width if first_width is None else max(1, first_width)
    row, used, boundary = [], 0, 0
    soft = False

    def pack(cells):
        return [(color, "".join(c for _, c, _ in group))
                for color, group in groupby(cells, key=lambda item: item[0])]

    for color, text in fragments:
        for char in text:
            if char == "\n":
                yield pack(row), soft
                limit = width
                row, used, boundary = [], 0, 0
                soft = False
                continue
            size = _cell(char)
            if used and used + size > limit:
                cut = boundary or len(row)
                yield pack(row[:cut]), soft
                limit = width
                row = row[cut:]
                used = sum(n for _, _, n in row)
                boundary = 0
                soft = True
                if used and used + size > width:
                    yield pack(row), soft
                    row, used = [], 0
            row.append((color, char, size))
            used += size
            if char.isspace():
                boundary = len(row)
    yield pack(row), soft


def _wrapped(fragments, width, *, first_width=None):
    """Wrap styled cells, preferring word boundaries; keep styling across a break."""
    for line, _ in _wrapped_meta(fragments, width, first_width=first_width):
        yield line


def wrap_display_lines(text: str, max_cols: int) -> list[str]:
    return ["".join(value for _, value in line) for line in _wrapped([("", _plain(text))], max_cols)]


def _width(line):
    return sum(display_width(text) for _, text in line)


def _fit(line, cols, base=""):
    """Clip and pad a single styled line to exactly cols terminal cells."""
    out = []
    remaining = max(0, cols)
    for color, text in line:
        size = display_width(text)
        if size > remaining:
            chars = []
            for char in text:
                size = _cell(char)
                if size > remaining:
                    break
                chars.append(char)
                remaining -= size
            out.append((base + " " + color, "".join(chars)))
            break
        out.append((base + " " + color, text))
        remaining -= size
    out.append((base, " " * remaining))
    return out


def _sides(left, right, cols):
    room = cols - _width(left)
    if room < 2:
        return _fit(left, cols)
    gap = max(1, room - _width(right))
    return left + [("", " " * gap)] + _fit(right, room - gap)


def _edge(cols, top=True, title="", color="class:card-border", margin=2):
    left, right = ("╭", "╮") if top else ("╰", "╯")
    return [("", " " * margin), (color, left)] + _fit([(color, title + "─" * cols)], cols - 2) + [(color, right)]


def _mascot_rows(banner):
    try:
        rows = json.loads(os.environ.get("KKROW_MASCOT_JSON", ""))
        if isinstance(rows, list) and len(rows) == 5 and all(isinstance(row, str) and "\n" not in row for row in rows):
            return rows
    except ValueError:
        pass
    # Older launchers pass just a banner, with three spaces before its labels.
    rows = [line.lstrip(" ").partition("\x1b[0m   ")[0] + "\x1b[0m"
            for line in banner.splitlines() if "\x1b[0m   " in line]
    return rows if len(rows) == 5 else FALLBACK_MASCOT


def welcome_lines(cols, *, debug, version="1.0.1", mascot=FALLBACK_MASCOT, offline=False, stdio=True,
                  mcp_connected=True):
    width = max(4, cols - 4)
    inside = width - 2
    mode = [("class:amber", "● DEBUG MODE"), ("class:secondary", "  Randomized mock replies · EC2 disabled")]
    if not debug:
        if not stdio:
            badge, transport = ("class:secondary", "● LOCAL MODE"), "local tools"
        elif mcp_connected:
            badge, transport = ("class:ready", "● CONNECTED"), "MCP over stdio"
        else:
            badge, transport = ("class:error", "● MCP OFF"), "MCP disconnected"
        mode = [("class:secondary", "● OFFLINE") if offline else badge,
                ("class:secondary", "  " + ("Model disabled" if offline else "Ollama") + " · " + transport)]
    info = [
        [("class:brand", "kkrow"), ("class:muted", f" v{version}"), ("", "  ·  MCP Interactive Shell")],
        [("class:secondary", "Kubernetes memory forensics assistant")], mode,
        [("class:hint", "/help"), ("class:muted", " commands · "), ("class:hint", "/clear"),
         ("class:muted", " reset · "), ("class:hint", "/quit"), ("class:muted", " exit")],
        [("class:muted", "Enter send · Alt+Enter newline · Wheel/PgUp/PgDn scroll")],
    ]
    # An ANSI background reset should reveal the card behind the mascot.
    art = [[(color.replace("bg:ansidefault", "").replace("bg:default", "").strip(), text)
            for color, text in to_formatted_text(ANSI(row))] for row in mascot]
    art_width = max(map(_width, art))
    mac_width = len(MAC_MASCOT_COLUMNS)
    if sys.platform == "darwin" and inside >= mac_width + 2 and tuple(mascot) == FALLBACK_MASCOT:
        art = [[row[col] for col in MAC_MASCOT_COLUMNS] for row in art]
        art_width = mac_width
    stacked = inside - art_width < 30
    column = 2 if stacked else art_width + 4
    details = [row for line in info for row in _wrapped(line, inside - column - 1)]
    if stacked:
        body = [[("", "  ")] + row for row in art + details]
    else:
        body = [[("", "  ")] + _fit(pixels, art_width) + [("", "  ")] + detail
                for pixels, detail in zip_longest(art, details, fillvalue=[])]
    border = ("class:card-border", "│")
    framed = [[("", "  "), border] + _fit(row, inside, "class:card") + [border] for row in [[], *body, []]]
    return [_edge(width), *framed, _edge(width, False)]


def _copy_windows_clipboard(text: str) -> bool:
    import ctypes
    from ctypes import c_size_t, c_uint, c_void_p, memmove, windll

    user32, kernel32 = windll.user32, windll.kernel32
    kernel32.GlobalAlloc.argtypes = [c_uint, c_size_t]
    kernel32.GlobalAlloc.restype = c_void_p
    kernel32.GlobalLock.argtypes = [c_void_p]
    kernel32.GlobalLock.restype = c_void_p
    kernel32.GlobalUnlock.argtypes = [c_void_p]
    kernel32.GlobalUnlock.restype = ctypes.c_int
    kernel32.GlobalFree.argtypes = [c_void_p]
    kernel32.GlobalFree.restype = c_void_p
    user32.OpenClipboard.argtypes = [c_void_p]
    user32.OpenClipboard.restype = ctypes.c_int
    user32.EmptyClipboard.argtypes = []
    user32.EmptyClipboard.restype = ctypes.c_int
    user32.SetClipboardData.argtypes = [c_uint, c_void_p]
    user32.SetClipboardData.restype = c_void_p
    user32.CloseClipboard.argtypes = []
    user32.CloseClipboard.restype = ctypes.c_int

    raw = (text + "\0").encode("utf-16-le")
    for _ in range(5):
        if user32.OpenClipboard(None):
            break
        time.sleep(0.01)
    else:
        return False
    handle = None
    try:
        if not user32.EmptyClipboard():
            return False
        handle = kernel32.GlobalAlloc(0x0002, len(raw))  # GMEM_MOVEABLE
        if not handle:
            return False
        ptr = kernel32.GlobalLock(handle)
        if not ptr:
            return False
        try:
            memmove(ptr, raw, len(raw))
        finally:
            kernel32.GlobalUnlock(handle)
        if not user32.SetClipboardData(13, handle):  # CF_UNICODETEXT
            return False
        handle = None  # Ownership transferred to the OS clipboard.
        return True
    finally:
        if handle:
            kernel32.GlobalFree(handle)
        user32.CloseClipboard()


def _copy_osc52(text: str, output) -> bool:
    if output is None or not hasattr(output, "write_raw") or not hasattr(output, "flush"):
        return False
    encoded = base64.b64encode(text.encode("utf-8")).decode("ascii")
    try:
        output.write_raw(f"\x1b]52;c;{encoded}\x07")
        output.flush()
        return True
    except OSError:
        return False


def copy_to_clipboard(text: str, output=None) -> str | None:
    """Copy text to the OS clipboard across Windows, macOS, Linux, and OSC 52 terminals."""
    if not text:
        return None
    if sys.platform == "win32":
        with suppress(OSError, ValueError):
            if _copy_windows_clipboard(text):
                return "clipboard"
        return "osc52" if _copy_osc52(text, output) else None

    if sys.platform == "darwin":
        commands = [["pbcopy"]]
    else:
        commands = (
            [["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]]
            if os.environ.get("WAYLAND_DISPLAY")
            else [["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"], ["wl-copy"]]
        )
        if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
            commands.append(["clip.exe"])

    for cmd in commands:
        if not shutil.which(cmd[0]):
            continue
        try:
            payload = text.encode("utf-16-le") if cmd[0] == "clip.exe" else text.encode("utf-8")
            proc = subprocess.run(cmd, input=payload, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                  timeout=3, check=False)
            if proc.returncode == 0:
                return "clipboard"
        except (OSError, subprocess.SubprocessError):
            continue
    return "osc52" if _copy_osc52(text, output) else None


def _question_rows(text, timestamp, cols):
    width = max(0, cols - 4)
    prompt = "┃  ❯ "[:width]
    prefix_width = 2 + len(prompt)
    room = width - len(prompt)
    clock = timestamp + " "
    clock_width = display_width(clock)
    # Leave at least eight cells for the question and two before the clock.
    show_clock = bool(timestamp) and room >= 8 + 2 + clock_width
    first_room = room - clock_width if show_clock else room
    rows = _wrapped_meta([("", _plain(text))], room, first_width=first_room - (2 if show_clock else 0))

    accent = "class:question class:brand"
    first_content, _ = next(rows)
    first_width = min(_width(first_content), max(0, first_room))
    first = [("", "  "), (accent, prompt)] + _fit(first_content, first_room, "class:question")
    if show_clock:
        first.append(("class:question class:muted", clock))
    continuation = [("", "  "), (accent, "┃    "[:width])]
    out = [(first, _RowMeta(prefix_width, prefix_width + first_width, False))]
    for row, soft in rows:
        row_width = min(_width(row), max(0, room))
        out.append((continuation + _fit(row, room, "class:question"),
                    _RowMeta(prefix_width, prefix_width + row_width, soft)))
    return out


def question_lines(text, timestamp, cols):
    return [line for line, _ in _question_rows(text, timestamp, cols)]


def _answer_rows(text, tone, elapsed, cols, pods=frozenset()):
    badge, label = BADGES.get(tone, BADGES["ok"])
    head = [("", "  "), ("class:brand", "◆"), ("class:author", " kkrow "), ("class:" + badge, f" {label} ")]
    if elapsed is not None:
        head.append(("class:muted", f"  {elapsed:.1f}s"))
    head_line = _fit(head, min(_width(head), cols))
    lines = [(head_line, _RowMeta(2, _width(head_line), False))]
    names = None
    if pods:
        names = re.compile(r"(?<![\w/.:-])(?:" + "|".join(map(re.escape, sorted(pods, key=len, reverse=True))) + r")(?![\w/.:-])")
    for line in _plain(text).split("\n"):
        colored = style.style_code(line, True) if line.startswith(style.CODE_PREFIX) else style.style_line(line, True, names)
        base = "class:evidence " if colored != line else "class:reply "
        fragments = to_formatted_text(ANSI(colored)) if colored != line else [("", line)]
        for row, soft in _wrapped_meta(fragments, cols - 6):
            row_width = _width(row)
            lines.append(([("class:rail", "  │ ")] + [(base + color, value) for color, value in row],
                          _RowMeta(4, 4 + row_width, soft)))
    return lines


def answer_lines(text, tone, elapsed, cols, pods=frozenset()):
    return [line for line, _ in _answer_rows(text, tone, elapsed, cols, pods)]


def thinking_lines(stage, elapsed, cols):
    spinner = SPINNER[int(elapsed * 10) % len(SPINNER)]
    head = [("", "  "), ("class:brand", "◆"), ("class:author", " kkrow "), ("class:amber", " WORKING")]
    body = [("class:rail", "  │ "), ("class:brand", spinner + "  ")]
    clock = f"   {elapsed:.1f}s"
    available = max(0, cols - _width(body) - display_width(clock))
    body += _fit([("#CBD5E1", _plain(stage))], min(display_width(stage), available))
    body.append(("class:muted", clock))
    return [_fit(head, cols), _fit(body, cols)]


def matching_commands(commands, prefix, debug):
    if not prefix.startswith("/") or any(char.isspace() for char in prefix):
        return []
    items = list(commands.items())
    if debug:
        items.sort(key=lambda item: item[0].endswith(" "))
    return [(command, hint) for command, hint in items if command.startswith(prefix)]


def palette_lines(matches, selected, cols, max_items=7):
    width = max(4, min(58, cols - 4))
    border = "class:menu-border"
    start = max(0, selected - max_items + 1)
    out = [_edge(width, title="─ Commands ", color=border)]
    for i, (command, hint) in enumerate(matches[start:start + max_items], start):
        active = selected == i
        line = [("", " › " if active else "   "), ("class:menu-selected-command" if active else "class:command", command.strip()),
                ("", " " * max(2, 11 - display_width(command.strip())) + hint)]
        out.append([("", "  "), (border, "│")] + _fit(line, width - 2, "class:menu-selected" if active else "class:menu")
                   + [(border, "│")])
    return out + [_edge(width, False, color=border)]


@dataclass
class Message:
    role: str
    text: str
    timestamp: str = ""
    tone: str = "ok"
    elapsed: float | None = None
    pods: frozenset[str] = frozenset()


def _highlight_span(line: Line, start_col: int, end_col: int) -> Line:
    """Apply selection styling to characters whose visual cells overlap [start_col, end_col]."""
    if start_col > end_col:
        return line
    out: Line = []
    col = 0
    for frag_style, text in line:
        buf_sel, buf_norm = [], []

        def flush_sel():
            if buf_sel:
                out.append(("class:selection", "".join(buf_sel)))
                buf_sel.clear()

        def flush_norm():
            if buf_norm:
                out.append((frag_style, "".join(buf_norm)))
                buf_norm.clear()

        for char in text:
            w = _cell(char)
            char_end = col + (w or 1)
            selected = char_end > start_col and col <= end_col
            if selected:
                flush_norm()
                buf_sel.append(char)
            else:
                flush_sel()
                buf_norm.append(char)
            col += w
        flush_sel()
        flush_norm()
    return out


def _slice_line_text(line: Line, start_col: int, end_col: int) -> str:
    """Extract characters whose visual cells overlap [start_col, end_col]."""
    if start_col > end_col:
        return ""
    chars: list[str] = []
    col = 0
    for _, text in line:
        for char in text:
            w = _cell(char)
            char_end = col + (w or 1)
            if char_end > start_col and col <= end_col:
                chars.append(char)
            col += w
    return "".join(chars)


class Transcript(UIControl):
    """Keep completed rows laid out at the current width. Only paint the visible slice."""

    def __init__(self, session):
        self.session = session
        self.messages: list[Message] = []
        self.top = 0  # Open at the hero. None follows the newest row after a submission.
        self.height = 1
        self.last_top = 0
        self.width = 0
        self.mcp_connected = None
        self.laid_out = 0
        self.rows: list[Line] = []
        self.row_meta: list[_RowMeta] = []
        self.position = None
        self.sel_anchor: tuple[int, int] | None = None
        self.sel_end: tuple[int, int] | None = None
        self.selecting = False
        self._glide_target: int | None = None
        self._glide_task: asyncio.Task | None = None

    def clear(self):
        self.cancel_glide()
        self.clear_selection(invalidate=False)
        self.messages.clear()
        self.width = 0
        self.top = 0
        self.rows.clear()
        self.row_meta.clear()

    def cancel_glide(self):
        self._glide_target = None
        task = self._glide_task
        self._glide_task = None
        if task is not None and not task.done():
            task.cancel()

    def clear_selection(self, *, invalidate=True) -> bool:
        had = self.sel_anchor is not None or self.sel_end is not None or self.selecting
        self.sel_anchor = None
        self.sel_end = None
        self.selecting = False
        if had and invalidate:
            app = getattr(self.session, "app", None)
            if app is not None:
                app.invalidate()
        return had

    @property
    def has_selection(self) -> bool:
        return self.sel_anchor is not None and self.sel_end is not None and self.sel_anchor != self.sel_end

    def selection_bounds(self) -> tuple[tuple[int, int], tuple[int, int]] | None:
        if not self.has_selection:
            return None
        a, b = self.sel_anchor, self.sel_end
        return (a, b) if a <= b else (b, a)

    def _row_selection_span(self, doc_row: int, bounds: tuple[tuple[int, int], tuple[int, int]]) -> tuple[int, int] | None:
        (r1, c1), (r2, c2) = bounds
        if doc_row < r1 or doc_row > r2 or doc_row >= len(self.rows):
            return None
        meta = self.row_meta[doc_row] if doc_row < len(self.row_meta) else _RowMeta(0, _width(self.rows[doc_row]), False)
        if meta.content_end <= meta.content_start:
            return None
        last_cell = meta.content_end - 1
        if r1 == r2:
            start = max(c1, meta.content_start)
            end = min(c2, last_cell)
        elif doc_row == r1:
            start = max(c1, meta.content_start)
            end = last_cell
        elif doc_row == r2:
            if c2 < meta.content_start:
                return None
            start = meta.content_start
            end = min(c2, last_cell)
        else:
            start = meta.content_start
            end = last_cell
        return (start, end) if start <= end else None

    def selected_text(self) -> str:
        bounds = self.selection_bounds()
        if bounds is None or not self.rows:
            return ""
        (r1, _), (r2, _) = bounds
        r1 = max(0, min(r1, len(self.rows) - 1))
        r2 = max(0, min(r2, len(self.rows) - 1))
        parts: list[str] = []
        for doc_row in range(r1, r2 + 1):
            meta = self.row_meta[doc_row] if doc_row < len(self.row_meta) else _RowMeta(0, _width(self.rows[doc_row]), False)
            span = self._row_selection_span(doc_row, bounds)
            piece = _slice_line_text(self.rows[doc_row], span[0], span[1]) if span is not None else ""
            next_soft = (doc_row + 1 <= r2 and doc_row + 1 < len(self.row_meta)
                         and self.row_meta[doc_row + 1].soft_wrapped)
            if not next_soft:
                piece = piece.rstrip()
            if parts:
                if meta.soft_wrapped:
                    parts[-1] += piece
                else:
                    parts.append(piece)
            else:
                parts.append(piece)
        return "\n".join(parts).strip("\n")

    def _point_to_doc(self, x: int, y: int) -> tuple[int, int]:
        pos = self.position
        if pos is None or not self.rows:
            return (0, 0)
        rel_y = min(max(0, y - pos.ypos), max(0, self.height - 1))
        first = self.last_top if self.top is None else min(self.top, self.last_top)
        doc_row = min(max(0, first + rel_y), len(self.rows) - 1)
        col = max(0, x - pos.xpos)
        return (doc_row, col)

    def handle_selection_event(self, event):
        if not self.rows or self.position is None:
            return NotImplemented
        if event.event_type == MouseEventType.MOUSE_DOWN:
            if event.button not in (MouseButton.LEFT, MouseButton.UNKNOWN):
                return NotImplemented
            self.cancel_glide()
            point = self._point_to_doc(event.position.x, event.position.y)
            had = self.has_selection
            self.sel_anchor = point
            self.sel_end = point
            self.selecting = True
            if had:
                self.session.app.invalidate()
                return None
            return NotImplemented

        if event.event_type == MouseEventType.MOUSE_MOVE and self.selecting:
            if event.button == MouseButton.NONE:
                return self._finish_selection()
            pos = self.position
            scrolled = False
            if event.position.y < pos.ypos:
                scrolled = self.scroll(-1)
            elif event.position.y >= pos.ypos + pos.height:
                scrolled = self.scroll(1)
            point = self._point_to_doc(event.position.x, event.position.y)
            if point == self.sel_end and not scrolled:
                return NotImplemented
            self.sel_end = point
            self.session.app.invalidate()
            return None

        if event.event_type == MouseEventType.MOUSE_UP and self.selecting:
            point = self._point_to_doc(event.position.x, event.position.y)
            if point != self.sel_end:
                self.sel_end = point
            return self._finish_selection()

        return NotImplemented

    def _finish_selection(self):
        self.selecting = False
        if self.has_selection:
            text = self.selected_text()
            if text:
                copy_fn = getattr(self.session, "copy_text", None)
                if callable(copy_fn):
                    copy_fn(text)
            self.session.app.invalidate()
            return None
        self.sel_anchor = None
        self.sel_end = None
        return NotImplemented

    def _append_plain_rows(self, lines: list[Line]):
        for line in lines:
            self.rows.append(line)
            self.row_meta.append(_RowMeta(0, _width(line), False))

    def _measure(self, width, height):
        ui = self.session
        connected = not ui.debug and getattr(ui, "_mcp_connected", lambda: True)()
        if width != self.width or connected != self.mcp_connected or not self.rows:
            if width != self.width:
                self.clear_selection(invalidate=False)
            self.width, self.laid_out = width, 0
            self.mcp_connected = connected
            self.rows = []
            self.row_meta = []
            hero = welcome_lines(width, debug=ui.debug, offline=ui.offline, stdio=ui.stdio,
                                 mcp_connected=connected, mascot=ui.mascot, version=ui.version)
            self._append_plain_rows([[]] + hero + [[]])
        for message in self.messages[self.laid_out:]:
            if message.role == "user":
                if self.laid_out:
                    divider_width = max(0, width - 4)
                    self._append_plain_rows([[("class:rule", "  " + "─" * divider_width)], []])
                for line, meta in _question_rows(message.text, message.timestamp, width):
                    self.rows.append(line)
                    self.row_meta.append(meta)
            else:
                for line, meta in _answer_rows(message.text, message.tone, message.elapsed, width, message.pods):
                    self.rows.append(line)
                    self.row_meta.append(meta)
            self._append_plain_rows([[]])
            self.laid_out += 1
        tail = thinking_lines(ui.stage, time.monotonic() - ui.started, width) if ui.busy else []
        self.height = max(1, height)
        self.last_top = max(0, len(self.rows) + len(tail) - self.height)
        return tail

    def create_content(self, width, height):
        tail = self._measure(width, height)
        count = len(self.rows)
        if self.top is not None and self.top >= self.last_top:
            self.top = None
        first = self.last_top if self.top is None else self.top
        visible_rows = self.rows[first:first + self.height]
        bounds = self.selection_bounds()
        if bounds is not None:
            rows = []
            for offset, row in enumerate(visible_rows):
                span = self._row_selection_span(first + offset, bounds)
                rows.append(_highlight_span(row, span[0], span[1]) if span is not None else row)
        else:
            rows = list(visible_rows)
        rows.extend(tail[max(0, first - count):max(0, first + self.height - count)])
        return UIContent(get_line=rows.__getitem__, line_count=len(rows), show_cursor=False)

    def scroll(self, delta) -> bool:
        self.cancel_glide()
        start = self.last_top if self.top is None else min(self.top, self.last_top)
        return self.scroll_to(start + delta)

    def scroll_to(self, target) -> bool:
        new_top = max(0, target) if target < self.last_top else None
        if new_top == self.top:
            return False
        self.top = new_top
        app = getattr(self.session, "app", None)
        if app is not None:
            app.invalidate()
        return True

    def smooth_scroll_to(self, target: int) -> bool:
        """Glide smoothly across multi-line scrollbar drag jumps at 60fps without lag."""
        clamped = min(max(0, target), self.last_top)
        current = self.last_top if self.top is None else min(self.top, self.last_top)
        delta = clamped - current
        if delta == 0:
            self.cancel_glide()
            return False
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return self.scroll_to(clamped)
        if abs(delta) <= 2:
            self.cancel_glide()
            return self.scroll_to(clamped)
        self._glide_target = clamped
        first_step = max(1, (abs(delta) + 2) // 3)
        moved = self.scroll_to(current + (first_step if delta > 0 else -first_step))
        if self._glide_task is None or self._glide_task.done():
            self._glide_task = loop.create_task(self._glide_loop())
        return moved

    async def _glide_loop(self):
        try:
            while self._glide_target is not None:
                await asyncio.sleep(1 / 60)
                target = self._glide_target
                if target is None:
                    break
                clamped = min(max(0, target), self.last_top)
                current = self.last_top if self.top is None else min(self.top, self.last_top)
                delta = clamped - current
                if delta == 0:
                    self._glide_target = None
                    break
                step = max(1, (abs(delta) + 1) // 2) if abs(delta) > 2 else 1
                self.scroll_to(current + (step if delta > 0 else -step))
        except asyncio.CancelledError:
            pass
        finally:
            self._glide_task = None

    def mouse_handler(self, event):
        if event.event_type not in (MouseEventType.SCROLL_UP, MouseEventType.SCROLL_DOWN):
            return NotImplemented
        self.scroll_wheel(event.event_type == MouseEventType.SCROLL_UP, MouseModifier.SHIFT in event.modifiers)

    def scroll_wheel(self, up, shifted):
        step = max(3, self.height // 2) if shifted else 3
        self.scroll(-step if up else step)


class _TranscriptScrollbar(Margin):
    def __init__(self, transcript):
        self.transcript = transcript
        self.dragging = False
        self.position = None
        self.drag_offset = 0
        self.drag_height = 0
        self.drag_thumb = 1
        self.drag_last_top = 0
        self.drag_thumb_start: int | None = None

    def get_width(self, get_ui_content):
        return int(self.transcript.last_top > 0)

    def _metrics(self, height: int, last_top: int, top: int | None) -> tuple[int, int, int]:
        thumb = max(1, height * height // (height + last_top))
        track = max(0, height - thumb)
        cur = last_top if top is None else min(top, last_top)
        start = round(track * cur / last_top) if (track and last_top) else 0
        return thumb, start, track

    def create_margin(self, window_render_info, width, height):
        view = self.transcript
        if not width or not height or not view.last_top:
            self.dragging = False
            self.drag_thumb_start = None
            return []
        thumb, start, track = self._metrics(height, view.last_top, view.top)
        if self.dragging and self.drag_thumb_start is not None:
            start = min(max(0, self.drag_thumb_start), track)
        thumb_style = "class:hint" if self.dragging else "class:active"
        rows = []
        for row in range(height):
            if row:
                rows.append(("", "\n"))
            rows.append((thumb_style, "┃") if start <= row < start + thumb else ("class:card-border", "│"))
        return rows

    def _begin_drag(self, y: int) -> bool:
        pos = self.position
        view = self.transcript
        if pos is None or not view.last_top:
            self.dragging = False
            return False
        height = max(1, pos.height)
        thumb, start, track = self._metrics(height, view.last_top, view.top)
        rel_y = min(max(0, y - pos.ypos), height - 1)
        self.drag_height = height
        self.drag_thumb = thumb
        self.drag_last_top = view.last_top
        self.dragging = True
        if start <= rel_y < start + thumb:
            # Grabbed directly on the thumb: lock grab offset without jumping.
            self.drag_offset = rel_y - start
            self.drag_thumb_start = start
            view.cancel_glide()
            view.session.app.invalidate()
            return True
        if rel_y == 0:
            new_start, target = 0, 0
        elif rel_y >= height - 1:
            new_start, target = track, view.last_top
        else:
            new_start = min(max(0, rel_y - thumb // 2), track)
            target = round(view.last_top * new_start / max(1, track))
        self.drag_offset = min(max(0, rel_y - new_start), thumb - 1)
        self.drag_thumb_start = new_start
        view.smooth_scroll_to(target)
        view.session.app.invalidate()
        return True

    def drag_to(self, y: int) -> bool:
        if self.position is None or not self.transcript.last_top:
            self.dragging = False
            self.drag_thumb_start = None
            return False
        height = self.drag_height or max(1, self.position.height)
        thumb = self.drag_thumb or max(1, height * height // (height + self.transcript.last_top))
        last_top = self.transcript.last_top
        track = max(1, height - thumb)
        rel_y = y - self.position.ypos
        new_start = min(max(0, rel_y - self.drag_offset), track)
        if new_start == self.drag_thumb_start:
            return False
        self.drag_thumb_start = new_start
        if new_start <= 0:
            target = 0
        elif new_start >= track:
            target = last_top
        else:
            target = round(last_top * new_start / track)
        self.transcript.smooth_scroll_to(target)
        self.transcript.session.app.invalidate()
        return True

    def _end_drag(self):
        self.dragging = False
        self.drag_thumb_start = None
        self.transcript.session.app.invalidate()

    def handle_drag_event(self, event):
        if not self.dragging:
            return NotImplemented
        if event.event_type == MouseEventType.MOUSE_MOVE:
            if event.button == MouseButton.NONE:
                self._end_drag()
                return None
            return None if self.drag_to(event.position.y) else NotImplemented
        if event.event_type == MouseEventType.MOUSE_UP:
            self._end_drag()
            return None
        return NotImplemented

    def mouse_handler(self, event, *, position):
        self.position = position
        if self.transcript.selecting:
            return self.transcript.handle_selection_event(event)
        if event.event_type == MouseEventType.MOUSE_DOWN and event.button in (MouseButton.LEFT, MouseButton.UNKNOWN):
            self.transcript.clear_selection(invalidate=False)
            self._begin_drag(event.position.y)
            return None
        if event.event_type == MouseEventType.MOUSE_MOVE and (self.dragging or event.button == MouseButton.LEFT):
            if event.button == MouseButton.NONE:
                if self.dragging:
                    self._end_drag()
                return NotImplemented
            if not self.dragging:
                self._begin_drag(event.position.y)
                return None
            return None if self.drag_to(event.position.y) else NotImplemented
        if event.event_type == MouseEventType.MOUSE_UP:
            if self.dragging:
                self._end_drag()
                return None
            return NotImplemented
        return self.transcript.mouse_handler(event)


class _ScrollWindow(Window):
    def __init__(self, transcript, content=None, *, scrollbar=None, **kwargs):
        self.transcript = transcript
        self.scrollbar = scrollbar
        super().__init__(content, **kwargs)

    def _mouse_handler(self, mouse_event):
        if self.scrollbar is not None and self.scrollbar.dragging:
            handled = self.scrollbar.handle_drag_event(mouse_event)
            if handled is not NotImplemented:
                return handled
        if self.transcript.selecting:
            return self.transcript.handle_selection_event(mouse_event)
        return self.transcript.mouse_handler(mouse_event)

    def _wrap_body_mouse(self, base_handler):
        is_transcript = self.content is self.transcript

        def handler(mouse_event):
            if self.scrollbar is not None and self.scrollbar.dragging:
                return self.scrollbar.handle_drag_event(mouse_event)
            if self.transcript.selecting:
                return self.transcript.handle_selection_event(mouse_event)
            if mouse_event.event_type in (MouseEventType.SCROLL_UP, MouseEventType.SCROLL_DOWN):
                return self.transcript.mouse_handler(mouse_event)
            if is_transcript:
                return self.transcript.handle_selection_event(mouse_event)
            if mouse_event.event_type == MouseEventType.MOUSE_DOWN:
                self.transcript.clear_selection()
            return base_handler(mouse_event)

        return handler

    def _write_to_screen_at_index(self, screen, mouse_handlers, write_position, parent_style, erase_bg):
        if write_position.width <= 0 or write_position.height <= 0:
            return
        view = self.transcript
        if self.content is view:
            view.position = write_position
        if self.content is view and view.last_top and (
                write_position.width > view.width + 1 or write_position.height > view.height):
            # Recheck the full width when the viewport grows by even one column or row.
            view._measure(write_position.width, write_position.height)
        super()._write_to_screen_at_index(screen, mouse_handlers, write_position, parent_style, erase_bg)

        # Wrap the body handler so active scrollbar/text drags cannot be swallowed by BufferControl.
        body_x_min = write_position.xpos
        body_x_max = write_position.xpos + (self.render_info.window_width if self.render_info else write_position.width)
        if body_x_max > body_x_min:
            base = mouse_handlers.mouse_handlers[write_position.ypos][body_x_min]
            mouse_handlers.set_mouse_handler_for_range(
                body_x_min, body_x_max,
                write_position.ypos, write_position.ypos + write_position.height,
                self._wrap_body_mouse(base),
            )
        if self.content is not view:
            return

        # Window registers its entire body, including blank cells, but skips margins.
        width = write_position.width - self.render_info.window_width
        if width != int(view.last_top > 0):
            # The new layout changed whether the next frame needs a scrollbar.
            view.session.app.invalidate()
        scrollbar = self.right_margins[0]
        if width:
            scrollbar.position = write_position
            right = write_position.xpos + write_position.width
            scrollbar_mouse = partial(scrollbar.mouse_handler, position=write_position)
            mouse_handlers.set_mouse_handler_for_range(right - width, right, write_position.ypos,
                                                       write_position.ypos + write_position.height, scrollbar_mouse)
        else:
            scrollbar.dragging = False
            scrollbar.drag_thumb_start = None
            scrollbar.position = None


@contextmanager
def _console_mouse_mode(app_input):
    """Temporarily give the TUI mouse input on its own Windows console."""
    if sys.platform != "win32" or not hasattr(app_input, "console_input_reader"):
        yield
        return

    from ctypes import byref, c_uint32, windll

    kernel = windll.kernel32
    reader = app_input.console_input_reader
    handle = reader.handle
    original = c_uint32()
    try:
        have_mode = kernel.GetConsoleMode(handle, byref(original))
    except OSError:
        have_mode = False
    if not have_mode:
        yield
        return

    mouse_input, extended_flags, quick_edit = 0x0010, 0x0080, 0x0040
    decode_mouse = getattr(reader, "_handle_mouse", None)
    had_instance_decoder = "_handle_mouse" in vars(reader) if decode_mouse is not None else False

    def decode_record(record):
        # The legacy Win32 reader drops ControlKeyState when building a WindowsMouseEvent.
        # Preserve Shift on wheel records before that conversion. VT readers already report it.
        mouse_wheeled, shift_pressed = 0x0004, 0x0010
        if record.EventFlags & mouse_wheeled and record.ControlKeyState & shift_pressed:
            key = Keys.ScrollDown if record.ButtonState & 0x80000000 else Keys.ScrollUp
            return [KeyPress(key, data=MouseModifier.SHIFT.value)]
        return decode_mouse(record)

    try:
        with suppress(OSError):
            kernel.SetConsoleMode(handle, (original.value | mouse_input | extended_flags) & ~quick_edit)
        if decode_mouse is not None:
            reader._handle_mouse = decode_record
        yield
    finally:
        with suppress(OSError):
            kernel.SetConsoleMode(handle, original.value)
        if had_instance_decoder:
            reader._handle_mouse = decode_mouse
        elif decode_mouse is not None:
            del reader._handle_mouse


class _ModelAdmission:
    """Wake a queued model call when the analyst cancels or closes the terminal."""

    def __init__(self, gate, cancelled):
        self.gate, self.cancelled = gate, cancelled

    @contextmanager
    def admit(self, kind, *, notice):
        with self.gate.admit(kind, notice=notice, cancelled=self.cancelled.is_set) as admitted:
            if not admitted:
                raise RuntimeError("Question cancelled.")
            yield admitted


class ChatScreen:
    def __init__(self, agent, *, commands, service=None, gate=None, debug=False, offline=False, stdio=True,
                 banner="", wait_for_run=None, case_input=None, run_input=None, warm_up=None, input=None, output=None):
        self.agent, self.service, self.gate = agent, service, gate
        self.debug, self.offline, self.stdio = debug, offline, stdio
        self._mcp_lost = False
        self.commands, self.wait_for_run, self.case_input, self.run_input, self.warm_up = commands, wait_for_run, case_input, run_input, warm_up
        self.mascot = _mascot_rows(banner)
        self.version = _plain(os.environ.get("KKROW_CLI_VERSION") or "1.0.1").removeprefix("v")
        self.turns = self.selected = 0
        self.dismissed = self.busy = self.approval = False
        self.case_request = None
        self.started = 0.0
        self.stage = self.model_status = self.copy_notice = ""
        self._copy_notice_task: asyncio.Task | None = None
        self.stopped = threading.Event()
        self.cancelled = threading.Event()
        self.closing = asyncio.Event()
        self.agent_lock = asyncio.Lock()
        self.turn_task = None
        self.transcript = Transcript(self)
        self.scrollbar = _TranscriptScrollbar(self.transcript)
        self.buffer = Buffer(multiline=True, read_only=Condition(lambda: self.busy), on_text_changed=self._edited)
        editor = BufferControl(buffer=self.buffer, input_processors=[AfterInput(self._placeholder)])
        self.editor = _ScrollWindow(self.transcript, editor, scrollbar=self.scrollbar, wrap_lines=True,
                                    height=Dimension(min=1, max=5), dont_extend_height=True, style="class:composer",
                                    get_line_prefix=self._prefix)
        self.app = Application(
            layout=Layout(self._layout(), focused_element=self.editor), key_bindings=self._keys(),
            full_screen=True, mouse_support=True, style=THEME, color_depth=ColorDepth.TRUE_COLOR,
            min_redraw_interval=1 / 60,
            input=input, output=output,
        )
        self.app.timeoutlen = 0.25  # Distinguish Escape alone from Alt+Enter.

    def _edited(self, _):
        self.selected = 0
        self.dismissed = False
        self.transcript.clear_selection(invalidate=False)

    def copy_text(self, text: str) -> bool:
        if not text:
            return False
        method = copy_to_clipboard(text, output=self.app.output)
        if method:
            self._set_copy_notice(f"Copied {len(text)} chars")
            return True
        self._set_copy_notice("Copy unavailable")
        return False

    def _set_copy_notice(self, message: str):
        self.copy_notice = message
        if self._copy_notice_task is not None and not self._copy_notice_task.done():
            self._copy_notice_task.cancel()
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self.app.invalidate()
            return

        async def _clear():
            try:
                await asyncio.sleep(2.5)
                if self.copy_notice == message:
                    self.copy_notice = ""
                    self.app.invalidate()
            except asyncio.CancelledError:
                pass

        self._copy_notice_task = loop.create_task(_clear())
        self.app.invalidate()

    @property
    def matches(self):
        if self.busy or self.dismissed or self.approval or self.case_request is not None:
            return []
        return matching_commands(self.commands, self.buffer.text, self.debug)

    def _mcp_connected(self) -> bool:
        if self.debug or not self.stdio or self._mcp_lost or self.service is None:
            return False
        if getattr(self.service, "_closed", False):
            return False
        worker = getattr(self.service, "_thread", None)
        return not isinstance(worker, threading.Thread) or worker.is_alive()

    def _header(self):
        state = self.agent.state
        pod = state.get("pod") or state.get("focus", {}).get("pod_label") or state.get("focus", {}).get("pod")
        model = getattr(getattr(getattr(self.service, "config", None), "model", None), "name", None)
        targets = [f"{key}: {value}" for key, value in (("run", state.get("run_id")), ("case", state.get("case_id")),
                   ("pod", pod)) if value]
        if self.debug:
            targets.insert(0, "mock responses · EC2 off")
        elif model and not self.offline:
            targets.append(model)
        channel = " / MCP  " if self.debug or self.stdio else " / LOCAL  "
        if self.debug:
            badge = ("class:debug", " DEBUG ")
        elif self.offline:
            badge = ("class:offline", " OFFLINE ")
        elif not self.stdio:
            badge = ("class:offline", " MCP OFF ")
        elif self._mcp_connected():
            badge = ("class:live", " LIVE ")
        else:
            badge = ("class:error", " MCP OFF ")
        left = [("class:brand", " ◆ kkrow"), ("class:secondary", channel), badge]
        counter = f"{self.turns} turn" + ("" if self.turns == 1 else "s") + "  "
        width = self.app.output.get_size().columns
        meta = " · ".join(map(str, targets))
        available = max(0, width - _width(left) - display_width(counter) - 5)
        right = _fit([("class:muted", _plain(meta))], min(display_width(meta), available))
        right.append(("class:muted", (" · " if right and available and meta else "") + counter))
        return _sides(left, right, width)

    def _footer(self):
        if self.busy:
            status = ("class:amber", "  ◌ Cancelling…" if self.cancelled.is_set() else "  ◌ Thinking…")
        elif self.approval or self.case_request is not None:
            status = ("class:amber", "  ● Awaiting input")
        else:
            status = ("class:ready", "  ● Ready")
        run = self.agent.state.get("run_id")
        if self.debug:
            target = "DEBUG mock"
        elif run:
            target = f"run: {run}"
        elif self.offline:
            target = "offline"
        elif not self.stdio:
            target = "local"
        else:
            target = "MCP" if self._mcp_connected() else "MCP off"
        left = [status, ("class:muted", "  ·  " + target)]
        if self.copy_notice:
            left.append(("class:hint", "  ·  " + self.copy_notice))
        elif self.model_status:
            left.append(("class:secondary", "  ·  " + self.model_status))
        width = self.app.output.get_size().columns
        room = width - _width(left) - 1
        hints = ("Enter send · Alt+Enter newline · / commands · Drag copy · Wheel/PgUp/PgDn scroll · /quit exit  ",
                 "Enter send · Alt+Enter newline · / commands · Wheel/PgUp/PgDn scroll · /quit exit  ",
                 "Enter send · Alt+Enter newline · Wheel/PgUp/PgDn scroll  ", "Enter send · / commands  ")
        hint = next((value for value in hints if display_width(value) <= room), "/help  ")
        return _sides(left, [("class:footer", hint)], width)

    def _border_style(self):
        if self.busy:
            return "class:busy"
        return "class:awaiting" if self.approval or self.case_request is not None else "class:active"

    def _prefix(self, lineno, wrap_count):
        glyph = "y/N ❯ " if self.approval else "dump ❯ " if self.case_request is not None else "kkrow ❯ "
        text = " " + glyph if lineno == wrap_count == 0 else " " * (1 + display_width(glyph))
        return [(self._border_style() + " bold", text)]

    def _placeholder(self):
        if self.buffer.text:
            return []
        if self.busy:
            hint = "Waiting for kkrow…"
        elif self.approval:
            hint = "Approve this action? [y/N]"
        elif self.case_request is not None:
            hint = "Dump name or case.json path · /list · Enter to cancel"
        elif self.debug:
            hint = "Message kkrow (debug mock replies)…  Type / for commands"
        else:
            hint = "Ask about pods, processes, sockets, or type / for commands…"
        room = max(0, self.app.output.get_size().columns - _width(self._prefix(0, 0)) - 6)
        return _fit([("class:placeholder", hint)], min(room, display_width(hint)))

    def _palette_size(self):
        return max(1, self.app.output.get_size().rows - 10)

    def _palette(self):
        lines = palette_lines(self.matches, self.selected, self.app.output.get_size().columns, self._palette_size())
        return [fragment for i, row in enumerate(lines) for fragment in ([("", "\n")] if i else []) + row]

    def _layout(self):
        window = partial(_ScrollWindow, self.transcript, scrollbar=self.scrollbar)

        def bar(text, style="", height=1):
            return window(FormattedTextControl(text), height=height, style=style, always_hide_cursor=True)

        def edge(top):
            return _edge(max(2, self.app.output.get_size().columns - 2), top, color=self._border_style(), margin=1)

        def flank():
            return window(width=1, char="│", style=self._border_style)

        middle = VSplit([window(width=1), flank(), self.editor, flank(), window(width=1)])
        scrolled = " ↓ Scrolled up · Wheel/Ctrl+End to jump to latest "
        return HSplit([
            bar(self._header, "class:header"),
            window(self.transcript, height=Dimension(min=1, weight=1), char=" ", always_hide_cursor=True,
                   ignore_content_width=True, ignore_content_height=True,
                   right_margins=[self.scrollbar]),
            ConditionalContainer(bar(lambda: _sides([], [("class:scrolled", scrolled)],
                                                     self.app.output.get_size().columns)),
                                 Condition(lambda: bool(self.transcript.messages) and self.transcript.top is not None)),
            ConditionalContainer(bar(self._palette, height=lambda: min(len(self.matches), self._palette_size()) + 2),
                                 Condition(lambda: bool(self.matches))),
            bar(lambda: edge(True)), middle, bar(lambda: edge(False)), bar(self._footer),
        ])

    def _keys(self):
        keys = KeyBindings()
        ready = Condition(lambda: not self.busy)
        menu = Condition(lambda: bool(self.matches))
        has_selection = Condition(lambda: self.transcript.has_selection)
        empty_input = Condition(lambda: not self.buffer.text)

        @keys.add("enter")
        def enter(event):
            if self.busy:
                return
            if self.matches:
                command, _ = self.matches[self.selected]
                self.buffer.document = Document(command, len(command))
                if command.endswith(" "):
                    return
            self.submit(self.buffer.text)

        @keys.add("tab", filter=menu)
        def complete(event):
            command, _ = self.matches[self.selected]
            self.buffer.document = Document(command, len(command))
            self.dismissed = True

        @keys.add("escape", filter=menu | has_selection)
        def dismiss(event):
            if self.matches:
                self.dismissed = True
            elif self.transcript.has_selection:
                self.transcript.clear_selection()

        @keys.add("escape", "enter", filter=ready)
        @keys.add("c-j", filter=ready)
        def newline(event):
            self.buffer.insert_text("\n")

        @keys.add("up", filter=ready)
        @keys.add("down", filter=ready)
        def navigate(event):
            up = event.key_sequence[-1].key == "up"
            doc = self.buffer.document
            if self.matches:
                self.selected = (self.selected + (-1 if up else 1)) % len(self.matches)
            elif up and doc.on_first_line:
                self.buffer.history_backward()
            elif not up and doc.on_last_line:
                self.buffer.history_forward()
            elif up:
                self.buffer.cursor_up()
            else:
                self.buffer.cursor_down()

        @keys.add(Keys.ScrollUp)
        @keys.add(Keys.ScrollDown)
        def wheel(event):
            self.transcript.scroll_wheel(event.key_sequence[-1].key == Keys.ScrollUp,
                                         event.data == MouseModifier.SHIFT.value)

        @keys.add("pageup")
        @keys.add("pagedown")
        @keys.add("c-up")
        @keys.add("c-down")
        @keys.add("c-home")
        @keys.add("c-end")
        @keys.add("home", filter=empty_input)
        @keys.add("end", filter=empty_input)
        def scroll(event):
            view = self.transcript
            page = max(1, view.height - 1)
            key = event.key_sequence[-1].key
            delta = {"pageup": -page, "pagedown": page, "c-up": -3, "c-down": 3,
                     "home": -view.last_top, "c-home": -view.last_top,
                     "end": view.last_top, "c-end": view.last_top}
            view.scroll(delta[key])

        @keys.add("c-l", filter=ready)
        def clear(event):
            self.submit("/clear")

        @keys.add("c-c")
        def interrupt(event):
            if self.transcript.has_selection:
                text = self.transcript.selected_text()
                self.transcript.clear_selection()
                if text:
                    self.copy_text(text)
            elif self.busy:
                self.cancelled.set()
                self.stage = "Cancelling · waiting for the current call to finish"
            elif self.buffer.text:
                self.buffer.reset()
                self._edited(self.buffer)
            else:
                event.app.exit()

        @keys.add("c-d")
        def quit_(event):
            event.app.exit()

        return keys

    def _check_mcp_error(self, result):
        errors = (result.get("error"), result.get("message") if result.get("status") == "error" else None)
        if any(isinstance(error, str) and _MCP_DISCONNECT.search(error) for error in errors):
            self._mcp_lost = True

    def _append_result(self, result, elapsed=None, tone=None):
        self._check_mcp_error(result)
        tone = tone or style.tone_of(result)
        text = result.get("message") or result.get("error")
        if not text and tone == "approval_required":
            text = approval_prompt(result.get("approval", {}))
        self.transcript.messages.append(Message("assistant", text or "결과를 표시하지 못했습니다.", tone=tone,
                                                elapsed=elapsed, pods=visible_pod_names(result.get("evidence"))))

    def submit(self, text):
        if self.busy:
            return
        question = text.strip()
        if question in ("/quit", "/exit") or (not self.approval and self.case_request is None and question in ("quit", "exit")):
            self.app.exit()
            return
        if not question and not self.approval and self.case_request is None:
            return
        self.buffer.reset(append_to_history=bool(question and question != "/clear" and not self.approval))
        self._edited(self.buffer)
        self.transcript.top = None
        if question != "/clear":
            self.turns += 1
            self.transcript.messages.append(Message("user", question or ("N" if self.approval else "/cancel"),
                                                    timestamp=time.strftime("%H:%M:%S")))
        self.cancelled.clear()
        self.busy, self.started = True, time.monotonic()
        self.stage = "바보 생각 굴리는 중…" if self.debug else "질문 확인 중…"
        self.turn_task = asyncio.create_task(self._run_turn(question))
        self.app.invalidate()

    def _handle(self, question):
        """Runs on a worker thread. All changes to the transcript happen back on the UI loop."""
        if self.cancelled.is_set():
            return {"status": "cancelled"}
        if question == "/clear":
            if self.agent.state.get("pending"):
                self.agent.resume_approval(False)
            return self.agent.handle(question)
        if self.approval:
            return self.agent.resume_approval(question.lower() == "y")
        if self.case_request is not None:
            request = self.case_request
            if not question or question == "/cancel":
                return {"status": "notice", "message": "덤프 선택을 취소했습니다."}
            if question == "/list":
                return {**request, "message": ", ".join(request["cases"]) or "No dumps found. Enter a case.json path."}
            try:
                case = self.case_input(self.service, question, request["cases"])
            except (ValueError, OSError) as exc:
                return {**request, "status": "error", "message": safe_text(str(exc))}
            return self.agent.continue_analysis(case, request["action"])
        if not self.debug and question.startswith("/case ") and self.case_input:
            names = [entry["case_id"] for entry in self.service.call("list_dumps", {}).get("cases", [])]
            question = "/case " + self.case_input(self.service, question[6:], names)
        if not self.debug and question.startswith("/use ") and self.run_input:
            runs = [entry["run_id"] for entry in self.service.call("list_runs", {}).get("runs", []) if entry.get("run_id")]
            question = "/use " + self.run_input(self.service, question[5:], runs)
        if self.wait_for_run is not None:
            waiting = self.wait_for_run(self.agent, question, self.agent.progress, cancelled=self.cancelled)
            if waiting:
                return waiting
        return {"status": "cancelled"} if self.cancelled.is_set() else self.agent.handle(question)

    async def _run_turn(self, question):
        # Animate only during work. Idle Windows terminals should emit no repaints.
        async def animate():
            while True:
                await asyncio.sleep(0.1)
                self.app.invalidate()

        animation = asyncio.create_task(animate())
        try:
            async with self.agent_lock:
                result = await asyncio.to_thread(self._handle, question)
                if self.cancelled.is_set():
                    self._check_mcp_error(result)
                    if self.agent.state.get("pending"):
                        await asyncio.to_thread(self.agent.resume_approval, False)
                    message = ("Question cancelled." if result.get("status") == "cancelled"
                               else "Stopped waiting for the reply. The current call has finished.")
                    result = {"status": "notice", "message": message}
                self.approval = result.get("status") == "approval_required"
                self.case_request = result if result.get("input_request") == "analysis_case" else None
                if question == "/clear" and result.get("status") == "ok":
                    self.transcript.clear()
                    self.turns = 0
                else:
                    self._append_result(result, time.monotonic() - self.started)
        except Exception as exc:
            self._check_mcp_error({"error": str(exc)})
            self.approval = bool(self.agent.state.get("pending"))
            if self.cancelled.is_set():
                self._append_result({"status": "notice", "message": "Question cancelled."})
            else:
                self._append_result({"status": "error", "message": safe_text(str(exc)) or type(exc).__name__})
        finally:
            animation.cancel()
            await asyncio.gather(animation, return_exceptions=True)
            self.busy = False
            self.app.invalidate()

    async def _monitor(self):
        while not self.stopped.is_set():
            try:
                await asyncio.wait_for(self.closing.wait(), timeout=3)
                break
            except TimeoutError:
                pass
            if self.busy:
                continue
            try:
                async with self.agent_lock:
                    if self.gate:
                        await asyncio.to_thread(self.gate.release_idle)
                    notices = await asyncio.to_thread(self.agent.poll_notifications)
                for result in notices:
                    self._append_result(result, tone="notice")
            except Exception as exc:
                self._append_result({"status": "error", "error": str(exc), "message": safe_text(str(exc))})
                self.app.invalidate()
                break
            self.app.invalidate()

    async def run_async(self):
        loop = asyncio.get_running_loop()

        def progress(text):
            def update():
                if self.busy and not self.cancelled.is_set():
                    self.stage = text
                    self.app.invalidate()
            loop.call_soon_threadsafe(update)

        def warm_status(text):
            def update():
                self.model_status = text
                self.app.invalidate()
            loop.call_soon_threadsafe(update)

        def prepare():
            try:
                self.warm_up(self.agent, self.gate, self.stopped, warm_status)
            except Exception as exc:
                warm_status("Model warm-up: " + safe_text(str(exc)))

        previous_progress = self.agent.progress
        self.agent.progress = progress
        model = self.agent.model
        missing = object()  # None is a valid value for an installed memory hook.
        previous_notice = getattr(model, "memory_notice", missing)
        previous_gate = getattr(model, "memory_gate", missing)
        if previous_notice is not missing:
            model.memory_notice = progress
        if previous_gate is not missing and self.gate is not None:
            model.memory_gate = _ModelAdmission(self.gate, self.cancelled)
        jobs = []
        if not self.debug:
            jobs.append(asyncio.create_task(self._monitor()))
            if self.warm_up and not self.offline:
                jobs.append(asyncio.create_task(asyncio.to_thread(prepare)))
        try:
            with _console_mouse_mode(self.app.input):
                await self.app.run_async()
        except (EOFError, KeyboardInterrupt):
            pass
        finally:
            self.stopped.set()
            self.cancelled.set()
            self.closing.set()
            self.transcript.cancel_glide()
            if self._copy_notice_task is not None and not self._copy_notice_task.done():
                self._copy_notice_task.cancel()
            if self.turn_task:
                jobs.append(self.turn_task)
            try:
                await asyncio.gather(*jobs)
                if self.agent.state.get("pending"):
                    await asyncio.to_thread(self.agent.resume_approval, False)
            finally:
                self.agent.progress = previous_progress
                if previous_notice is not missing:
                    model.memory_notice = previous_notice
                if previous_gate is not missing and self.gate is not None:
                    model.memory_gate = previous_gate
        return 0


def run_tui(agent, **options):
    return asyncio.run(ChatScreen(agent, **options).run_async())

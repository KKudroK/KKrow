"""Full-screen terminal conversation for kkrow MCP."""
from __future__ import annotations

import asyncio
import json
import os
import re
import threading
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from itertools import groupby, zip_longest

from prompt_toolkit.application import Application
from prompt_toolkit.buffer import Buffer
from prompt_toolkit.document import Document
from prompt_toolkit.filters import Condition
from prompt_toolkit.formatted_text import ANSI, to_formatted_text
from prompt_toolkit.key_binding import KeyBindings
from prompt_toolkit.layout import ConditionalContainer, Dimension, HSplit, Layout, VSplit, Window
from prompt_toolkit.layout.controls import BufferControl, FormattedTextControl, UIContent, UIControl
from prompt_toolkit.layout.processors import AfterInput
from prompt_toolkit.mouse_events import MouseEventType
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
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_CONTROLS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
SPINNER = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
MAX_BLOCK_WIDTH = 132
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


def _wrapped(fragments, width, *, first_width=None):
    """Wrap styled cells, preferring word boundaries; keep styling across a break."""
    width = max(1, width)
    limit = width if first_width is None else max(1, first_width)
    row, used, boundary = [], 0, 0

    def pack(cells):
        return [(color, "".join(c for _, c, _ in group))
                for color, group in groupby(cells, key=lambda item: item[0])]

    for color, text in fragments:
        for char in text:
            if char == "\n":
                yield pack(row)
                limit = width
                row, used, boundary = [], 0, 0
                continue
            size = _cell(char)
            if used and used + size > limit:
                cut = boundary or len(row)
                yield pack(row[:cut])
                limit = width
                row = row[cut:]
                used = sum(n for _, _, n in row)
                boundary = 0
                if used and used + size > width:
                    yield pack(row)
                    row, used = [], 0
            row.append((color, char, size))
            used += size
            if char.isspace():
                boundary = len(row)
    yield pack(row)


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


def welcome_lines(cols, *, debug, version="1.0.1", mascot=FALLBACK_MASCOT, offline=False, stdio=True):
    width = max(4, min(MAX_BLOCK_WIDTH, cols - 4))
    inside = width - 2
    mode = [("class:amber", "● DEBUG MODE"), ("class:secondary", "  Randomized mock replies · EC2 disabled")]
    if not debug:
        transport = "MCP over stdio" if stdio else "local tools"
        mode = [("class:ready", "● OFFLINE" if offline else "● CONNECTED"),
                ("class:secondary", "  " + ("Model disabled" if offline else "Ollama") + " · " + transport)]
    info = [
        [("class:brand", "kkrow"), ("class:muted", f" v{version}"), ("", "  ·  MCP Interactive Shell")],
        [("class:secondary", "Kubernetes memory forensics assistant")], mode,
        [("class:hint", "/help"), ("class:muted", " commands · "), ("class:hint", "/clear"),
         ("class:muted", " reset · "), ("class:hint", "/quit"), ("class:muted", " exit")],
        [("class:muted", "Enter send · Alt+Enter newline · PgUp/PgDn scroll")],
    ]
    # An ANSI background reset should reveal the card behind the mascot.
    art = [[(color.replace("bg:ansidefault", "").replace("bg:default", "").strip(), text)
            for color, text in to_formatted_text(ANSI(row))] for row in mascot]
    art_width = max(map(_width, art))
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


def question_lines(text, timestamp, cols):
    width = max(0, min(MAX_BLOCK_WIDTH, cols - 4))
    prompt = "┃  ❯ "[:width]
    room = width - len(prompt)
    clock = timestamp + " "
    clock_width = display_width(clock)
    # Leave at least eight cells for the question and two before the clock.
    show_clock = bool(timestamp) and room >= 8 + 2 + clock_width
    first_room = room - clock_width if show_clock else room
    rows = _wrapped([("", _plain(text))], room, first_width=first_room - (2 if show_clock else 0))

    accent = "class:question class:brand"
    first = [("", "  "), (accent, prompt)] + _fit(next(rows), first_room, "class:question")
    if show_clock:
        first.append(("class:question class:muted", clock))
    continuation = [("", "  "), (accent, "┃    "[:width])]
    return [first] + [continuation + _fit(row, room, "class:question") for row in rows]


def answer_lines(text, tone, elapsed, cols, pods=frozenset()):
    badge, label = BADGES.get(tone, BADGES["ok"])
    head = [("", "  "), ("class:brand", "◆"), ("class:author", " kkrow "), ("class:" + badge, f" {label} ")]
    if elapsed is not None:
        head.append(("class:muted", f"  {elapsed:.1f}s"))
    lines = [_fit(head, min(_width(head), cols))]
    names = None
    if pods:
        names = re.compile(r"(?<![\w/.:-])(?:" + "|".join(map(re.escape, sorted(pods, key=len, reverse=True))) + r")(?![\w/.:-])")
    for line in _plain(text).split("\n"):
        colored = style.style_code(line, True) if line.startswith(style.CODE_PREFIX) else style.style_line(line, True, names)
        base = "class:evidence " if colored != line else "class:reply "
        fragments = to_formatted_text(ANSI(colored)) if colored != line else [("", line)]
        for row in _wrapped(fragments, cols - 6):
            lines.append([("class:rail", "  │ ")] + [(base + color, value) for color, value in row])
    return lines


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


class Transcript(UIControl):
    """Keep completed rows laid out at the current width. Only paint the visible slice."""

    def __init__(self, session):
        self.session = session
        self.messages: list[Message] = []
        self.top = 0  # Open at the hero. None follows the newest row after a submission.
        self.height = 1
        self.last_top = 0
        self.width = 0
        self.laid_out = 0
        self.rows: list[Line] = []

    def clear(self):
        self.messages.clear()
        self.width = 0
        self.top = 0

    def create_content(self, width, height):
        ui = self.session
        if width != self.width or not self.rows:
            self.width, self.laid_out = width, 0
            self.rows = [[]] + welcome_lines(width, debug=ui.debug, offline=ui.offline, stdio=ui.stdio,
                                              mascot=ui.mascot, version=ui.version) + [[]]
        for message in self.messages[self.laid_out:]:
            if message.role == "user":
                if self.laid_out:
                    divider_width = max(0, min(MAX_BLOCK_WIDTH, width - 4))
                    self.rows.extend([[("class:rule", "  " + "─" * divider_width)], []])
                self.rows.extend(question_lines(message.text, message.timestamp, width))
            else:
                self.rows.extend(answer_lines(message.text, message.tone, message.elapsed, width, message.pods))
            self.rows.append([])
            self.laid_out += 1
        tail = thinking_lines(ui.stage, time.monotonic() - ui.started, width) if ui.busy else []
        count = len(self.rows)
        self.height = max(1, height)
        self.last_top = max(0, count + len(tail) - self.height)
        if self.top is not None and self.top >= self.last_top:
            self.top = None
        first = self.last_top if self.top is None else self.top
        rows = self.rows[first:first + self.height]
        rows.extend(tail[max(0, first - count):max(0, first + self.height - count)])
        return UIContent(get_line=rows.__getitem__, line_count=len(rows), show_cursor=False)

    def scroll(self, delta):
        start = self.last_top if self.top is None else min(self.top, self.last_top)
        target = max(0, start + delta)
        self.top = target if target < self.last_top else None
        self.session.app.invalidate()

    def mouse_handler(self, event):
        if event.event_type == MouseEventType.SCROLL_UP:
            self.scroll(-3)
        elif event.event_type == MouseEventType.SCROLL_DOWN:
            self.scroll(3)
        else:
            return NotImplemented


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
        self.commands, self.wait_for_run, self.case_input, self.run_input, self.warm_up = commands, wait_for_run, case_input, run_input, warm_up
        self.mascot = _mascot_rows(banner)
        self.version = _plain(os.environ.get("KKROW_CLI_VERSION") or "1.0.1").removeprefix("v")
        self.turns = self.selected = 0
        self.dismissed = self.busy = self.approval = False
        self.case_request = None
        self.started = 0.0
        self.stage = self.model_status = ""
        self.stopped = threading.Event()
        self.cancelled = threading.Event()
        self.closing = asyncio.Event()
        self.agent_lock = asyncio.Lock()
        self.turn_task = None
        self.transcript = Transcript(self)
        self.buffer = Buffer(multiline=True, read_only=Condition(lambda: self.busy), on_text_changed=self._edited)
        editor = BufferControl(buffer=self.buffer, input_processors=[AfterInput(self._placeholder)])
        self.editor = Window(editor, wrap_lines=True, height=Dimension(min=1, max=5), dont_extend_height=True,
                             style="class:composer", get_line_prefix=self._prefix)
        self.app = Application(
            layout=Layout(self._layout(), focused_element=self.editor), key_bindings=self._keys(),
            full_screen=True, mouse_support=True, style=THEME, color_depth=ColorDepth.TRUE_COLOR,
            input=input, output=output,
        )
        self.app.timeoutlen = 0.25  # Distinguish Escape alone from Alt+Enter.

    def _edited(self, _):
        self.selected = 0
        self.dismissed = False

    @property
    def matches(self):
        if self.busy or self.dismissed or self.approval or self.case_request is not None:
            return []
        return matching_commands(self.commands, self.buffer.text, self.debug)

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
        left = [("class:brand", " ◆ kkrow"), ("class:secondary", " / MCP  "),
                ("class:debug", " DEBUG ") if self.debug else ("class:live", " LIVE ")]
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
        target = "DEBUG mock" if self.debug else f"run: {run}" if run else "offline" if self.offline else "MCP"
        left = [status, ("class:muted", "  ·  " + target)]
        if self.model_status:
            left.append(("class:secondary", "  ·  " + self.model_status))
        width = self.app.output.get_size().columns
        room = width - _width(left) - 1
        hints = ("Enter send · Alt+Enter newline · / commands · PgUp/PgDn scroll · /quit exit  ",
                 "Enter send · Alt+Enter newline · PgUp/PgDn scroll  ", "Enter send · / commands  ")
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
        def bar(text, style="", height=1):
            return Window(FormattedTextControl(text), height=height, style=style, always_hide_cursor=True)

        def edge(top):
            return _edge(max(2, self.app.output.get_size().columns - 2), top, color=self._border_style(), margin=1)

        def flank():
            return Window(width=1, char="│", style=self._border_style)

        middle = VSplit([Window(width=1), flank(), self.editor, flank(), Window(width=1)])
        scrolled = " ↓ Scrolled up · Ctrl+End to jump to latest "
        return HSplit([
            bar(self._header, "class:header"),
            Window(self.transcript, height=Dimension(min=1, weight=1), always_hide_cursor=True),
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

        @keys.add("escape", filter=menu)
        def dismiss(event):
            self.dismissed = True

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
            if self.busy:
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

    def _append_result(self, result, elapsed=None, tone=None):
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
                self._append_result({"status": "error", "message": safe_text(str(exc))})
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
            await self.app.run_async()
        except (EOFError, KeyboardInterrupt):
            pass
        finally:
            self.stopped.set()
            self.cancelled.set()
            self.closing.set()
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

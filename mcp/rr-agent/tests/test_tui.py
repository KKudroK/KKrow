import asyncio
import io
import json
import os
import re
import threading
import unittest
from contextlib import ExitStack, contextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from prompt_toolkit.application import create_app_session
from prompt_toolkit.data_structures import Size
from prompt_toolkit.formatted_text import ANSI, to_formatted_text
from prompt_toolkit.formatted_text.utils import fragment_list_to_text as plain
from prompt_toolkit.input.defaults import create_pipe_input
from prompt_toolkit.output import DummyOutput
from prompt_toolkit.styles import default_ui_style, merge_styles

import cli
from agent import tui
from agent.debug_mock import DebugMockAgent


class RenderTests(unittest.TestCase):
    def test_display_columns(self):
        for text, width in [("", 0), ("kkrow", 5), ("한글", 4), ("한A글🙂", 7), ("e\u0301│", 2),
                            ("\x1b[38;2;77;163;255m파드\x1b[0m ◆", 6)]:
            with self.subTest(text=text):
                self.assertEqual(tui.display_width(text), width)

    def test_wrap_preserves_cells_words_blank_lines_and_long_tokens(self):
        for text, width in [("확인 abc 파드", 6), ("x" * 150, 9), ("가" * 21, 5), ("🌙abc", 3),
                            ("e\u0301e\u0301e\u0301", 2), ("  field: 0xabc/소켓", 8)]:
            with self.subTest(text=text):
                lines = tui.wrap_display_lines(text, width)
                self.assertEqual("".join(lines), text)
                self.assertTrue(all(tui.display_width(line) <= width for line in lines))
        self.assertEqual(tui.wrap_display_lines("ab cd ef", 6), ["ab cd ", "ef"])
        self.assertEqual(tui.wrap_display_lines("가\n\nA\n", 3), ["가", "", "A", ""])
        self.assertEqual(tui.wrap_display_lines("\x1b[31mABCD\x1b[0m", 2), ["AB", "CD"])

    def test_mascot_matches_every_ansi_cell_of_rust_asset(self):
        path = Path(__file__).resolve().parents[3] / "crates/rrudrok-cli/assets/rrudrok_mascot_compact.json"
        asset = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(list(tui.FALLBACK_MASCOT), asset)
        hero = tui.welcome_lines(100, debug=True)
        for row, original in zip(hero[2:7], asset, strict=True):
            cells = [(color, char) for color, value in row for char in value]
            source = to_formatted_text(ANSI(original))
            pixels = cells[5:5 + len(source)]  # Two outer spaces, border, two inner spaces.
            for (color, char), (ansi, expected_char) in zip(pixels, source, strict=True):
                expected = tui.THEME.get_attrs_for_style_str("class:card " + ansi)
                background = "0F1724" if expected.bgcolor in ("ansidefault", "default") else expected.bgcolor
                actual = tui.THEME.get_attrs_for_style_str(color)
                self.assertEqual((char, actual.color, actual.bgcolor), (expected_char, expected.color, background))

    def test_mascot_environment_and_invalid_fallback(self):
        with patch.dict(os.environ, KKROW_MASCOT_JSON=json.dumps(["★"] * 5)):
            self.assertEqual(tui._mascot_rows(""), ["★"] * 5)
        for invalid in ("{", '["x"]', '"hello"'):
            with patch.dict(os.environ, KKROW_MASCOT_JSON=invalid):
                self.assertEqual(tui._mascot_rows(""), tui.FALLBACK_MASCOT)

    def test_hero_reflows_and_balances_every_border(self):
        for width in (24, 40, 64, 80, 101, 160):
            card = tui.welcome_lines(width, debug=True, version="2.0")
            lines = list(map(plain, card))
            with self.subTest(width=width):
                self.assertEqual({tui.display_width(row) for row in lines}, {2 + min(132, width - 4)})
                self.assertTrue(lines[0].endswith("╮"))
                self.assertTrue(lines[-1].endswith("╯"))
                self.assertTrue(all(row.endswith("│") for row in lines[1:-1]))
                for row in (card[1], card[-2]):
                    self.assertRegex(plain(row), r"^  │ +│$")
                    self.assertTrue(all(tui.THEME.get_attrs_for_style_str(color).bgcolor == "0F1724"
                                        for color, text in row[2:-1] if text))
                self.assertIn("kkrow v2.0", "\n".join(lines))
                self.assertIn("● DEBUG MODE", "\n".join(lines))
        for offline, expected in [(False, "Ollama · MCP over stdio"), (True, "Model disabled")]:
            rows = tui.welcome_lines(120, debug=False, offline=offline)
            self.assertIn(expected, "\n".join(map(plain, rows)))

    def test_side_by_side_hero_keeps_art_taller_than_details(self):
        art = [f"row {i}" for i in range(7)]
        lines = tui.welcome_lines(100, debug=True, mascot=art)
        self.assertEqual([plain(row)[5:10] for row in lines[2:-2]], art)

    def test_question_background_wrap_and_timestamp(self):
        clock = "09:04:12"
        # The next Korean character needs two cells, but only one is left before the gap.
        lead = "A" * 95
        rest = "한" + "b" * 105
        lines = tui.question_lines(lead + rest + "\n\n끝", clock, 116)
        self.assertEqual(list(map(plain, lines)), [
            "  ┃  ❯ " + lead + "   " + clock + " ",
            "  ┃    " + rest,
            "  ┃    " + " " * 107,
            "  ┃    끝" + " " * 105,
        ])
        self.assertEqual(lines[0][-1], ("class:question class:muted", clock + " "))
        for i, row in enumerate(lines):
            self.assertEqual(row[:2], [("", "  "), ("class:question class:brand", "┃    " if i else "┃  ❯ ")])
            self.assertEqual(tui.display_width(plain(row)), 114)
            self.assertNotIn("YOU", plain(row))
            for color, _ in row[1:]:
                self.assertIn("class:question", color.split())
                self.assertEqual(tui.THEME.get_attrs_for_style_str(color).bgcolor, "172334")
        answer = tui.answer_lines("한글", "ok", None, 116)
        self.assertEqual(tui.THEME.get_attrs_for_style_str(answer[1][1][0]).bgcolor, "0B111A")

    def test_single_line_question_and_narrow_terminal(self):
        for cols, expected in [(116, "  ┃  ❯ 한글 ABC" + " " * 90 + "09:04:12 "),
                               (22, "  ┃  ❯ 한글 ABC" + " " * 5)]:
            with self.subTest(cols=cols):
                self.assertEqual(list(map(plain, tui.question_lines("한글 ABC", "09:04:12", cols))), [expected])

    def test_welcome_questions_and_turn_divider_share_edges(self):
        session = SimpleNamespace(debug=True, offline=False, stdio=True, busy=False,
                                  mascot=tui.FALLBACK_MASCOT, version="1.0")
        transcript = tui.Transcript(session)
        transcript.messages.extend([tui.Message("user", "첫 질문"), tui.Message("assistant", "답변"),
                                    tui.Message("user", "다음 질문")])
        for cols, block_width in [(116, 112), (160, 132)]:
            with self.subTest(cols=cols):
                content = transcript.create_content(cols, 40)
                rows = [plain(content.get_line(i)) for i in range(content.line_count)]
                self.assertIn("  ╭" + "─" * (block_width - 2) + "╮", rows)
                self.assertIn("  " + "─" * block_width, rows)
                questions = [row for row in rows if row.startswith("  ┃")]
                self.assertEqual(len(questions), 2)
                self.assertEqual([row.rstrip() for row in questions], ["  ┃  ❯ 첫 질문", "  ┃  ❯ 다음 질문"])
                for row in questions:
                    self.assertEqual(tui.display_width(row[2:]), block_width)

    def test_answer_badges_and_forensic_syntax_survive_wrap(self):
        for tone, badge in tui.BADGES.items():
            lines = tui.answer_lines("■ 흔적\n1. HIGH 파드 [E-0123456789abcdef]\n│ return 0xff", tone, 0.46, 26)
            header = plain(lines[0])
            self.assertIn("◆ kkrow", header)
            self.assertIn(badge[1], header)
            self.assertIn("0.5s", header)
            self.assertTrue(all(plain(row).startswith("  │ ") for row in lines[1:]))
            self.assertTrue(all(tui.display_width(plain(row)) <= 26 for row in lines))
            self.assertFalse(any("class:question" in color for row in lines for color, _ in row))
            styles = {color for row in lines for color, _ in row}
            self.assertTrue(any("ansired" in color for color in styles))
            self.assertTrue(any("ansicyan" in color for color in styles))
            self.assertTrue(any("dim" in color for color in styles))

    def test_palette_filter_selection_and_width(self):
        matches = tui.matching_commands(cli.COMMANDS, "/", True)
        self.assertEqual([name for name, _ in matches[:4]], ["/help", "/status", "/clear", "/quit"])
        self.assertEqual(dict(matches), cli.COMMANDS)
        for prefix, names in [("/cl", ["/clear"]), ("/q", ["/quit"]), ("/case ", []), ("/\n", []), ("hello", [])]:
            self.assertEqual([name for name, _ in tui.matching_commands(cli.COMMANDS, prefix, True)], names)
        lines = tui.palette_lines(matches, 2, 48, max_items=2)
        self.assertIn("Commands", plain(lines[0]))
        self.assertIn("/clear", plain(lines[-2]))
        self.assertFalse(any("class:selected" in style.split() for row in lines for style, _ in row))
        theme = merge_styles([default_ui_style(), tui.THEME])
        for style, text in lines[-2][2:-1]:  # Between the two menu borders.
            self.assertIn("class:menu-selected", style.split())
            attrs = theme.get_attrs_for_style_str(style)
            self.assertFalse(attrs.reverse)
            self.assertEqual(attrs.bgcolor, "1D3554")
            if text == "/clear":
                self.assertIn("class:menu-selected-command", style.split())
                self.assertTrue(attrs.bold)
                self.assertEqual(attrs.color, "7DD3FC")
            else:
                self.assertEqual(attrs.color, "F8FAFC")
        self.assertEqual(len({tui.display_width(plain(row)) for row in lines}), 1)

    def test_thinking_animation(self):
        for elapsed, glyph in [(0, "⠋"), (0.4, "⠼")]:
            header, stage = tui.thinking_lines("바보 생각 굴리는 중…", elapsed, 80)
            self.assertIn("◆ kkrow  WORKING", plain(header))
            self.assertIn(f"{glyph}  바보 생각 굴리는 중…   {elapsed:.1f}s", plain(stage))
        _, stage = tui.thinking_lines("아주 긴 작업 이름 " * 10, 25.8, 36)
        self.assertTrue(plain(stage).rstrip().endswith("25.8s"))
        self.assertEqual(tui.display_width(plain(stage)), 36)


class WiringTests(unittest.TestCase):
    def test_debug_once_json_without_backend_or_config(self):
        with ExitStack() as stack:
            for target in ("cli.Service.from_config", "mcp_server.client.MCPClientService.from_config",
                           "mcp_server.aws_tunnel.model_tunnel", "mcp_server.memory.MemoryGate", "cli._warm_up",
                           "agent.tui.run_tui"):
                stack.enter_context(patch(target, side_effect=AssertionError(target)))
            stack.enter_context(patch.dict(os.environ, KKROW_DEBUG_DELAY_MS="0", KKROW_TUI="1"))
            stream = stack.enter_context(redirect_stdout(io.StringIO()))
            self.assertEqual(cli.main(["--debug", "--once", "안녕", "--json"]), 0)
            data = json.loads(stream.getvalue())
            self.assertEqual(data["status"], "ok")
            self.assertTrue(data["message"])
            self.assertEqual(cli.main(["--debug", "--mcp", "--config", "missing.toml", "--once", "/status"]), 0)

    def test_debug_piped_repl_preserves_json(self):
        stdin, output = io.StringIO("/status\n/quit\n"), io.StringIO()
        with patch.dict(os.environ, KKROW_TUI=""), patch("sys.stdin", stdin), redirect_stdout(output):
            self.assertEqual(cli.main(["--debug", "--json"]), 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "ok")
        self.assertNotIn("kkrow>", output.getvalue())

    def test_debug_fallback_prompt(self):
        with patch("sys.stdin.isatty", return_value=True), patch("builtins.input", return_value="/quit") as read:
            self.assertEqual(cli.main(["--debug", "--json"]), 0)
        read.assert_called_once_with("kkrow> ")

    def test_offline_fallback_shows_kkrow_prompt_with_completions(self):
        with ExitStack() as stack:
            stack.enter_context(redirect_stdout(io.StringIO()))
            stack.enter_context(create_app_session(output=DummyOutput()))
            stack.enter_context(patch("cli.Service.from_config"))
            stack.enter_context(patch("cli.InvestigationAgent"))
            stack.enter_context(patch("mcp_server.memory.MemoryGate"))
            session = stack.enter_context(patch("prompt_toolkit.PromptSession")).return_value
            session.prompt.return_value = "/quit"
            self.assertEqual(cli.main(["--offline"]), 0)
        session.prompt.assert_called_once()
        self.assertEqual(plain(to_formatted_text(session.prompt.call_args.args[0])), "kkrow> ")
        self.assertIsNotNone(session.prompt.call_args.kwargs["completer"])

    def test_debug_pipe_reads_plain_questions_until_eof(self):
        with patch.dict(os.environ, KKROW_TUI=""), patch("sys.stdin", io.StringIO("/status\n")), \
             redirect_stdout(io.StringIO()) as output, patch("agent.tui.run_tui", side_effect=AssertionError):
            self.assertEqual(cli.main(["--debug"]), 0)
        self.assertIn("DEBUG", output.getvalue())

    def test_launcher_hint_selects_tui_and_json_takes_precedence(self):
        with patch.dict(os.environ, KKROW_TUI="1"), patch("sys.stdin", io.StringIO("/quit\n")), \
             patch("agent.tui.run_tui", return_value=0) as start:
            self.assertEqual(cli.main(["--debug"]), 0)
            self.assertTrue(start.call_args.kwargs["debug"])
            self.assertEqual(cli.main(["--debug", "--json"]), 0)
            start.assert_called_once()

    def test_live_tty_passes_existing_operations_and_releases_resources(self):
        service, gate = Mock(), Mock()
        agent = SimpleNamespace(model=None)
        with ExitStack() as stack:
            for stream in ("stdin", "stdout"):
                stack.enter_context(patch("sys." + stream + ".isatty", return_value=True))
            stack.enter_context(patch("mcp_server.client.MCPClientService.from_config", return_value=service))
            stack.enter_context(patch("cli.InvestigationAgent", return_value=agent))
            stack.enter_context(patch("mcp_server.memory.MemoryGate", return_value=gate))
            screen = stack.enter_context(patch("agent.tui.run_tui", return_value=0))
            self.assertEqual(cli.main(["--mcp", "--offline"]), 0)
        self.assertEqual(screen.call_args.args, (agent,))
        options = screen.call_args.kwargs
        self.assertIs(options["wait_for_run"], cli._wait_for_run)
        self.assertIs(options["case_input"], cli._case_input)
        self.assertTrue(options["offline"])
        self.assertFalse(options["debug"])
        gate.release_idle.assert_called_once_with(closing=True)
        service.close.assert_called_once()


class Terminal(DummyOutput):
    size = Size(rows=26, columns=96)

    def get_size(self):
        return self.size


class InteractionTests(unittest.IsolatedAsyncioTestCase):
    async def until(self, predicate):
        async with asyncio.timeout(4):
            while not predicate():
                if self.task.done():
                    self.task.result()
                    self.fail("The terminal exited early")
                await asyncio.sleep(0.015)

    async def start(self, agent=None, **options):
        self.terminal = Terminal()
        self.pipe = self.enterContext(create_pipe_input())
        self.ui = tui.ChatScreen(agent or DebugMockAgent(), commands=cli.COMMANDS, input=self.pipe, output=self.terminal,
                                 debug=options.pop("debug", True), **options)
        self.task = asyncio.create_task(self.ui.run_async())
        self.addAsyncCleanup(self.stop)
        await self.until(lambda: self.ui.app.renderer.last_rendered_screen is not None)

    async def stop(self):
        if not self.task.done():
            self.pipe.send_bytes(b"\x04")
        self.assertEqual(await asyncio.wait_for(self.task, 4), 0)

    def screen(self):
        panel = self.ui.app.renderer.last_rendered_screen
        width, height = self.terminal.size.columns, self.terminal.size.rows
        return "\n".join("".join(panel.data_buffer[y][x].char for x in range(width)) for y in range(height))

    def assert_prompt(self, prompt):
        self.assertEqual(plain(self.ui._prefix(0, 0)), " " + prompt)
        self.assertIn(prompt, self.screen())
        indent = " " * tui.display_width(" " + prompt)
        self.assertEqual(plain(self.ui._prefix(1, 0)), indent)
        self.assertEqual(plain(self.ui._prefix(0, 1)), indent)

    async def send_turn(self, text):
        count = self.ui.turns
        self.pipe.send_text(text + "\r")
        await self.until(lambda: self.ui.turns > count and not self.ui.busy)

    async def test_headless_debug_conversation_clear_and_quit(self):
        with patch.dict(os.environ, KKROW_DEBUG_DELAY_MS="180"):
            await self.start()
        self.assert_prompt("kkrow ❯ ")
        self.assertIn("MCP Interactive Shell", self.screen())
        self.assertIn("Message kkrow", self.screen().splitlines()[-3])
        self.pipe.send_text("/")
        await self.until(lambda: "─ Commands " in self.screen())
        self.pipe.send_bytes(b"\x1b[B")  # Second debug command is /status.
        await self.until(lambda: self.ui.selected == 1)
        self.pipe.send_bytes(b"\r")
        await self.until(lambda: "ANSWER" in self.screen() and "DEBUG (mock)" in self.screen())
        self.pipe.send_text("안녕, 파드를 보여 줘\r")
        await self.until(lambda: "WORKING" in self.screen())
        await self.until(lambda: self.ui.turns == 2 and not self.ui.busy)
        messages = self.ui.transcript.messages
        self.assertEqual([m.role for m in messages], ["user", "assistant"] * 2)
        self.assertEqual(messages[-2].text, "안녕, 파드를 보여 줘")
        self.assertTrue(re.search("[가-힣]", messages[-1].text))
        await self.until(lambda: messages[-1].text in self.screen())
        self.assertIn("┃  ❯ 안녕, 파드를 보여 줘", self.screen())
        self.assertNotIn("YOU", self.screen())
        self.assertIn("2 turns", self.screen())
        self.pipe.send_text("/clear\r")
        await self.until(lambda: not messages and "0 turns" in self.screen())
        self.assertIn("MCP Interactive Shell", self.screen())
        self.assertNotIn("ANSWER", self.screen())
        self.pipe.send_text("/quit\r")
        self.assertEqual(await asyncio.wait_for(self.task, 3), 0)

    async def test_palette_completion_escape_multiline_history_and_interrupt(self):
        await self.start()
        self.pipe.send_text("/u\t")
        await self.until(lambda: self.ui.buffer.text == "/use " and not self.ui.matches)
        await self.send_turn("run-one")
        self.assertEqual(self.ui.agent.state["run_id"], "run-one")
        self.pipe.send_text("/po\r")
        await self.until(lambda: self.ui.buffer.text == "/pod ")
        await self.send_turn("한글")
        self.pipe.send_text("/\x1b")
        await self.until(lambda: self.ui.dismissed)
        self.pipe.send_text("\x03")
        await self.until(lambda: self.ui.buffer.text == "")
        self.pipe.send_text("하나\x1b\r둘\n셋")
        await self.until(lambda: self.ui.buffer.text == "하나\n둘\n셋")
        self.assertIn("셋", self.screen().splitlines()[-3])
        self.pipe.send_text("\r")
        await self.until(lambda: self.ui.turns == 3 and not self.ui.busy)
        self.pipe.send_bytes(b"\x1b[A")
        await self.until(lambda: self.ui.buffer.text == "하나\n둘\n셋")
        self.pipe.send_bytes(b"\x1b[B")
        await self.until(lambda: self.ui.buffer.text == "")
        self.pipe.send_bytes(b"\x0c")
        await self.until(lambda: not self.ui.transcript.messages)
        self.pipe.send_bytes(b"\x03")
        self.assertEqual(await asyncio.wait_for(self.task, 3), 0)

    async def test_scroll_resize_and_pinned_five_line_composer(self):
        agent = DebugMockAgent()
        agent.handle = lambda _: {"status": "ok", "message": "\n".join(f"결과 {i}" for i in range(60))}
        await self.start(agent)
        await self.send_turn("목록")
        await self.until(lambda: "결과 59" in self.screen())
        self.pipe.send_bytes(b"\x1b[5~")
        await self.until(lambda: "Scrolled up" in self.screen())
        self.assertNotIn("결과 59", self.screen())
        self.pipe.send_bytes(b"\x1b[H")
        await self.until(lambda: "MCP Interactive Shell" in self.screen())
        view = self.ui.transcript
        self.assertEqual(view.top, 0)
        for _ in range(2):
            next_top = view.top + view.height - 1
            self.assertLess(next_top, view.last_top)
            self.pipe.send_bytes(b"\x1b[6~")  # PageDown
            await self.until(lambda: view.top == next_top)
            self.assertNotIn("결과 59", self.screen())
        self.pipe.send_bytes(b"\x1b[F")  # End with an empty composer.
        await self.until(lambda: "결과 59" in self.screen() and "Scrolled up" not in self.screen())
        for scroll in (b"\x1b[1;5A", b"\x1b[<64;5;6M"):  # Ctrl+Up, mouse wheel over the viewport.
            self.pipe.send_bytes(scroll)
            await self.until(lambda: "Scrolled up" in self.screen())
            self.pipe.send_bytes(b"\x1b[F")
            await self.until(lambda: "Scrolled up" not in self.screen())
        self.terminal.size = Size(rows=21, columns=48)
        self.ui.app.invalidate()
        self.pipe.send_text("가나다\n" * 8 + "끝")
        await self.until(lambda: "끝" in self.screen().splitlines()[-3])
        rows = self.screen().splitlines()
        self.assertIn("Ready", rows[-1])
        self.assertIn("╭", rows[-8])
        self.assertIn("╯", rows[-2])
        self.assertTrue(all("│" in row for row in rows[-7:-2]))

    async def test_home_end_edit_current_line_and_ctrl_home_end_scroll_with_text(self):
        agent = DebugMockAgent()
        agent.handle = lambda _: {"status": "ok", "message": "\n".join(map(str, range(60)))}
        await self.start(agent)
        await self.send_turn("목록")
        draft = "첫 줄\n둘째 줄"
        self.pipe.send_text(draft)
        buffer, view = self.ui.buffer, self.ui.transcript
        await self.until(lambda: buffer.text == draft)
        self.pipe.send_bytes(b"\x1b[H")
        await self.until(lambda: buffer.cursor_position == draft.index("\n") + 1)
        self.assertIsNone(view.top)
        self.pipe.send_bytes(b"\x1b[1;5H")  # Ctrl+Home
        await self.until(lambda: view.top == 0)
        self.assertEqual(buffer.document.cursor_position_col, 0)
        self.pipe.send_bytes(b"\x1b[F")
        await self.until(lambda: buffer.cursor_position == len(draft))
        self.assertEqual(view.top, 0)
        self.pipe.send_bytes(b"\x1b[1;5F")  # Ctrl+End
        await self.until(lambda: view.top is None)
        self.assertEqual(buffer.cursor_position, len(draft))
        self.assertEqual(buffer.text, draft)

    async def test_dump_retry_list_approval_and_decline_on_exit(self):
        agent = DebugMockAgent()
        request = {"status": "clarification", "message": "덤프를 선택하세요.", "cases": ["dump1"],
                   "input_request": "analysis_case", "action": "check_case"}
        agent.handle = Mock(return_value=request)
        def select(service, value, names):
            if value not in names:
                raise ValueError("Unknown dump")
            return value
        def approval(*_):
            agent.state["pending"] = {"action": "check_case"}
            return {"status": "approval_required", "approval": agent.state["pending"]}
        agent.continue_analysis = Mock(side_effect=approval)
        agent.resume_approval = Mock(wraps=agent.resume_approval)
        await self.start(agent, debug=False, offline=True, case_input=select)
        await self.send_turn("분석")
        await self.until(lambda: "dump ❯ " in self.screen())
        self.assert_prompt("dump ❯ ")
        await self.send_turn("/list")
        self.assertEqual(self.ui.transcript.messages[-1].text, "dump1")
        await self.send_turn("missing")
        self.assertEqual(self.ui.transcript.messages[-1].tone, "error")
        self.assertIsNotNone(self.ui.case_request)
        await self.send_turn("dump1")
        await self.until(lambda: "y/N ❯" in self.screen())
        self.assert_prompt("y/N ❯ ")
        agent.resume_approval.assert_not_called()
        await self.send_turn("y")
        agent.resume_approval.assert_called_once_with(True)
        await self.send_turn("분석")
        await self.send_turn("dump1")
        self.pipe.send_bytes(b"\x04")
        self.assertEqual(await asyncio.wait_for(self.task, 3), 0)
        agent.resume_approval.assert_called_with(False)

    async def test_ctrl_c_cancels_queued_question_and_allows_next_turn(self):
        entered = threading.Event()
        def waiting(agent, question, notice, *, cancelled):
            if question == "later":
                notice("Question queued")
                entered.set()
                cancelled.wait(3)
        agent = DebugMockAgent()
        agent.handle = Mock(return_value={"status": "ok", "message": "다음 답변"})
        await self.start(agent, debug=False, offline=True, wait_for_run=waiting)
        self.pipe.send_text("later\r")
        await self.until(entered.is_set)
        self.pipe.send_bytes(b"\x03")
        await self.until(lambda: "Question cancelled." in self.screen())
        agent.handle.assert_not_called()
        await self.send_turn("next")
        agent.handle.assert_called_once_with("next")

    async def test_warmup_and_job_notice_reach_the_screen(self):
        agent = DebugMockAgent()
        agent.warm_up = Mock(return_value=True)
        agent.poll_notifications = Mock(return_value=[{"message": "분석 작업 완료"}])
        gate = Mock()
        @contextmanager
        def admit(kind, *, speculative, cancelled):
            self.assertEqual(kind, "model")
            self.assertTrue(speculative)
            yield not cancelled()
        gate.admit = admit
        with redirect_stdout(io.StringIO()) as stream:
            await self.start(agent, debug=False, gate=gate, warm_up=cli._warm_up)
            await self.until(lambda: "Model ready" in self.screen())
            await self.until(lambda: "분석 작업 완료" in self.screen())
        self.assertEqual(stream.getvalue(), "")
        self.assertIn("NOTICE", self.screen())
        gate.release_idle.assert_called_once()

    async def test_investigation_agent_without_memory_hooks(self):
        agent = cli.InvestigationAgent(SimpleNamespace(), offline=True, model_client=object())
        await self.start(agent, debug=False, offline=True, gate=Mock())
        await self.send_turn("/status")
        self.assertEqual(self.ui.transcript.messages[-1].text, "No analysis selected.")
        self.pipe.send_text("/clear\r")
        await self.until(lambda: not self.ui.transcript.messages and not self.ui.busy)
        self.pipe.send_text("/quit\r")
        self.assertEqual(await asyncio.wait_for(self.task, 3), 0)
        self.assertIsNone(agent.progress)

    async def test_cancelling_a_memory_wait_prevents_model_dispatch(self):
        agent = DebugMockAgent()
        entered = threading.Event()
        inference = Mock()
        @contextmanager
        def admit(kind, *, notice, cancelled):
            entered.set()
            while not cancelled():
                threading.Event().wait(0.015)
            yield False
        gate = SimpleNamespace(admit=admit)
        agent.model = SimpleNamespace(memory_gate=gate, memory_notice=None)
        def handle(_):
            with agent.model.memory_gate.admit("model", notice=agent.model.memory_notice):
                inference()
        agent.handle = handle
        await self.start(agent, debug=False, gate=gate)
        self.pipe.send_text("wait\r")
        await self.until(entered.is_set)
        self.pipe.send_bytes(b"\x03")
        await self.until(lambda: not self.ui.busy)
        inference.assert_not_called()
        self.pipe.send_bytes(b"\x04")
        await self.task
        self.assertIs(agent.model.memory_gate, gate)


if __name__ == "__main__":
    unittest.main()

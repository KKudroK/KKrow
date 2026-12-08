from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
import uuid
from contextlib import ExitStack, nullcontext
from pathlib import Path

from agent import InvestigationAgent
from agent import style
from agent.graph import starts_analysis
from agent.router import safe_text
from agent.screens import visible_pod_names
from mcp_server.service import Service

# Terminal appearance is configured by --color and --compact.
LOOK = {"color": False, "spaced": True}

COMMANDS = {
    "/help": "Show commands", "/case ": "Select dump inputs", "/use ": "Open a saved analysis",
    "/pod ": "Select a pod", "/status": "Show analysis status",
    "/clear": "Clear the screen and conversation", "/quit": "Exit",
    "/list": "List available dumps and results",
    "/trace": "Show the steps of the last question",
}


def _reader(color=False):
    """A function that reads one line; the prompt is colored so typed questions stand apart from answers."""
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import Completer, Completion
        from prompt_toolkit.filters import completion_is_selected
        from prompt_toolkit.formatted_text import ANSI
        from prompt_toolkit.key_binding import KeyBindings

        class Commands(Completer):
            def get_completions(self, document, complete_event):
                prefix = document.text_before_cursor
                if prefix.startswith("/") and not document.text_after_cursor and " " not in prefix:
                    for command, hint in COMMANDS.items():
                        if command.startswith(prefix):
                            yield Completion(command, start_position=-len(prefix), display=command.strip(), display_meta=hint)

        keys = KeyBindings()
        @keys.add("enter", filter=completion_is_selected)
        def accept_completion(event):
            buf = event.current_buffer
            buf.apply_completion(buf.complete_state.current_completion)

        session = PromptSession(key_bindings=keys)
        commands = Commands()
        return lambda message: session.prompt(ANSI(style.paint(message, "prompt", color)),
                                               completer=commands if message == "kkrow> " else None)
    except ImportError:
        return lambda message: input(style.paint(message, "prompt", color))


WELCOME_HINT = "Type / for commands · /quit to exit"


def _clear_terminal(banner):
    from prompt_toolkit.application import get_app_session

    output = get_app_session().output
    output.erase_screen()
    output.cursor_goto(0, 0)
    if sys.platform == "win32":
        from prompt_toolkit.output.windows10 import is_win_vt100_enabled
        ansi = is_win_vt100_enabled()
    else:
        ansi = os.environ.get("TERM") != "dumb"
    if ansi:
        output.write_raw("\x1b[3J")
    output.write_raw(banner)
    output.write(WELCOME_HINT + "\n")
    output.flush()


def _display(result, tone=None):
    if result.get("status") == "approval_required":
        # The answer node writes what will happen; JSON stays available via --json.
        from agent.approve import approval_prompt
        text = result.get("message") or approval_prompt(result.get("approval", {}))
    else:
        text = result.get("message") or "결과를 표시하지 못했습니다. --json으로 상세 결과를 확인해 주세요."
    # Evidence screens and the input picker already group their rows.
    grouped = result.get("input_request") == "analysis_case" or result.get("evidence") or result.get("facts")
    spaced = LOOK["spaced"] and not grouped
    color = LOOK["color"]
    print(style.render(text, color=color, spaced=spaced, tone=tone or style.tone_of(result),
                       pod_names=visible_pod_names(result.get("evidence")) if color else frozenset()))
    print()


def _warm_up(agent, gate, stopped, notify=None):
    """Load the model in the background so the first question is not a cold start."""
    def report(text, *, separate=False):
        if notify is not None:
            notify(text)
        else:
            print(("\n" if separate else "") + style.paint(text, "progress", LOOK["color"]))

    started = time.monotonic()
    with gate.admit("model", speculative=True, cancelled=stopped.is_set) as admitted:
        if not admitted:
            if not stopped.is_set():
                report("Model on demand · memory reserved for your work")
            return
        report("Preparing model…")
        ready = agent.warm_up()
    if stopped.is_set():
        return
    seconds = time.monotonic() - started
    if not ready:
        text = "Model will retry on the first question."
    elif seconds < 1:
        text = "Model ready"
    else:
        text = f"Model ready · {seconds:.0f}s"
    report(text, separate=True)


class Progress:
    """Prints what the agent is doing while a question runs, with elapsed seconds.

    A model call on CPU takes tens of seconds; without this the screen stayed
    blank for minutes (11-29). A stage that runs long is repeated every
    `every` seconds so the analyst can see the agent is still working."""

    def __init__(self, stream=None, every=20):
        import time
        self._time = time.monotonic
        self.stream = stream
        self.every = every
        self.lock = threading.Lock()
        self.turn = None
        self.stage = None
        self.changed = None
        self.separate = False
        self.stopped = threading.Event()

    def _print(self, seconds, stage, *, separate=False):
        line = style.progress_line(seconds, stage, LOOK["color"] and self.stream is None)
        print("\n" + line if separate else line, file=self.stream or sys.stdout, flush=True)

    def begin(self, *, separate=False):
        with self.lock:
            self.turn, self.stage, self.changed = self._time(), None, self._time()
            self.separate = separate

    def __call__(self, text):
        with self.lock:
            if self.turn is None:
                return
            first_stage = self.stage is None
            self.stage, self.changed = text, self._time()
            self._print(self.changed - self.turn, text, separate=first_stage and self.separate)

    def end(self):
        with self.lock:
            if self.turn is not None and self.stage is not None:
                self._print(self._time() - self.turn, "끝")
            self.turn = self.stage = None

    def heartbeat(self):
        while not self.stopped.wait(2):
            with self.lock:
                now = self._time()
                if self.turn is None or not self.stage or self.stage.startswith("Question queued"):
                    continue
                waiting = self.stage.startswith("Waiting for ")
                if now - self.changed < (max(60, self.every) if waiting else self.every):
                    continue
                self.changed = now
                detail = self.stage
                if self.stage.startswith("Waiting for memory"):
                    from mcp_server.memory import capacity
                    memory = capacity()
                    if memory is not None:
                        detail += f" · {memory.available / (1024**3):.1f} GiB RAM available"
                self._print(now - self.turn, detail if waiting else f"아직 {detail}")


    def start(self):
        threading.Thread(target=self.heartbeat, name="kk-agent-progress", daemon=True).start()
        return self


def _ask(agent, question):
    """One question. A failure ends this question, never the session (12-01: a
    rejected CodeAct answer closed the whole CLI)."""
    try:
        return agent.handle(question)
    except Exception as exc:  # noqa: BLE001 - shown to the analyst, the loop goes on
        return {"status": "error", "error": safe_text(str(exc))[:300],
                "message": "요청을 처리하지 못했습니다. 다른 질문은 계속할 수 있습니다."
                           + (f" 원인: {safe_text(str(exc))[:200]}" if str(exc) else f" 원인: {type(exc).__name__}")}


def _wait_for_run(agent, question, notice, *, cancelled=None):
    """Keep the submitted question bound to the selected run, including across worker exit."""
    run_id = agent.state["run_id"]
    if not run_id or question.startswith("/") or starts_analysis(question) or getattr(agent, "_completed_resource_run", None) == run_id:
        return None
    status = agent.service.call("get_status", {"run_id": run_id})
    waiting = False
    while status.get("status") in ("starting", "started", "running"):
        if not waiting:
            notice("Question queued · waiting for analysis · Ctrl+C to cancel")
            waiting = True
        if cancelled is None:
            time.sleep(1)
        elif cancelled.wait(1):
            return {"status": "cancelled", "message": "Question cancelled."}
        status = agent.service.call("get_status", {"run_id": run_id})
    if status.get("status") != "complete":
        return {"status": "error", "message": f"Analysis {run_id} ended with status {safe_text(str(status.get('status')))}. "
                "The question could not be answered."}
    if status.get("status") == "complete":
        agent._completed_resource_run = run_id
    return None


def _close(service):
    close = getattr(service, "close", None)
    if close is not None:
        close()


def _case_input(service, value, names):
    from mcp_server.config import identifier
    value = value.strip()
    if not value:
        raise ValueError("Enter a registered dump name or a case JSON path")
    if value in names:
        return identifier(value)
    if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    path = Path(value).expanduser()
    if path.is_dir():
        path = path / "case.json"
        if not path.is_file():
            raise ValueError("No case.json in this folder. Enter the path to the JSON file that lists your dump inputs.")
    if not path.is_file():
        from agent.resolve import match_case
        hit, matches = match_case(value, names)
        if hit:
            return identifier(hit)
        if len(matches) > 1:
            raise ValueError("Choose a dump: " + ", ".join(matches))
        raise ValueError("Unknown dump name or missing case JSON file")
    selected = service.select_case_file(path.resolve())
    if selected.get("status") != "ok":
        raise ValueError(selected.get("error") or "Cannot select case file")
    return selected["case_id"]


def _run_input(service, value, names):
    from mcp_server.config import identifier
    value = value.strip()
    if not value:
        raise ValueError("Enter a registered run name or a result folder containing analysis.db")
    if value in names:
        return identifier(value)
    if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    lowered = {n.lower(): n for n in names}
    if value.lower() in lowered:
        return identifier(lowered[value.lower()])
    has_sep = any(sep in value for sep in ("/", "\\", ":")) or value in (".", "..")
    path = Path(value).expanduser()
    if path.is_file() and path.name == "analysis.db":
        path = path.parent
    if path.is_dir() and (path / "analysis.db").is_file():
        resolved = path.resolve()
        config = getattr(service, "config", None)
        if config is not None:
            for run_id, target in getattr(config, "runs", {}).items():
                try:
                    if Path(target).resolve() == resolved:
                        return identifier(run_id)
                except OSError:
                    pass
            runs_root = getattr(getattr(config, "paths", None), "runs", None)
            if runs_root is not None:
                try:
                    if resolved.parent == Path(runs_root).resolve() and resolved.name in names:
                        return identifier(resolved.name)
                except OSError:
                    pass
        if resolved.name in names:
            return identifier(resolved.name)
        select_dir = getattr(service, "select_run_dir", None)
        if callable(select_dir):
            selected = select_dir(resolved)
            if selected.get("status") == "ok" and selected.get("run_id"):
                return selected["run_id"]
            raise ValueError(selected.get("error") or "Cannot select result directory")
        hint = f" 사용 가능한 결과: {', '.join(names)}" if names else ""
        raise ValueError(f"지정한 결과 폴더가 설정의 runs 경로에 등록되어 있지 않습니다.{hint}")
    if has_sep:
        hint = f" 사용 가능한 결과: {', '.join(names)}" if names else ""
        raise ValueError(f"지정한 경로에서 analysis.db 결과를 찾지 못했습니다: {value}.{hint}")
    if names:
        from agent.resolve import match_case
        hit, matches = match_case(value, names)
        if hit:
            return identifier(hit)
        if len(matches) > 1:
            raise ValueError("여러 결과가 일치합니다. 정확한 이름을 입력해 주세요: " + ", ".join(matches))
        raise ValueError(f"존재하지 않는 분석 결과입니다: {value}. 사용 가능한 결과: {', '.join(names)}")
    return identifier(value)


def _pick_case(agent, request, read):
    prompt = ("분석할 덤프의 case.json 경로나 그 파일이 든 폴더를 입력하세요.\n"
              "현재 폴더는 .  ·  찾은 덤프 보기 /list  ·  취소 Enter")
    _display({**request, "message": prompt})
    names = request.get("cases", [])
    while True:
        value = read("dump> ").strip()
        if not value or value == "/cancel":
            return {"status": "cancelled", "message": "덤프 선택을 취소했습니다."}
        if value == "/list":
            if names:
                print("\n".join("  " + ", ".join(names[i:i+4]) for i in range(0, len(names), 4)))
            else:
                print("No dumps found. Enter the path to your case.json or its folder.")
            continue
        try:
            case_id = _case_input(agent.service, value, names)
        except (ValueError, OSError) as exc:
            print(style.render(safe_text(str(exc)), color=LOOK["color"]))
            continue
        try:
            return agent.continue_analysis(case_id, request["action"])
        except (ValueError, OSError, RuntimeError) as exc:
            return {"status": "error", "message": safe_text(str(exc))}


def main(argv=None):
    parser = argparse.ArgumentParser(prog="kk-agent", description="kkrow의 메모리 분석 결과를 대화로 조회합니다.")
    parser.add_argument("--config", type=Path, default=Path.cwd()/"config.toml")
    parser.add_argument("--once", help="질문 하나를 실행하고 종료; 승인 작업은 대기 상태로만 표시")
    parser.add_argument("--offline", action="store_true", help="Ollama 없이 고정 경로와 앱 흐름만 확인")
    parser.add_argument("--scoped-process-evidence", action="store_true", help="소유자가 확인된 프로세스 근거만 추가 조회")
    parser.add_argument("--debug", action="store_true", help="Run interactive UI with randomized mock responses (no EC2/Ollama)")
    initial = parser.add_mutually_exclusive_group()
    initial.add_argument("--run", help="초기 분석 run 이름")
    initial.add_argument("--case", help="등록된 덤프 이름 또는 원본 입력을 지정한 case.json 경로")
    parser.add_argument("--json", action="store_true", help="구조화된 응답 출력")
    parser.add_argument("--mcp", action="store_true", help="별도 MCP 서버와 stdio로 통신; 기본은 프로세스 내 진단 경로")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help="답 화면 색 (auto: 터미널일 때만, NO_COLOR가 있으면 끔)")
    parser.add_argument("--compact", action="store_true", help="답변의 구역 사이에 자동으로 빈 줄을 넣지 않음")
    args = parser.parse_args(argv)
    with ExitStack() as resources:
        return _run(args, resources)


def _run(args, resources):
    legacy_banner = os.environ.pop("RRUDROK_MCP_BANNER", "")
    banner = os.environ.pop("KKROW_MCP_BANNER", legacy_banner)
    LOOK["color"] = style.use_color(args.color) and not args.json
    LOOK["spaced"] = not args.compact
    interactive = args.once is None and not args.json and sys.stdin.isatty() and sys.stdout.isatty()
    if args.debug:
        from agent.debug_mock import DebugMockAgent
        agent = DebugMockAgent()
        if args.once is not None:
            result = _ask(agent, args.once)
            print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _display(result)
            return 0
        if interactive or (not args.json and os.environ.get("KKROW_TUI") == "1"):
            from agent.tui import run_tui
            return run_tui(agent, debug=True, commands=COMMANDS, banner=banner)
        while True:
            try:
                question = input("kkrow> " if sys.stdin.isatty() else "").strip()
            except (EOFError, KeyboardInterrupt):
                break
            if question in ("/quit", "/exit", "quit", "exit"):
                break
            if question:
                result = _ask(agent, question)
                print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _display(result)
        return 0
    service = None
    os.environ["KKROW_MEMORY_SESSION"] = os.environ["RRUDROK_MEMORY_SESSION"] = uuid.uuid4().hex
    try:
        if args.mcp:
            from mcp_server.client import MCPClientService
            service = MCPClientService.from_config(args.config)
        else:
            service = Service.from_config(args.config)
        agent = InvestigationAgent(service, offline=args.offline, scoped_process_evidence=args.scoped_process_evidence)
        if args.case:
            names = [entry["case_id"] for entry in service.call("list_dumps", {}).get("cases", [])]
            agent.handle("/case " + _case_input(service, args.case, names))
        if args.run:
            runs = [entry["run_id"] for entry in service.call("list_runs", {}).get("runs", []) if entry.get("run_id")]
            run_id = _run_input(service, args.run, runs)
            res = agent.handle("/use " + run_id)
            if res.get("status") == "error":
                raise ValueError(res.get("error") or res.get("message") or f"Cannot select run: {args.run}")
        if not args.offline and hasattr(service.config.model, "ssm"):
            from mcp_server.aws_tunnel import model_tunnel
            if not args.json:
                print("Connecting to the model through AWS…", flush=True)
            resources.enter_context(model_tunnel(service.config))
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        if service is not None:
            _close(service)
        prefix = "입력 오류" if service is not None else "설정을 읽을 수 없습니다"
        print(f"{prefix}: {exc}", file=sys.stderr)
        return 2
    from mcp_server.memory import MemoryGate
    gate = MemoryGate(service.config)
    if hasattr(agent.model, "memory_gate"):
        agent.model.memory_gate = gate
    if interactive:
        from agent.tui import run_tui
        resources.callback(_close, service)
        resources.callback(gate.release_idle, closing=True)
        return run_tui(agent, service=service, gate=gate, banner=banner, debug=False, offline=args.offline,
                       stdio=args.mcp, wait_for_run=_wait_for_run, case_input=_case_input, run_input=_run_input,
                       warm_up=_warm_up, commands=COMMANDS)
    progress = Progress(stream=sys.stderr if args.json else None).start()
    agent.progress = progress
    if hasattr(agent.model, "memory_notice"):
        agent.model.memory_notice = progress
    if args.once is not None:
        try:
            progress.begin()
            try:
                result = _wait_for_run(agent, args.once, progress) or _ask(agent, args.once)
            except KeyboardInterrupt:
                result = {"status": "cancelled", "message": "Question cancelled."}
            finally:
                progress.end()
            print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _display(result)
            if result.get("status") == "cancelled":
                return 130
            return 1 if result.get("status") == "error" else 0
        finally:
            progress.stopped.set()
            gate.release_idle(closing=True)
            _close(service)
    print(style.paint(WELCOME_HINT, "title", LOOK["color"]))
    if args.offline:
        print("offline: 모델 응답과 코드 생성을 사용하지 않습니다.")
    read = _reader(LOOK["color"])
    stopped = threading.Event()

    def monitor():
        while not stopped.wait(3):
            if progress.turn is None:
                gate.release_idle()
            for notification in agent.poll_notifications():
                if args.json:
                    print(json.dumps(notification, ensure_ascii=False))
                else:
                    print(style.render(notification["message"], color=LOOK["color"], spaced=LOOK["spaced"], tone="notice"))

    try:
        from prompt_toolkit.patch_stdout import patch_stdout
        output_context = patch_stdout(raw=True)  # keep the answer colors
    except ImportError:
        output_context = nullcontext()
    with output_context:
        monitor_thread = threading.Thread(target=monitor, name="kk-agent-jobs", daemon=True)
        monitor_thread.start()
        if not args.offline:
            threading.Thread(target=_warm_up, args=(agent, gate, stopped), name="kk-agent-warmup", daemon=True).start()
        try:
            while True:
                try:
                    question = read("kkrow> ").strip()
                    if question in ("/quit", "/exit", "quit", "exit"):
                        break
                    if not question:
                        continue
                    if question == "/clear" and not args.json and sys.stdout.isatty():
                        result = _ask(agent, question)
                        if result.get("status") == "ok":
                            _clear_terminal(banner)
                        else:
                            _display(result)
                        continue
                    progress.begin(separate=LOOK["spaced"] and not args.json)
                    try:
                        if question.startswith("/case ") and question[6:].strip():
                            value = question[6:].strip()
                            names = [entry["case_id"] for entry in service.call("list_dumps", {}).get("cases", [])]
                            try:
                                question = "/case " + _case_input(service, value, names)
                            except (ValueError, OSError) as exc:
                                print(style.render(safe_text(str(exc)), color=LOOK["color"]))
                                continue
                        if question.startswith("/use ") and question[5:].strip():
                            value = question[5:].strip()
                            runs = [entry["run_id"] for entry in service.call("list_runs", {}).get("runs", []) if entry.get("run_id")]
                            try:
                                question = "/use " + _run_input(service, value, runs)
                            except (ValueError, OSError) as exc:
                                print(style.render(safe_text(str(exc)), color=LOOK["color"]))
                                continue
                        try:
                            result = _wait_for_run(agent, question, progress) or _ask(agent, question)
                        except KeyboardInterrupt:
                            print(style.paint("Question cancelled.", "progress", LOOK["color"]))
                            continue
                        if result.get("input_request") == "analysis_case":
                            progress.end()
                            result = _pick_case(agent, result, read)
                    finally:
                        progress.end()
                    if args.json:
                        print(json.dumps(result, ensure_ascii=False, indent=2))
                    else:
                        _display(result)
                    if result.get("status") == "approval_required":
                        consent = read("이 작업을 실행할까요? [y/N] ").strip().lower() == "y"
                        # Only this explicit UI response reaches the approval API.
                        progress.begin()
                        try:
                            result = agent.resume_approval(consent)
                        finally:
                            progress.end()
                        print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _display(result)
                except (EOFError, KeyboardInterrupt):
                    print()
                    if agent.state["pending"]:
                        agent.resume_approval(False)
                    break
        finally:
            stopped.set()
            progress.stopped.set()
            monitor_thread.join(timeout=1)
            gate.release_idle(closing=True)
            _close(service)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

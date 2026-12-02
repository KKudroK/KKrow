from __future__ import annotations

import argparse
import json
import sys
import threading
from contextlib import nullcontext
from pathlib import Path

from agent import InvestigationAgent
from agent import style
from mcp_server.service import Service

# Terminal look (12-01): set by main() from --color / --compact.
LOOK = {"color": False, "spaced": True}


def _reader(color=False):
    """A function that reads one line; the prompt is colored so typed questions stand apart from answers."""
    try:
        from prompt_toolkit import PromptSession
        from prompt_toolkit.formatted_text import ANSI
        session = PromptSession()
        return lambda message: session.prompt(ANSI(style.paint(message, "prompt", color)))
    except ImportError:
        return lambda message: input(style.paint(message, "prompt", color))


def _display(result, tone=None):
    if result.get("status") == "approval_required":
        # The answer node writes what will happen; JSON stays available via --json.
        from agent.approve import approval_prompt
        text = result.get("message") or approval_prompt(result.get("approval", {}))
    else:
        text = result.get("message") or "결과를 표시하지 못했습니다. --json으로 상세 결과를 확인해 주세요."
    print(style.render(text, color=LOOK["color"], spaced=LOOK["spaced"], tone=tone or style.tone_of(result),
                       cats=style.categories(result)))
    print()


def _warm_up(agent):
    """Load the model in the background so the first question is not a cold start."""
    import time
    started = time.monotonic()
    ready = agent.warm_up()
    seconds = time.monotonic() - started
    if not ready:
        text = "모델을 미리 올리지 못했습니다. 첫 질문이 느릴 수 있습니다."
    elif seconds < 1:
        text = "모델 준비 완료 (이미 메모리에 올라가 있었습니다)"  # 12-01: "0초" looked like an error
    else:
        text = f"모델 준비 완료 ({seconds:.0f}초)"
    print("\n" + style.paint(text, "progress", LOOK["color"]))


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
        self.stopped = threading.Event()

    def _print(self, text):
        print(style.paint(text, "progress", LOOK["color"] and self.stream is None), file=self.stream or sys.stdout, flush=True)

    def begin(self):
        with self.lock:
            self.turn, self.stage, self.changed = self._time(), None, self._time()

    def __call__(self, text):
        with self.lock:
            if self.turn is None:
                return
            self.stage, self.changed = text, self._time()
            self._print(f"  · {self.changed - self.turn:4.0f}초  {text}")

    def end(self):
        with self.lock:
            if self.turn is not None and self.stage is not None:
                self._print(f"  · {self._time() - self.turn:4.0f}초  끝")
            self.turn = self.stage = None

    def heartbeat(self):
        while not self.stopped.wait(2):
            with self.lock:
                now = self._time()
                if self.turn is not None and self.stage and now - self.changed >= self.every:
                    self.changed = now
                    self._print(f"  · {now - self.turn:4.0f}초  아직 {self.stage}")

    def start(self):
        threading.Thread(target=self.heartbeat, name="rr-agent-progress", daemon=True).start()
        return self


def _ask(agent, question):
    """One question. A failure ends this question, never the session (12-01: a
    rejected CodeAct answer closed the whole CLI)."""
    try:
        return agent.handle(question)
    except Exception as exc:  # noqa: BLE001 - shown to the analyst, the loop goes on
        from agent.router import safe_text
        return {"status": "error", "error": safe_text(str(exc))[:300],
                "message": "요청을 처리하지 못했습니다. 다른 질문은 계속할 수 있습니다."
                           + (f" 원인: {safe_text(str(exc))[:200]}" if str(exc) else f" 원인: {type(exc).__name__}")}


def _close(service):
    close = getattr(service, "close", None)
    if close is not None:
        close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="rrudrok 로컬 대화형 조사 에이전트")
    parser.add_argument("--config", type=Path, default=Path.cwd()/"config.toml")
    parser.add_argument("--once", help="질문 하나를 실행하고 종료; 승인 작업은 대기 상태로만 표시")
    parser.add_argument("--offline", action="store_true", help="Ollama 없이 고정 경로와 앱 흐름만 확인")
    parser.add_argument("--run", help="초기 분석 run 이름")
    parser.add_argument("--case", help="초기 case 이름")
    parser.add_argument("--json", action="store_true", help="구조화된 응답 출력")
    parser.add_argument("--mcp", action="store_true", help="별도 MCP 서버와 stdio로 통신; 기본은 프로세스 내 진단 경로")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help="답 화면 색 (auto: 터미널일 때만, NO_COLOR가 있으면 끔)")
    parser.add_argument("--compact", action="store_true", help="답의 줄 사이 빈 줄 없이 출력")
    args = parser.parse_args(argv)
    LOOK["color"] = style.use_color(args.color) and not args.json
    LOOK["spaced"] = not args.compact
    service = None
    try:
        if args.mcp:
            from mcp_server.client import MCPClientService
            service = MCPClientService.from_config(args.config)
        else:
            service = Service.from_config(args.config)
        agent = InvestigationAgent(service, offline=args.offline)
        if args.case:
            agent.handle("/case " + args.case)
        if args.run:
            agent.handle("/use " + args.run)
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        if service is not None:
            _close(service)
        print(f"설정을 읽을 수 없습니다: {exc}", file=sys.stderr)
        return 2
    progress = Progress(stream=sys.stderr if args.json else None).start()
    agent.progress = progress
    if args.once is not None:
        try:
            progress.begin()
            try:
                result = _ask(agent, args.once)
            finally:
                progress.end()
            print(json.dumps(result, ensure_ascii=False, indent=2)) if args.json else _display(result)
            return 1 if result.get("status") == "error" else 0
        finally:
            progress.stopped.set()
            _close(service)
    print(style.paint("rr-agent · /help 도움말 · /use RUN_ID 결과 선택 · /quit 종료", "title", LOOK["color"]))
    if args.offline:
        print("offline: 모델 응답과 코드 생성을 사용하지 않습니다.")
    read = _reader(LOOK["color"])
    stopped = threading.Event()

    def monitor():
        while not stopped.wait(3):
            for notification in agent.poll_notifications():
                if args.json:
                    print(json.dumps(notification, ensure_ascii=False))
                else:
                    print("\n" + style.render(notification["message"], color=LOOK["color"], tone="notice"))

    try:
        from prompt_toolkit.patch_stdout import patch_stdout
        output_context = patch_stdout(raw=True)  # keep the answer colors
    except ImportError:
        output_context = nullcontext()
    with output_context:
        monitor_thread = threading.Thread(target=monitor, name="rr-agent-jobs", daemon=True)
        monitor_thread.start()
        if not args.offline:
            print("모델을 메모리에 올리고 설명서를 미리 읽는 중입니다. 준비되기 전에 물어보면 첫 답이 늦을 수 있습니다.")
            threading.Thread(target=_warm_up, args=(agent,), name="rr-agent-warmup", daemon=True).start()
        try:
            while True:
                try:
                    question = read("rr> ").strip()
                    if question in ("/quit", "/exit", "quit", "exit"):
                        break
                    if not question:
                        continue
                    progress.begin()
                    try:
                        result = _ask(agent, question)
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
            _close(service)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

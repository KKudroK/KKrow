"""Offline replies for exercising the kkrow terminal UI."""

from collections.abc import Callable
import math
import os
import random
import time


DEBUG_RESPONSES: tuple[str, ...] = (
    "바보 멍청이 똥입니다.",
    "메롱! 바보 멍청이 똥쟁이~",
    "방금 뭐라고 했어요? 똥 얘기만 들리는데요. 바보!",
    "멍청이 똥! 똥! 똥! 오늘은 그냥 똥입니다.",
    "알겠어요 바보님. 근데 진짜 멍청이 똥이네요.",
)

DEBUG_PROGRESS_STAGES: tuple[str, ...] = (
    "바보 생각 굴리는 중…",
    "멍청이 머리 쓰는 중…",
    "똥 싸는 중…",
    "아무 말 고르는 중…",
)


class DebugMockAgent:
    def __init__(self, *, seed: int | None = None, delay_s: float | None = None):
        if seed is None:
            try:
                seed = int(os.environ.get("KKROW_DEBUG_SEED", ""))
            except ValueError:
                pass
        self._rng = random.Random(seed)

        if delay_s is None:
            delay_s = 0.55
            try:
                delay_ms = float(os.environ.get("KKROW_DEBUG_DELAY_MS", ""))
            except ValueError:
                pass
            else:
                if math.isfinite(delay_ms) and delay_ms >= 0:
                    delay_s = delay_ms / 1000.0
        self.delay_s = delay_s
        self.state = {"run_id": None, "case_id": None, "pod": None, "pending": None, "mode": "debug"}
        self.progress: Callable[[str], None] | None = None
        self.model = None
        self.service = None
        self._last_index: int | None = None
        self._turns: int = 0

    def warm_up(self) -> bool:
        return True

    def poll_notifications(self) -> list[dict]:
        return []

    def resume_approval(self, consent: bool) -> dict:
        self.state["pending"] = None
        return {"status": "ok", "message": "Debug mode: approval step skipped."}

    def handle(self, question: str) -> dict:
        question = question.strip()
        if question == "/clear":
            self._turns = 0
            self._last_index = None
            self.state["pending"] = None
            return {"status": "ok", "message": "Conversation cleared."}
        if question == "/help":
            return {
                "status": "ok",
                "message": (
                    "Debug mock mode picks replies offline. No model or dump is needed.\n"
                    "/help lists commands, /status shows turns, /clear clears the conversation, "
                    "and /quit exits.\nUse /case NAME, /use RUN_ID, or /pod NAME to set a display label."
                ),
            }
        if question == "/list":
            return {
                "status": "ok",
                "message": "Debug mode is active (no dumps/runs loaded). Use /case NAME or /use RUN_ID to set a label.",
            }
        if question == "/status":
            return {
                "status": "ok",
                "message": (
                    f"Mode: DEBUG (mock)\nBackend: offline random replies ({len(DEBUG_RESPONSES)} presets, "
                    f"EC2 disabled)\nTurns: {self._turns}"
                ),
            }
        command, _, label = question.partition(" ")
        fields = {"/case": "case_id", "/use": "run_id", "/pod": "pod"}
        if command in fields:
            field = fields[command]
            if label:
                self.state[field] = label.strip()
            return {"status": "ok", "message": f"Debug mode is active. {field}: {self.state[field] or '(unset)'}"}

        stage = self._rng.choice(DEBUG_PROGRESS_STAGES)
        if callable(self.progress):
            self.progress(stage)
        if self.delay_s > 0:
            deadline = time.monotonic() + self.delay_s
            while (remaining := deadline - time.monotonic()) > 0:
                time.sleep(min(0.05, remaining))

        candidates = [i for i in range(len(DEBUG_RESPONSES)) if i != self._last_index]
        idx = self._rng.choice(candidates)
        self._last_index = idx
        self._turns += 1
        return {"status": "ok", "message": DEBUG_RESPONSES[idx], "debug_mock": True, "progress_stage": stage}

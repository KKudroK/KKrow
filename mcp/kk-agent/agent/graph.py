from __future__ import annotations

import re
import time
import uuid
from typing import TypedDict
from dataclasses import asdict

from . import memo
from .answer import AnswerNode
from .resolve import resolve
from .router import (ModelError, OllamaClient, RouteDecision, Router, check_selection, safe_model_data, safe_text,
                     set_local_roots)
from .state import AgentState, initial_state

_REFERENCE = re.compile(r"(?<![A-Za-z0-9])(?:[DCS]-[A-Za-z0-9_-]+|E-[a-f0-9]{16})(?![A-Za-z0-9])")
# At least one letter or digit (Latin, Hangul syllable or jamo); otherwise
# there is nothing for the router to read.
_CONTENT = re.compile(r"[0-9A-Za-z\u3131-\u318E\uAC00-\uD7A3]")


def starts_analysis(question):
    return re.fullmatch(r"(?:이\s*(?:메모리|덤프)\s*분석해\s*(?:줘|주세요)|분석\s*시작(?:해|해줘|해 주세요)?)[.!?]?", question.strip()) is not None


class _GraphState(TypedDict, total=False):
    question: str
    decision: dict
    result: dict


_TOOL_STEPS = {"list_dumps": "덤프 목록 읽는 중", "list_runs": "분석 목록 읽는 중", "server_status": "서버 상태 읽는 중",
               "check_case": "입력 파일 검사 중 (kkrow)", "start_analysis": "분석 시작 요청 중", "get_status": "분석 상태 읽는 중",
               "list_pods": "파드 목록 확인 중 (kkrow)", "get_audit": "감사 기록 읽는 중", "cleanup": "정리 후보 확인 중",
               "extract_iocs": "공개 지표 추리는 중", "lookup_iocs": "저장된 IoC 평판 조회 승인 준비 중", "get_evidence": "저장된 근거 읽는 중",
               "build_report": "보고서 만드는 중", "list_reports": "보고서 목록 읽는 중",
               "process_behavior": "프로세스 소유자별 역할 근거 읽는 중"}


def _local_roots(service):
    """This server's folders: the service's live list, or the same list built from config (MCP mode)."""
    roots = getattr(service, "roots", None)
    if isinstance(roots, list):
        return roots
    config = getattr(service, "config", None)
    paths = getattr(config, "paths", None)
    found = [getattr(paths, key) for key in ("dumps", "runs", "reports", "state") if getattr(paths, key, None)]
    for table in ("cases", "runs"):
        values = getattr(config, table, None)
        if isinstance(values, dict):
            found.extend(values.values())
    return found


def _tool_step(name, args):
    if name == "find_rows" and isinstance(args, dict):
        return f"kkrow 전체 행에서 찾는 중: show {args.get('view')}"
    if name == "get_result" and isinstance(args, dict):
        extra = ", ".join(f"{key}={args[key]}" for key in ("kind", "query", "section") if args.get(key))
        return f"kkrow 조회 중: show {args.get('view')}" + (f" ({extra})" if extra else "")
    return _TOOL_STEPS.get(name, f"도구 실행 중: {name}")


class InvestigationAgent:
    def __init__(self, service, *, offline=False, model_client=None, scoped_process_evidence=False):
        self.service = service
        set_local_roots(_local_roots(service))
        self.offline = offline
        self.scoped_process_evidence = scoped_process_evidence and not offline
        self.model = model_client if model_client is not None else None if offline else OllamaClient(service.config.model)
        self.router = Router(self.model, offline=offline)
        # [agent] mode = "react": every question goes through the step-by-step loop
        # (agent/react.py); "classic" keeps router → screens plan → cells.
        mode = getattr(getattr(getattr(service, "config", None), "agent", None), "mode", "classic")
        from .react import ReactLoop
        self.react = ReactLoop(self) if mode == "react" and not offline and self.model is not None else None
        self.answer = AnswerNode(self)
        self.state: AgentState = initial_state()
        self.session_id = uuid.uuid4().hex
        self._graph = self._build_graph()
        self._graph_pending = False
        self.active_runs = set()
        self._job_notices = {}
        self._sources = {}
        self._decision = None  # this turn's router decision, for the memo
        self.targets = {}      # this turn's resolved #refs and IOC values
        self.query_plan = None  # this turn's result-analysis choice (need + screens)
        # Progress: the CLI sets progress to print what the agent is doing now;
        # timings keeps (stage, seconds) of the last turn for checks and audits.
        self.progress = None
        self.timings = []
        self._stage = None

    def _build_graph(self):
        try:
            from langgraph.graph import StateGraph, START, END
            from langgraph.checkpoint.memory import MemorySaver
        except ImportError:
            return None
        graph = StateGraph(_GraphState)

        def route(state):
            decision, result = self._prepare(state["question"])
            return {"decision": asdict(decision), "result": result or {}}

        def execute_cell(state):
            return {"result": self._execute_cell(RouteDecision(**state["decision"]))}

        def approve(state):
            from .approve import interrupt_for_approval
            result = state["result"]
            consent = interrupt_for_approval(result["approval"])
            return {"result": self.service.approve(result["approval"]["id"], consent)}

        def answer(state):
            return {"result": self._answered(state["question"], state["result"])}

        # Every question passes exactly two common nodes: route first, answer last.
        graph.add_node("route", route)
        graph.add_node("application_approval", approve)
        graph.add_node("answer", answer)
        graph.add_edge(START, "route")
        routes = ("server", "analyze", "query", "report")
        for cell in routes:
            graph.add_node(cell, execute_cell)
            graph.add_conditional_edges(cell, lambda state: "application_approval" if state["result"].get("status") == "approval_required" else "answer",
                                        {"application_approval": "application_approval", "answer": "answer"})
        graph.add_conditional_edges("route", lambda state: "answer" if state["result"] else state["decision"]["route"],
                                    {**{cell: cell for cell in routes}, "answer": "answer"})
        graph.add_edge("application_approval", "answer")
        graph.add_edge("answer", END)
        return graph.compile(checkpointer=MemorySaver())

    def _graph_config(self):
        return {"configurable": {"thread_id": self.session_id}}

    def _invoke_graph(self, value):
        # Ambient tracing settings must not send evidence outside this server.
        from langsmith import tracing_context
        with tracing_context(enabled=False):
            return self._graph.invoke(value, self._graph_config())

    def step(self, text: str) -> None:
        """Start a named stage of this turn: printed by the CLI, timed for checks."""
        now = time.monotonic()
        if self._stage is not None:
            self.timings.append({"stage": self._stage[0], "seconds": round(now - self._stage[1], 2)})
        self._stage = (text, now)
        if self.progress is not None:
            try:
                self.progress(text)
            except Exception:  # printing progress must never fail a question
                pass

    def _close_steps(self) -> None:
        if self._stage is not None:
            self.timings.append({"stage": self._stage[0], "seconds": round(time.monotonic() - self._stage[1], 2)})
            self._stage = None

    def handle(self, question: str) -> dict:
        self.timings = []
        self._stage = None
        try:
            return self._handle(question)
        finally:
            self._close_steps()

    def _handle(self, question: str) -> dict:
        if self.state["pending"]:
            return {"status": "approval_required", "approval": self.state["pending"],
                    "message": "먼저 현재 작업의 승인을 결정해 주세요."}
        if not isinstance(question, str) or not question.strip():
            return {"status": "clarification", "message": "질문을 입력해 주세요."}
        question = question.strip()
        self.state["question"] = question
        self.state["route"] = None  # set again by the router; stale routes must not label errors
        self._decision = None
        self.targets = {}
        self.query_plan = None
        if not question.startswith("/") and not _CONTENT.search(question):
            # Punctuation or symbols only: ask without calling the model.
            return self._finish(question, {"status": "clarification",
                                           "message": "질문을 알아보지 못했습니다. 무엇을 할지 글로 적어 주세요."})
        try:
            command = self._command(question)
            if command is not None:
                # /use, /pod, /help: CLI commands, not questions; the answer node shows them as they are.
                return self._finish(question, dict(command, command=True))
            if self.offline:
                from . import code_followup
                if (followup := code_followup.answer(self, question)) is not None:
                    return self._finish(question, followup)
            if self.react is not None:
                memo.load_catalog(self)  # real run names and states for the situation line
                self.state["route"] = "react"
                result = self.react.run(question)
            elif self._graph is None:
                result = self._execute(question)
            else:
                snapshot = self._invoke_graph({"question": question, "decision": {}, "result": {}})
                result = snapshot.get("result", {})
                self._graph_pending = "__interrupt__" in snapshot
            if result.get("status") == "approval_required":
                self.state["pending"] = result["approval"]
                return self._remember(question, self._answered(question, result))
            return self._finish(question, result)
        except ModelError as exc:
            return self._finish(question, {"status": "error", "error": safe_text(str(exc)), "error_code": exc.code})
        except (ValueError, KeyError, TypeError, RuntimeError) as exc:
            # RuntimeError: a failed audit write or a closed MCP transport. One
            # question fails; the session stays open (12-01: it used to exit).
            return self._finish(question, {"status": "error", "error": safe_text(str(exc))})

    run = handle

    def continue_analysis(self, case_id, action):
        """Resume the input picker with the analyst's selection, before normal approval."""
        from .cells.analyze import run_selected
        if action not in ("check_case", "start_analysis") or self.state["pending"]:
            raise ValueError("No analysis input can be selected now")
        self._command("/case " + case_id)
        result = run_selected(self, case_id, action)
        if result.get("status") == "approval_required":
            self.state["pending"] = result["approval"]
            self._graph_pending = False
        return self._finish(self.state["question"], result, same_turn=True)

    def resume_approval(self, approved: bool) -> dict:
        if type(approved) is not bool:
            raise ValueError("Approval must come from explicit application boolean input")
        pending = self.state["pending"]
        if not pending:
            return {"status": "error", "message": "승인 대기 작업이 없습니다."}
        if self._graph_pending:
            from langgraph.types import Command
            snapshot = self._invoke_graph(Command(resume=approved))
            result = snapshot["result"]
        else:
            result = self.service.approve(pending["id"], approved)
        self.state["pending"] = None
        self._graph_pending = False
        self.targets = {}  # the name note was already shown with the approval prompt
        return self._finish(self.state["question"], result, same_turn=True)

    def _command(self, question):
        if not question.startswith("/"):
            return None
        parts = question.split(maxsplit=1)
        command = parts[0]
        value = parts[1] if len(parts) == 2 else ""
        if command in ("/help", "/?"):
            return {"status": "ok", "message": "/case NAME_OR_PATH · /use RUN_ID_OR_PATH · /pod NAME (/pod 만 쓰면 선택 해제) · /list · /status · /trace · /clear · /quit"}
        if command == "/list":
            try:
                cases = [safe_text(str(item["case_id"])) for item in (self.service.call("list_dumps", {}).get("cases") or [])
                         if isinstance(item, dict) and item.get("case_id")]
            except Exception:
                cases = []
            try:
                runs = [safe_text(str(item["run_id"])) for item in (self.service.call("list_runs", {}).get("runs") or [])
                        if isinstance(item, dict) and item.get("run_id")]
            except Exception:
                runs = []
            lines = [
                "덤프 (/case): " + (", ".join(cases) if cases else "없음"),
                "분석 결과 (/use): " + (", ".join(runs) if runs else "없음"),
            ]
            return {"status": "ok", "message": "\n".join(lines)}
        if command == "/status":
            run_id = self.state["run_id"]
            if not run_id:
                case_id = self.state.get("case_id")
                if case_id:
                    return {"status": "ok", "message": f"선택된 덤프: {safe_text(case_id)} (분석 전 · '분석 시작해'로 분석을 시작할 수 있습니다)"}
                return {"status": "ok", "message": "No analysis selected."}
            status = self.service.call("get_status", {"run_id": run_id})
            if status.get("status") == "error":
                return status
            return {"status": "ok", "message": f"{safe_text(run_id)} · {safe_text(status['status'])}"
                    + (f" · {safe_text(status['wait_message'])}" if status.get("wait_message") else "")}
        if command == "/trace":
            if self.react is None:
                return {"status": "ok", "message": "단계 기록은 ReAct 모드([agent] mode = \"react\")에서만 남습니다."}
            return {"status": "ok", "message": self.react.trace_text()}
        if command == "/clear":
            self.state = initial_state()
            return {"status": "ok", "message": "대화의 선택과 근거를 초기화했습니다."}
        if command == "/pod" and not value:
            self.state["focus"].pop("pod", None)
            self.state["focus"].pop("pod_label", None)
            self.state["memo"].pop("last_pod", None)
            return {"status": "ok", "message": "파드 선택을 풀었습니다. 이제 run 전체를 봅니다."}
        if command in ("/use", "/case", "/pod"):
            key = {"/use": "run", "/case": "case", "/pod": "pod"}[command]
            if not value and command in ("/case", "/use"):
                tool = "list_dumps" if command == "/case" else "list_runs"
                field = "cases" if command == "/case" else "runs"
                id_key = "case_id" if command == "/case" else "run_id"
                try:
                    entries = self.service.call(tool, {}).get(field) or []
                    names = [safe_text(str(item[id_key])) for item in entries if isinstance(item, dict) and item.get(id_key)]
                except Exception:
                    names = []
                if command == "/case":
                    example = names[0] if names else "./case.json"
                    hint = f"선택할 덤프 이름이나 case.json 경로를 함께 입력해 주세요. 예: /case {example}"
                    if names:
                        hint += "\n사용 가능한 덤프: " + ", ".join(names)
                else:
                    example = names[0] if names else "RUN_ID"
                    hint = f"열 분석 결과 이름을 함께 입력해 주세요. 예: /use {example}"
                    if names:
                        hint += "\n사용 가능한 결과: " + ", ".join(names)
                return {"status": "clarification", "message": hint}
            try:
                check_selection(key, value)
            except ValueError as exc:
                return {"status": "error", "error": safe_text(str(exc))}
            if command == "/use":
                self.state["run_id"] = value
                self.state["focus"] = {}
                self.state["evidence"] = []
                memo.reset_screen(self.state)
            elif command == "/case":
                self.state["case_id"] = value
                self.state["run_id"] = None
                self.state["focus"] = {}
                self.state["evidence"] = []
                memo.reset_screen(self.state)
            else:
                from .resolve import choose_pod, select_pod
                uid, label, note = choose_pod(self, value) if self.state.get("run_id") else (None, value, None)
                select_pod(self.state, check_selection("pod", uid or value), uid, label)
                return {"status": "ok", "message": f"pod 선택: {label}" + (f" ({note})" if note else "")}
            return {"status": "ok", "message": f"{key} 선택: {value}"}
        if "/" in command[1:] or re.search(r"[가-힣]|\b(?:show|find|search|list)\b", value, re.I):
            return None  # absolute path in a question is a lookup condition
        return {"status": "clarification", "message": "알 수 없는 명령입니다. /help를 입력하세요."}

    def _execute(self, question):
        decision, result = self._prepare(question)
        return result if result is not None else self._execute_cell(decision)

    def _prepare(self, question):
        from .cells import lookup
        # Input selection and analysis approval must also work before Ollama can fit.
        if starts_analysis(question):
            self.state["route"] = "analyze"
            self._decision = RouteDecision("analyze", action="start_analysis")
            return self._decision, None
        if self.offline and (prepared := lookup.plan(question)):
            decision = RouteDecision("query")
            self.state["route"] = decision.route
            self._decision = decision
            self.query_plan = {"mode": "fixed", "explicit": True, "screens": prepared.get("screens", [])}
            if prepared.get("ref"):
                decision.view = "code"
                decision.refs = [prepared["ref"]]
                return resolve(self, decision)
            return decision, lookup.run(self, prepared)
        if not self.offline:
            memo.load_catalog(self)  # once per session; real names for the memo
            self.step("질문 해석과 실행 계획 선택 중 (모델)")
        decision = self.router.route(question, self.state)
        from .resolve import code_candidate_selection
        candidate = code_candidate_selection(self.state, question)
        if candidate is not None:
            # The model heard the reply; a displayed candidate determines the actual unit.
            decision = RouteDecision("query", refs=[candidate] if candidate else [],
                                     ask_back=None if candidate else "직전 함수 후보의 번호나 유일한 PID를 골라 주세요.",
                                     plan={"screens": [{"view": "code"}], "need": "show"})
        self.state["route"] = decision.route
        self._decision = decision
        if decision.scope != "project":
            return resolve(self, decision)
        if decision.confidence < self.service.config.model.confidence_threshold or decision.ask_back:
            result = {"status": "clarification", "message": decision.ask_back or "어떤 대상과 결과를 볼까요?"}
            if candidate == "":
                result["clarification_kind"] = "code_unit"
            elif decision.action == "explain_code":
                result["clarification_kind"] = "code_followup"
            return decision, result
        if decision.route == "report" and not re.search(r"보고서|리포트|\breport\b(?!-api)|pdf|html", question, re.I):
            return decision, {"status": "clarification", "message": "보고서 생성이 필요하면 PDF 또는 HTML 보고서를 요청해 주세요."}
        # Names and #refs are decided here, by code, against real lists.
        return resolve(self, decision)

    def _execute_cell(self, decision):
        from .cells import analyze, query, report, server
        # The query cell grounds the router's proposed reads against resolved targets.
        handler = {"server": server, "analyze": analyze, "report": report, "query": query}[decision.route]
        # The answer node turns every cell result into the analyst-facing text.
        return handler.run(self, decision)

    @staticmethod
    def need_run():
        return {"status": "clarification", "message": "먼저 /use RUN_ID 로 분석 결과를 선택해 주세요. '분석 목록'으로 목록을 볼 수 있습니다."}

    def call(self, name, args):
        self.step(_tool_step(name, args))
        result = self.service.call(name, args)
        if not isinstance(result, dict):
            raise TypeError("Tool response must be an object")
        ids = self._evidence_ids(result)
        for row in self._evidence_rows(result):
            self._sources[row["id"]] = row
        known = {item["id"] for item in self.state["evidence"]}
        for evidence_id in ids:
            if evidence_id not in known:
                self.state["evidence"].append({"id": evidence_id, "tool": name})
        if name == "start_analysis" and result.get("run_id"):
            self._set_run(result["run_id"])
        return result

    @staticmethod
    def _evidence_ids(value):
        found = set()
        if isinstance(value, dict):
            for key, item in value.items():
                if key in ("evidence_id", "id") and isinstance(item, str) and _REFERENCE.fullmatch(item):
                    found.add(item)
                elif key == "evidence_ids" and isinstance(item, list):
                    found.update(x for x in item if isinstance(x, str))
                else:
                    found.update(InvestigationAgent._evidence_ids(item))
        elif isinstance(value, list):
            for item in value:
                found.update(InvestigationAgent._evidence_ids(item))
        return found

    @staticmethod
    def _evidence_rows(value):
        rows = []
        if isinstance(value, dict):
            evidence_id = value.get("id", value.get("evidence_id"))
            if isinstance(evidence_id, str) and _REFERENCE.fullmatch(evidence_id):
                row = {"id": evidence_id, "data": safe_model_data(value.get("data", value))}
                if isinstance(value.get("digest"), dict):
                    row["digest"] = safe_model_data(value["digest"])  # counts of the whole result
                rows.append(row)
            else:
                for item in value.values():
                    rows.extend(InvestigationAgent._evidence_rows(item))
        elif isinstance(value, list):
            for item in value:
                rows.extend(InvestigationAgent._evidence_rows(item))
        return rows

    def validate_explanation(self, text, evidence=None):
        if not isinstance(text, str) or not text.strip():
            return False
        known = {item["id"] for item in self.state["evidence"]}
        refs = set(_REFERENCE.findall(text))
        if not refs or not refs <= known:
            return False
        from mcp_server.report import validate_summary
        rows = self._evidence_rows(evidence) if evidence is not None else [row for evidence_id, row in self._sources.items() if evidence_id in known]
        valid, _ = validate_summary(text, known, rows)
        return valid

    def _answered(self, question, result):
        """Run the answer node once and record which path wrote the text."""
        result = self.answer.assess(result)
        message, source = self.answer.compose(question, result)
        lead = getattr(self.answer, "lead", None)
        if result.get("status") == "clarification" and isinstance(result.get("message"), str):
            # The question the app asked back, without the model's words around it (memo.asked).
            return dict(result, message=message, answer_node=source, asked_back=result["message"])
        return dict(result, message=message, answer_node=source, answer_lead=lead if isinstance(lead, str) else None)

    def _finish(self, question, result, same_turn=False):
        job_status = result.get("status")
        if result.get("status") == "existing_run" and isinstance(result.get("run"), dict):
            result = dict(result, run_id=result["run"].get("run_id"))
            job_status = result["run"].get("status")
        if result.get("run_id") and result.get("status") not in ("error", "denied", "cancelled"):
            self._set_run(result["run_id"])
            if job_status in ("starting", "started", "running"):
                self.active_runs.add(result["run_id"])
        # Commands and the no-LangGraph path reach the answer node here; graph
        # results already passed it and keep their text.
        if not result.get("answer_node"):
            result = self._answered(question, result)
        return self._remember(question, result, same_turn)

    def _set_run(self, run_id):
        if self.state["run_id"] != run_id:
            self.state["focus"] = {}
            self.state["evidence"] = []
            memo.reset_screen(self.state)
            self.state["run_id"] = run_id

    def _remember(self, question, result, same_turn=False):
        from . import code_followup
        code_followup.capture(self, result)
        message = result["message"]
        matched = (self.targets or {}).get("matched")
        if matched and result.get("status") != "clarification" and not result.get("answer_findings"):
            message = "이름 확인: " + ", ".join(matched) + "\n" + message
        # The router's next view of this turn: identity fields only, never
        # tool payloads or model prose (see memo.py).
        memo.note_result(self.state, result)
        from . import subject
        subject.remember(self.state, subject.from_turn(self, result))
        memo.update(self.state, question, self._decision, result, message, result.get("answer_node"),
                    same_turn=same_turn, screens=(self.query_plan or {}).get("screens"))
        self._record_turn(question, result)
        return dict(result, message=message)

    def _record_turn(self, question, result):
        """Keep the question, its answer sentences and cited evidence for the report.

        Only lookups that came back with evidence are kept; commands, questions
        asked back and errors are not part of the investigation record. A failure
        here never fails the question."""
        run_id = self.state.get("run_id")
        if not run_id or result.get("command") or result.get("status") not in ("ok", "limited"):
            return
        ids = sorted(self._evidence_ids(result))
        if not ids:
            return
        save = getattr(getattr(self.service, "audit", None), "save_turn", None)
        if save is None:
            return
        try:
            save(run_id, str(question), result.get("answer_lead") or "", ids)
        except Exception:  # noqa: BLE001 - the record is for the report only
            pass

    def warm_up(self):
        """Load the model and read the fixed prompt prefix before the first question (CLI start)."""
        if self.offline or self.model is None or not hasattr(self.model, "warm"):
            return False
        try:
            if self.react is not None:
                from .react import REACT_SYSTEM
                return self.model.warm(prefix=[{"role": "system", "content": REACT_SYSTEM}])
            return self.model.warm(prefix=Router.prefix())
        except TypeError:  # a client without prefix support
            return self.model.warm()

    def poll_notifications(self):
        """Poll jobs started by this session and emit terminal changes once."""
        notifications = []
        for run_id in tuple(self.active_runs):
            result = self.service.call("get_status", {"run_id": run_id})
            if result.get("status") in ("starting", "started", "running"):
                message = result.get("wait_message")
                if message and self._job_notices.get(run_id) != message:
                    notifications.append({"run_id": run_id, "status": "starting", "message": message})
                elif self._job_notices.get(run_id) and result["status"] == "running":
                    notifications.append({"run_id": run_id, "status": "running",
                                          "message": f"Reading dump inputs · {run_id}"})
                self._job_notices[run_id] = message
                continue
            self._job_notices.pop(run_id, None)
            self.active_runs.discard(run_id)
            from .presentation import status_label
            # 12-01: the notice printed rrudrok's raw "complete".
            done = ("끝났습니다. 이제 이 대화에서 바로 질문하세요." if self.state.get("run_id") == run_id
                    else "끝났습니다. '/use " + run_id + "'로 열 수 있습니다.") \
                if result.get("status") == "complete" else f"{status_label(result.get('status'))}."
            notifications.append({"run_id": run_id, "status": result.get("status"),
                                  "message": f"분석 {run_id}: {done}"})
        return notifications

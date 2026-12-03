"""결과 조회 칸: the model decides what the question needs, code runs it.

The router only says "this is a result question". The tool choice continues
the router's own conversation: same fixed prefix (both manuals, both rule
sets, examples), the memo, the question and the router's answer as the model
wrote it, then one short [도구 고르기] request. The model server has already
read everything but that request, so it only reads a few dozen tokens.

The model answers two things, in this order:
- screens: 1-3 analyzer commands (rrudrok show screens) with optional selectors
- need: show (the chosen screens, as they are, answer the question; also
  several screens or a comparison screen such as diff/between) or
  investigate (follow a target from one screen into another, or combine
  values across screens to judge a reason or a ranking)

Commands come first (11-30): what to look at is the easier choice, and
investigate needs at least two commands to follow or combine. A plan with one
command is shown as it is: "memfd 흔적 있어?" took CodeAct 5 minutes for an
answer one screen gives (11-29 EC2). Code then runs show as fixed screens
(no model writes their text) and investigate as CodeAct, with the screens and
their digests as its starting point. Code never guesses the need from the
question words.
The prompt avoids the word 분석 for this choice: it is everywhere else in the
Korean prompt, and a choice called 분석 drew every answer to it (11-28 EC2).
"""
from __future__ import annotations

from ipaddress import IPv4Address, AddressValueError, ip_address
import json
import re

from mcp_server.rrudrok_cli import GLOBAL_FILTERS, OPTIONS, OPTION_LIMIT

from ..manual import (KIND_WORDS, KINDS, MAX_SCREENS, NEEDS, OPTION_WORDS, POD_SECTIONS, QUERY_VIEWS,
                      RELATED_QUERIES, REMOVED_SCREENS, SELECTORS, VIEW_WORDS, VIEWS)
from ..router import NO_VIEW, ModelError, RouteDecision
from .lookup import comm_prefix, process_selectors

SHOW, INVESTIGATE = NEEDS
_ALL_KINDS = sorted({kind for kinds in KINDS.values() for kind in kinds})
_ALL_OPTIONS = sorted({option for options in OPTIONS.values() for option in options})


def schema() -> dict:
    screen = {"type": "object", "additionalProperties": False, "required": ["view"],
              "properties": {"view": {"type": "string", "enum": list(VIEWS)},
                             "kind": {"type": "string", "enum": _ALL_KINDS},
                             "query": {"type": "string", "minLength": 1, "maxLength": 80},
                             "section": {"type": "string", "enum": list(POD_SECTIONS)},
                             "option": {"type": "array", "maxItems": OPTION_LIMIT,
                                        "items": {"type": "string", "enum": _ALL_OPTIONS}}}}
    # Commands first, then the need: investigate is for two or more commands.
    return {"type": "object", "additionalProperties": False, "required": ["screens", "need"],
            "properties": {"screens": {"type": "array", "minItems": 1, "maxItems": MAX_SCREENS, "items": screen},
                           "need": {"type": "string", "enum": list(NEEDS)}}}


def _screen(item) -> dict:
    """One screen, keeping only the selectors rrudrok accepts for it."""
    if not isinstance(item, dict) or set(item) - {"view", *SELECTORS}:
        raise ValueError("Unexpected screen fields")
    view = item.get("view")
    if view not in VIEWS:
        raise ValueError("Invalid query plan")
    screen = {"view": view}
    kind, query, section = item.get("kind"), item.get("query"), item.get("section")
    if isinstance(kind, str) and kind in KINDS.get(view, ()):
        screen["kind"] = kind
    if (isinstance(query, str) and view in QUERY_VIEWS and 0 < len(query) <= 80
            and not query.startswith("-") and not any(ord(c) < 32 for c in query)):
        screen["query"] = query
    if isinstance(section, str) and view == "pod" and section in POD_SECTIONS:
        screen["section"] = section
    option = item.get("option")
    if isinstance(option, list) and len(option) <= OPTION_LIMIT:
        allowed = OPTIONS.get(view, {})
        chosen = list(dict.fromkeys(o for o in option if isinstance(o, str) and o in allowed))
        if chosen:
            screen["option"] = chosen
    return screen


def parse_plan(raw: str) -> dict:
    """Validate the model's choice; reject a broken plan instead of guessing."""
    value = json.loads(raw)
    if not isinstance(value, dict) or set(value) != {"need", "screens"}:
        raise ValueError("Unexpected plan fields")
    if value["need"] not in NEEDS:
        raise ValueError("Invalid need")
    if not isinstance(value["screens"], list) or not 1 <= len(value["screens"]) <= MAX_SCREENS:
        raise ValueError("Invalid screens")
    screens = []
    for item in value["screens"]:
        screen = _screen(item)
        if screen not in screens:
            screens.append(screen)
    need = value["need"]
    plan = {"need": need, "mode": "codeact" if need == INVESTIGATE else "fixed", "screens": screens}
    if need == INVESTIGATE and len(screens) < 2:
        # One command has nothing to follow or combine: show it as it is.
        plan.update(need=SHOW, mode="fixed", asked=INVESTIGATE)
    return plan


def _word_in(word: str, text: str) -> bool:
    """A Korean word anywhere; an English word only where a word starts
    ("masquerad" in "masquerading", "connect" not in "disconnect")."""
    if word.isascii():
        return re.search(rf"(?<![a-z0-9_]){re.escape(word)}", text) is not None
    return word in text


def _names(text: str, kind: str) -> bool:
    """The question names this kind: one of its words, or its own name as a
    whole word ("http" is not in "httpd"; names of one or two letters only by word)."""
    if kind in {"live", "exited_slab"}:
        selectors = process_selectors(text)
        if selectors is not None:
            return selectors.get("kind") == kind
    if any(_word_in(word, text) for word in KIND_WORDS.get(kind, ())):
        return True
    lifecycle = _LIFECYCLE_IN_COMPOUND.get(kind)
    if lifecycle and lifecycle.search(text):
        return True
    return len(kind) > 2 and re.search(rf"(?<![a-z0-9_]){re.escape(kind.lower())}(?![a-z0-9_])", text) is not None


def _query_named(query: str, text: str) -> bool:
    """The search word came from the question (or a word of it did)."""
    query = query.lower()
    return query in text or any(len(word) >= 3 and word in text for word in query.replace("/", " ").split())


_PORT_PATTERNS = (
    re.compile(r"(?<![a-z0-9_.:/])([0-9]{1,5})\s*(?:번\s*)?(?:포트|ports?\b)"),
    re.compile(r"(?<![a-z0-9_])(?:포트|ports?\b)\s*[:=]?\s*([0-9]{1,5})(?![a-z0-9_.:/])"),
)
_PORT_VIEWS = ("sockets", "conntrack")
_LIFECYCLE_IN_COMPOUND = {
    "live": re.compile(r"(?:실행\s*중인|살아\s*있는)\s+[a-z0-9_.-]{1,64}\s+프로세스"),
    "exited_slab": re.compile(r"(?:종료된|끝난)\s+[a-z0-9_.-]{1,64}\s+프로세스"),
}
_IP_LITERAL = re.compile(r"(?<![a-z0-9_.:])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![a-z0-9_.])")
_NAMESPACE = re.compile(r"(?<![\w./-])([a-z0-9][a-z0-9.-]{0,62})\s+(?:네임스페이스(?:의)?\s+)?파드\s*목록")
_FIND_LITERAL = re.compile(r"(?<![\w./-])([A-Za-z0-9/][A-Za-z0-9_./:%-]{0,79})\s+전체\s*검색")
_GROUP_BY_NODE = re.compile(r"노드\s*(?:별(?:로)?|단위로)|\bby node\b", re.I)
_PATH_LITERAL = re.compile(r"(?<![\w:/.])(?:`(/[^`\r\n]+)`|(/[A-Za-z0-9_~.%+-][A-Za-z0-9_~.%+/?:=&@#-]*))")
_FILE_NAME = re.compile(r"(?<![\w./-])([A-Za-z0-9_][A-Za-z0-9_.-]*\.[A-Za-z][A-Za-z0-9_]{0,15})(?![\w./-])")
_PROCESS_SUBJECT = re.compile(
    r"(?:(?P<state>종료된|끝난|실행\s*중인|살아\s*있는)\s+프로세스\s+중(?:에서)?\s+"
    r"`?(?P<member>[A-Za-z0-9_][A-Za-z0-9_.-]*)`?\s*(?:이|가|은|는)?\s*(?:있|찾|보여|알려)|"
    r"`?(?P<name>[A-Za-z0-9_][A-Za-z0-9_.-]*)`?\s+프로세스\s*(?:가|는|이|은)?\s*(?:있|찾|보여|알려))", re.I)
_AMBIGUOUS = re.compile(r"말고|빼고|제외|아닌|없는\s+쪽|비교|또는|그리고\s+다른")
_INVESTIGATION = re.compile(r"인과|교차|왜|원인|연관성을|어떻게\s+이어|전부\s+추적|그리고|추가로|그다음")
_CACHING_FIELD = re.compile(r"캐시\s*(?:여부|상태|페이지|바이트)")
_SHOW_ROWS = r"(?:보여\s*(?:줘(?:요)?|주세요)|알려\s*(?:줘(?:요)?|주세요))"
_SOCKET_OWNER_REQUEST = re.compile(
    r"\s*(?P<address>\[[0-9a-f:.]+\]|[0-9a-f:.]+)\s*"
    r"(?:(?:에|으로|로)\s*(?:연결된|향한|향하는)|"
    r"(?P<incoming>에서|로부터)\s*(?:들어온|받은|수신한))\s*"
    r"(?:(?P<protocol>tcp|udp)\s+)?소켓(?:들)?(?:\s*목록)?"
    rf"(?:을?\s*(?:{_SHOW_ROWS}|있(?:어(?:요)?|나요))\s*[.?!]\s*|\s*(?:과|이랑|및|,)\s*)"
    r"(?:(?:그|해당)\s+)?(?:소켓의\s+)?소유\s*프로세스"
    r"(?P<pod>\s*(?:와|및|랑|이랑|,)\s*(?:소유\s*)?(?:파드|pod))?"
    rf"\s*(?:를|도)?\s*(?:같이|함께)?\s*{_SHOW_ROWS}\s*[.?!]?\s*",
    re.I,
)


def _paths(question):
    return list(dict.fromkeys(quoted or bare.rstrip("?.!") for quoted, bare in _PATH_LITERAL.findall(question)))


def _bind_request(screens, question, changes):
    """Validate complementary views and literal conditions after the model picked screens."""
    from .query_fixed import explicit_pids
    if _AMBIGUOUS.search(question):
        return screens, False
    chosen = {screen["view"] for screen in screens}
    paths = _paths(question)
    path = paths[0] if len(paths) == 1 else None
    overview = not _INVESTIGATION.search(question)
    file_names = list(dict.fromkeys(_FILE_NAME.findall(question))) if not paths else []
    target = path or (file_names[0] if len(file_names) == 1 else None)
    actions = {verb for verb, pattern in (("read", r"읽[은기었]|\bread\b"), ("write", r"쓴|쓰기|썼|\bwrite\b"))
               if re.search(pattern, question, re.I)}
    if target and len(actions) == 1 and overview and re.search(r"파일\s*흔적|파일\s*기록", question) and chosen & {"files", "activities"}:
        verb = actions.pop()
        rule = {"op": "eq" if path else "basename", "value": target}
        changes.append("파일 흔적과 행위 기록을 같은 검색 대상으로 각각 조회")
        return [{"view": "files", "where": {"path": rule}},
                {"view": "activities", "kind": verb, "where": {"object_label": rule, "verb": {"op": "eq", "value": verb}}}], True

    if path and overview and "sessions" in chosen and re.search(r"\bhttp\b", question, re.I) and re.search(r"요청|세션", question):
        where = {"path_or_uri": path}
        if re.search(r"보낸|보냈|송신|\boutbound\b", question, re.I):
            where["direction"] = ["outbound", "request", "client", "send", "write"]
        changes.append("질문에 명시한 HTTP 요청 경로로 조회")
        return [{"view": "sessions", "kind": "http", "where": where}], True

    pids = explicit_pids(question)
    pid = next(iter(pids)) if len(pids) == 1 else None
    pid_views = [s["view"] for s in screens if "pid" in GLOBAL_FILTERS.get(s["view"], ())]
    if "code" in pid_views and function_name(question) and re.search(r"의사코드|\bcode\b", question, re.I):
        pid_views = ["code"]  # owner of the requested function, not of auxiliary screens
    proc = _PROCESS_SUBJECT.search(question)
    bound = []
    fixed = False
    for original in screens:
        screen = dict(original)
        view = screen["view"]
        if proc and (view == "processes" or view == "pod" and screen.get("section") in (None, "tree")):
            screen = {"view": "processes", "query": comm_prefix(proc["member"] or proc["name"]),
                      **({"kind": screen["kind"]} if screen.get("kind") else {})}
            if proc["state"]:
                screen["kind"] = "exited_slab" if proc["state"] in {"종료된", "끝난"} else "live"
            fixed = len(screens) == 1 and overview
        if pid and (pid_views == [view] or view == "drift" and path and "변조" in question):
            screen["pid"] = pid
        if path and view == "drift" and screen.get("pid"):
            screen.pop("query", None)
            # A syntactic parent directory remains a directory even when not written with a trailing slash.
            exact = re.search(r"정확|특정\s*파일|파일\s*(?:의|자체)", question)
            scope = "eq" if exact else "under"
            screen["where"] = {"path": {"op": scope, "value": path}, "host_pid": screen["pid"]}
            fixed = len(screens) == 1 and overview
        if path and view == "files" and _CACHING_FIELD.search(question):
            screen.pop("query", None)
            if "option" in screen:
                screen["option"] = [key for key in screen["option"] if key != "cached"]
            screen["where"] = {"path": {"op": "eq", "value": path}}
            fixed = len(screens) == 1 and overview
        if view == "pods" and _GROUP_BY_NODE.search(question):
            screen["group_by"] = "node"
        if screen not in bound:
            bound.append(screen)
    if bound != screens:
        changes.append("질문에 명시한 대상과 범위를 조회에 적용")
    return bound, fixed


def _socket_owner_screen(screens, question):
    """Bind a direct, directional socket listing with row-local owner columns."""
    request = _SOCKET_OWNER_REQUEST.fullmatch(question)
    if not request:
        return None
    try:
        address = str(ip_address(request["address"].strip("[]")))
    except ValueError:
        return None
    protocol = request["protocol"].lower() if request["protocol"] else None
    socket = next((screen for screen in screens if screen["view"] == "sockets"), None)
    if socket is None:
        return None
    # Only discard unqualified companion views, or a process query that repeats
    # the socket's peer. Distinct selectors or extra tasks need ordinary planning.
    for screen in screens:
        if screen["view"] == "pods" and screen.keys() == {"view"}:
            continue
        if (screen["view"] == "processes" and screen.keys() <= {"view", "query"}
                and screen.get("query") in (None, address)):
            continue
        if screen is not socket or not screen.keys() <= {"view", "query", "kind"}:
            return None
        if screen.get("query") not in (None, address) or screen.get("kind") not in (None, protocol):
            return None
    endpoint = "src_ip" if request["incoming"] else "dst_ip"
    where = {endpoint: address, "state": {"op": "ne", "value": "LISTEN"}}
    return {"view": "sockets", "where": where, **({"kind": protocol} if protocol else {})}, bool(request["pod"])


def _read_socket_owners(agent, decision, screen, include_pod):
    from . import query_fixed

    filters = {key: value for key, value in screen.items() if key != "view"}
    _record(agent, decision, "fixed", "sockets", filters)
    result = query_fixed.run(agent, decision, infer_pid=False)
    if result.get("status") not in ("ok", "limited"):
        return result
    evidence = result.get("evidence") or {}
    requirements = result.get("query_requirements") or []
    selector = evidence.get("selector") if isinstance(evidence, dict) else None
    if (not isinstance(evidence, dict)
            or evidence.get("run_id") != agent.state["run_id"] or evidence.get("view") != "sockets"
            or not isinstance(selector, dict) or not requirements
            or any(selector.get(key) != value for key, value in requirements[0]["selector"].items())):
        return {"status": "unverified", "answer_state": "mismatch",
                "message": "요청한 run과 주소 조건에 맞는 소켓 근거를 확인하지 못했습니다."}

    data = evidence.get("data")
    rows = data if isinstance(data, list) else []
    total = result.get("matched")
    view_limited = (result.get("complete") is not True or evidence.get("truncated")
                    or not isinstance(data, list) or type(total) is not int or total != len(rows))
    owners_limited = any(not _socket_owners_visible(row, include_pod) for row in rows)
    if not view_limited and not owners_limited:
        return result
    notes = list(result.get("notes") or [])
    if view_limited:
        notes.append("표시된 소켓에서 확인한 소유자만 보여 줍니다. 전체 소유자 목록은 확인하지 못했습니다.")
    if owners_limited:
        notes.append("일부 소켓은 소유 프로세스나 요청한 파드가 메모리 근거에 완전히 표시되지 않습니다.")
    return {**result, "status": "limited", "notes": notes}


def _socket_owners_visible(row, include_pod):
    owners = row.get("owners") if isinstance(row, dict) else None
    # The socket renderer displays up to three owners per row.
    return isinstance(owners, list) and 0 < len(owners) <= 3 and all(
        isinstance(owner, dict)
        and (isinstance(owner.get("comm"), str) and bool(owner["comm"].strip())
             or type(owner.get("host_pid")) is int and owner["host_pid"] > 0)
        and (not include_pod or isinstance(owner.get("pod_name"), str) and bool(owner["pod_name"].strip()))
        for owner in owners
    )


def _ports(text: str) -> set[str]:
    """Require a port label, so a PID, count, or IP component stays out."""
    return {str(int(port)) for pattern in _PORT_PATTERNS for port in pattern.findall(text)
            if 1 <= int(port) <= 65535}


def _ip_literal(text: str) -> str | None:
    found = set()
    for value in _IP_LITERAL.findall(text):
        try:
            found.add(str(IPv4Address(value)))
        except AddressValueError:
            continue
    return next(iter(found)) if len(found) == 1 else None


def _option_named(view: str, option: str, text: str) -> bool:
    return any(_word_in(word, text) for word in OPTION_WORDS.get(view, {}).get(option, ()))


def _specific_view(text: str) -> str | None:
    """Specific requests beat an overlapping generic screen name or kind."""
    named = set()
    if _option_named("sockets", "filters", text) or _option_named("sockets", "timewait", text):
        named.add("sockets")
    if any(_word_in(word, text) for word in VIEW_WORDS["conntrack"]):
        named.add("conntrack")
    if _option_named("namespaces", "host", text):
        named.add("namespaces")
    if _option_named("files", "cached", text):
        named.add("files")
    if any(_word_in(word, text) for word in VIEW_WORDS["open-files"]):
        named.add("open-files")
    if (any(_word_in(word, text) for word in ("토큰", "자격증명", "비밀정보", "credential", "token"))
            and any(_option_named("secrets", key, text) for key in ("cross_pod", "cross_node", "sightings"))):
        named.add("secrets")
    if _option_named("between", "cross_node", text) and any(
            _word_in(word, text) for word in ("통신", "관계", "between")):
        named.add("between")
    if _word_in("객체", text) and any(
            _word_in(word, text) for word in ("소켓", "연결 근거", "커널 자원", "파일 디스크립터")):
        named.add("bindings")
    if _ports(text) and not named and not any(
            _word_in(word, text) for word in ("행위", "요청", "세션", "트래픽 통계")):
        named.add("sockets")
    return next(iter(named)) if len(named) == 1 else None


def _ground_selectors(screen: dict, question: str, text: str, changes: list[str]) -> dict:
    view = screen["view"]
    selectors = process_selectors(question) if view == "processes" else None
    if selectors is not None and (selectors.get("kind") or screen.get("query")):
        for key in ("kind", "query"):
            if screen.get(key) != selectors.get(key):
                changes.append(f"질문에 명시한 프로세스 조건으로 조회({key}={selectors.get(key, '없음')})")
            if key in selectors:
                screen[key] = selectors[key]
            else:
                screen.pop(key, None)
    proposed = screen.get("option", [])
    named = [option for option in OPTIONS.get(view, {}) if _option_named(view, option, text)]
    # Keep an explicit two-option choice in the model's order when the
    # question mentions it. The remaining slots get the deterministic cues.
    chosen = list(dict.fromkeys([*(option for option in proposed if option in named), *named]))[:OPTION_LIMIT]
    if proposed != chosen:
        changes.append(f"질문의 표현으로 옵션 지정({view}: {', '.join(chosen) or '없음'})")
    if chosen:
        screen["option"] = chosen
    else:
        screen.pop("option", None)
    if view in _PORT_VIEWS:
        ports = _ports(text)
        query = screen.get("query", "")
        if query.isascii() and query.isdigit() and query not in ports:
            screen.pop("query")
            changes.append("포트로 지정되지 않은 숫자 조건은 빼고 조회")
        if len(ports) == 1 and not screen.get("query"):
            port = next(iter(ports))
            screen["query"] = port
            changes.append(f"질문의 포트 번호로 조회({port})")
        elif not ports and not screen.get("query") and (address := _ip_literal(text)):
            screen["query"] = address
            changes.append(f"질문의 IP 주소로 조회({address})")
    if not screen.get("query"):
        pattern = {"pods": _NAMESPACE, "find": _FIND_LITERAL}.get(view)
        if pattern is not None and (match := pattern.search(question)):
            screen["query"] = match[1]
            changes.append(f"질문에 명시한 검색어로 조회({view})")
    return screen


# Lists that cannot show a kind of drift or activity: a question that names
# one replaces them. Other screens stay and the named screen is added
# ("bioset으로 위장한 프로세스": processes shows the spoofed name, drift the
# identity_mismatch rows; 12-02 RS01 v13).
_OVERVIEWS = ("summary", "nodes", "pods", "diff", "timeline", "log")

# A function as rrudrok names it: main.main, net/http.(*Server).Serve,
# runtime.gcenable.gowrap1, a C symbol with an underscore, or an address.
_W = "A-Za-z0-9_"
_DOTTED = re.compile(rf"(?<![{_W}./*()])((?:[A-Za-z_][{_W}-]*/)*[A-Za-z_][{_W}]*(?:\.(?:\(\*?[{_W}]+\)|[{_W}]+))+"
                     rf"|0x[0-9a-fA-F]{{4,}})(?![{_W}./*()])")
_SYMBOL = re.compile(rf"(?<![{_W}./])([A-Za-z][{_W}]*_[{_W}]+)(?![{_W}./])")
_NOT_FUNCTION = re.compile(r"\.(?:so(?:\.\d+)*|preload|json|db|txt|log|py|sh|conf|yaml|yml)$", re.I)


def function_name(question: str) -> str | None:
    """The one function name or address in a code question, else None.
    Dotted names and addresses first; a bare C symbol (with _) only when there
    is none, since process names (stratum_miner) look the same."""
    for pattern in (_DOTTED, _SYMBOL):
        names = list(dict.fromkeys(m for m in pattern.findall(question or "") if not _NOT_FUNCTION.search(m)))
        if names:
            return names[0] if len(names) == 1 else None
    return None


# A pod section that already shows what a screen title names (pod-focused questions).
_SECTION_FOR = {"drift": "drift", "sessions": "sessions", "secrets": "secrets", "between": "net", "processes": "tree",
               "activities": "activities", "host-accesses": "host-access", "diff": "diff"}


def ground(plan: dict, question: str) -> dict:
    """Keep the plan to what the question says; note every change.

    Code does not choose the need. It removes a kind or a search word the
    question never said (the memo's last screen leaked memfd_fileless into
    "변조 흔적 전체 보여 줘"), fills in a kind the question names in its own
    words when the model left it out ("httpd로 이름을 바꾼" → identity_mismatch),
    and adds the screen whose title the question names when the model chose
    another ("세션" → sessions, not between). 12-01 RS04 run; screens rrudrok
    27204e2 removed (ATT&CK, chains) go to the nearest one, said on the screen."""
    question = question or ""
    text = question.lower()
    preferred = _specific_view(text)
    changes = []
    screens = []
    for screen in plan["screens"]:
        screen = dict(screen)
        kind = screen.get("kind")
        if kind and not _names(text, kind):
            screen.pop("kind")
            changes.append(f"질문에 없는 종류 조건(kind={kind})은 빼고 조회")
        query = screen.get("query")
        if query and not _query_named(query, text):
            screen.pop("query")
            changes.append(f"질문에 없는 검색어({query})는 빼고 조회")
        if screen["view"] == "code" and "query" not in screen and (name := function_name(question)):
            screen["query"] = name
            changes.append(f"질문의 함수 이름으로 검색어 지정(query={name})")
        if screen["view"] in KINDS and "kind" not in screen:
            named = [k for k in KINDS[screen["view"]] if _names(text, k)]
            if len(named) == 1:
                screen["kind"] = named[0]
                changes.append(f"질문의 표현으로 종류 지정(kind={named[0]})")
        if screen not in screens:
            screens.append(screen)
    # A kind the question names in its own words, when no chosen screen can show
    # it: "httpd로 이름을 바꾼 프로세스" went to the pod list (12-01 EC2, v10 run).
    named_kinds = [(view, kind) for view, kinds in KINDS.items() for kind in kinds if _names(text, kind)]
    if len(named_kinds) == 1 and (preferred is None or preferred == named_kinds[0][0]):
        view, kind = named_kinds[0]
        if not any(s["view"] == view for s in screens):
            new = {"view": view, "kind": kind}
            if len(screens) == 1 and screens[0]["view"] in _OVERVIEWS:
                changes.append(f"질문이 말한 종류를 보여 주는 화면으로 바꿈({screens[0]['view']} → {view}, kind={kind})")
                screens = [new]
            else:
                changes.append(f"질문이 말한 종류의 화면 추가({view}, kind={kind})")
                screens = [*screens[:MAX_SCREENS - 1], new]
    named_views = [preferred] if preferred else [
        view for view, words in VIEW_WORDS.items() if any(_word_in(word, text) for word in words)]
    if len(named_views) == 1:
        wanted = named_views[0]
        covered = any(s["view"] == wanted or (s["view"] == "pod" and wanted in _SECTION_FOR
                                               and s.get("section") == _SECTION_FOR[wanted])
                      for s in screens)
        if not covered:
            new = {"view": wanted}
            if wanted == "code" and (name := function_name(question)):
                new["query"] = name
            named = [k for k in KINDS.get(wanted, ()) if _names(text, k)]
            if len(named) == 1:
                new["kind"] = named[0]
            if len(screens) == 1:
                changes.append(f"질문이 말한 화면으로 바꿈({screens[0]['view']} → {wanted})")
                screens = [new]
            else:
                changes.append(f"질문이 말한 화면 추가({wanted})")
                screens = [new, *screens][:MAX_SCREENS]
    # A screen rrudrok no longer has: the nearest one, said on the screen
    # (also when the model already chose it: the analyst asked for the old one).
    for words, view, why in REMOVED_SCREENS:
        if any(_word_in(word, text) for word in words):
            if not any(s["view"] == view for s in screens):
                screens = [{"view": view}] if len(screens) == 1 else [{"view": view}, *screens][:MAX_SCREENS]
            changes.append(why)
    # A search for what rrudrok keeps under another name, next to the question's own words.
    for view, query, why, words in RELATED_QUERIES:
        new = {"view": view, "query": query}
        if any(word in text for word in words) and new not in screens and len(screens) < MAX_SCREENS:
            screens.append(new)
            changes.append(f"관련 검색어로 한 번 더 조회({view}, query={query}: {why})")
    grounded = dict(plan, screens=[])
    for screen in screens:
        fixed = _ground_selectors(screen, question, text, changes)
        if fixed not in grounded["screens"]:
            grounded["screens"].append(fixed)
    if grounded["need"] == INVESTIGATE and len(grounded["screens"]) < 2:
        grounded.update(need=SHOW, mode="fixed", asked=INVESTIGATE)
    if changes:
        grounded["adjusted"] = changes
    return grounded


def describe(screen: dict) -> str:
    """drift(kind=memfd_fileless): one screen as plain text for prompts and logs."""
    extra = ", ".join(f"{key}={screen[key]}" for key in SELECTORS if screen.get(key))
    return screen["view"] + (f"({extra})" if extra else "")


def request(state: dict, matched=None, *, scope=None) -> str:
    """The short follow-up turn: only what changed after the router answered."""
    from ..memo import clean
    if scope is None:
        scope = state.get("focus") or {}
    focus = scope.get("pod_label") or scope.get("pod")
    lines = ["[도구 고르기] 바로 위 질문에 쓸 화면을 도구 고르기 규칙에 따라 고른다. screens와 need만 쓴다.",
             "[현재 선택] run={} pod={}".format(clean(state.get("run_id"), 40) if state.get("run_id") else "없음",
                                            clean(focus, 60) if focus else "없음")]
    if matched:
        lines.append("[이름 확인] " + ", ".join(clean(m, 80) for m in list(matched)[:3]))
    return "\n".join(lines)


def pick(model, base_messages: list[dict], request_text: str) -> dict:
    """One model call that continues the router conversation."""
    messages = [*base_messages, {"role": "user", "content": request_text}]
    return parse_plan(model.chat(messages, schema()))


def _base_messages(agent) -> list[dict]:
    router = agent.router
    question = agent.state["question"]
    turn = getattr(router, "last_turn", None)
    if isinstance(turn, dict) and turn.get("question") == question:
        return turn["messages"]
    # No router answer for this question (tests, direct calls): same prefix,
    # memo and question; only the router's answer is missing.
    return router.messages(question, agent.state)


def _record(agent, decision, mode, view, filters):
    """The cell's choice on this turn's decision and on the one the memo reads.

    With LangGraph the cell gets a copy of the router decision."""
    targets = [decision]
    remembered = getattr(agent, "_decision", None)
    if remembered is not None and remembered is not decision:
        targets.append(remembered)
    for target in targets:
        target.mode, target.view, target.filters = mode, view, dict(filters)


def run(agent, decision):
    from . import analyze, lookup, query_codeact, query_fixed
    if not agent.state["run_id"]:
        return agent.need_run()
    question = agent.state.get("question", "")
    if decision.action == "explain_code":
        from .. import code_followup
        target = dict((getattr(agent, "targets", None) or {}).get("code_unit") or {})
        if decision.refs and not target:
            return {"status": "clarification", "message": "가리킨 항목에 함수 의사코드가 없습니다. 설명할 함수를 선택해 주세요."}
        pids = query_fixed.explicit_pids(question)
        if len(pids) > 1 or pids and target.get("pid") is not None and target["pid"] not in pids:
            return {"status": "clarification", "message": "설명할 함수의 PID를 하나 지정해 주세요."}
        if pids:
            target["pid"] = next(iter(pids))
        if name := function_name(question):
            target["name"] = name
        return code_followup.answer_routed(agent, question, target=target)
    # Already decided (offline keyword router, explicit callers, tests).
    if decision.mode == "codeact":
        return query_codeact.run(agent, decision)
    if decision.view in VIEWS:
        return query_fixed.run(agent, decision)
    if agent.offline:
        return {"status": "clarification",
                "message": "어떤 결과를 볼까요? 요약, 파드 목록, 변조 흔적, 통신, 세션, 타임라인 중에서 알려 주세요."}
    matched = (getattr(agent, "targets", None) or {}).get("matched")
    step = getattr(agent, "step", None)
    if callable(step):
        step("분석기 명령 고르는 중 (모델)")
    from ..resolve import pod_scope
    _, scope = pod_scope(agent)
    try:
        plan = ground(pick(agent.model, _base_messages(agent), request(agent.state, matched, scope=scope)),
                      question)
        changes = plan.get("adjusted", [])
        plan["screens"], grounded_read = _bind_request(plan["screens"], question, changes)
        if changes:
            plan["adjusted"] = changes
        if grounded_read:
            plan.update(need=SHOW, mode="fixed", grounded_read=True)
    except ModelError:
        raise  # the model is unavailable; CodeAct would fail the same way
    except (ValueError, TypeError, KeyError):
        plan = {"need": INVESTIGATE, "mode": "codeact", "screens": [], "invalid": True}
    agent.query_plan = plan
    screens = plan["screens"]
    if screens:
        chosen = {screen["view"] for screen in screens}
        pids = query_fixed.explicit_pids(question)
        pid_bound = any("pid" in GLOBAL_FILTERS.get(view, ()) for view in chosen)
        if pids and pid_bound and (len(pids) > 1 or re.search(r"말고|빼고|제외", question)):
            return {"status": "clarification", "message": "어떤 PID를 조회할지 하나 지정해 주세요."}
        if chosen <= {"summary", "nodes", "pods", "coverage", "diagnostics", "inputs"} and re.search(
                r"수집\s*범위|커버리지|coverage|빠진\s*(?:노드|파드)|메모리를\s*어디까지", question, re.I):
            _record(agent, decision, "fixed", "summary", {})
            return analyze.read_coverage(agent)
        endpoint = lookup.contextual_endpoint(agent, question, screens=screens)
        if endpoint is not None:
            _record(agent, decision, "fixed", screens[0]["view"], {})
            return endpoint
        if direct := _socket_owner_screen(screens, question):
            screen, include_pod = direct
            plan.update(need=SHOW, mode="fixed", grounded_read=True, screens=[screen])
            return _read_socket_owners(agent, decision, screen, include_pod)
    if plan["mode"] == "codeact":
        _record(agent, decision, "codeact", NO_VIEW, {})
        # The planned screens first: their digests are CodeAct's starting point.
        seed = []
        for screen in plan["screens"]:
            screen_decision = RouteDecision("query", view=screen["view"],
                                            filters={key: screen[key] for key in query_fixed.FIXED_SELECTORS if screen.get(key)})
            result = query_fixed.run(agent, screen_decision, infer_pid=False)
            if result.get("status") == "ok" and isinstance(result.get("evidence"), dict):
                seed.append(result)
        return query_codeact.run(agent, decision, seed=seed)
    first = screens[0]
    _record(agent, decision, "fixed", first["view"], {key: first[key] for key in query_fixed.FIXED_SELECTORS if first.get(key)})
    result = query_fixed.run(agent, decision, infer_pid=False) if len(screens) == 1 else query_fixed.run_screens(agent, screens)
    if plan.get("adjusted") and result.get("status") == "ok":
        result = dict(result, adjusted=plan["adjusted"])
    return result

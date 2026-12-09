"""Validate the router's read plan and pass observations to the answer stage."""
from __future__ import annotations

from ipaddress import IPv4Address, AddressValueError
import json
import re

from mcp_server.rrudrok_cli import (COMMANDS, EXEC_LAYERS, GLOBAL_FILTERS, INTERNAL_OPTIONS, IP_SCOPES, OPTIONS, OPTION_LIMIT,
                                   TYPED_QUERY_FILTERS, VALUE_MATCHES, option_arguments)

from ..manual import (CONTAINER_DRIFT_KINDS, KIND_WORDS, KINDS, MAX_SCREENS, NEEDS, OLD_VERBS, OPTION_STEMS, OPTION_WORDS,
                      POD_SECTIONS, QUERY_VIEWS, RELATED_QUERIES, REMOVED_SCREENS, SELECTORS, VIEW_WORDS,
                      VIEWS)
from ..router import NO_VIEW, RouteDecision
from .. import network_scope, query_context
from .lookup import comm_prefix, process_selectors

SHOW, INVESTIGATE = NEEDS
EXPLAIN = "explain"
_UNIFIED_NEEDS = (SHOW, EXPLAIN, INVESTIGATE)
_CHECKED_INTENTS = ("provenance", "process_purpose", "incident_assessment", "indicator_inventory")
_SUBJECT_INTENTS = ("provenance", "process_purpose", "process_memory")
_READ_INTENTS = ("network_delivery", "deleted_files", "process_memory", "indicator_status", *_CHECKED_INTENTS)
# Intents whose reads the app chooses itself: the plan may name no screen.
_APP_READ_INTENTS = (*_SUBJECT_INTENTS, "incident_assessment", "network_delivery", "deleted_files",
                     "indicator_inventory", "indicator_status")
NO_INTENT = "none"
# Where the process a question is about comes from (plan.target, 12-08): named in
# the question (pid and/or name), the memo's current subject, the #refs, or none.
TARGET_FROM = ("question", "current", "refs", "none")
# What the question asks of the rows: whether any exist, how many, or the rows
# themselves. The model says it; the answer's first line is written from it.
ASKS = ("exists", "count", "list")
_PROCESS_NAME = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")
_NAMESPACE_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_EXCLUSION = re.compile(r"제외|빼|뺀|말고|생략|건너뛰|걸러|거르|\b(?:exclu|except|omit|skip|without)")
_COMPARE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,95}$")
_ALL_KINDS = sorted({kind for kinds in KINDS.values() for kind in kinds})
_ALL_OPTIONS = sorted({option for options in OPTIONS.values() for option in options} - INTERNAL_OPTIONS)
_IP_SCOPE_FIELD = {"indicators": "scope", "conntrack": "destination_scope"}
_BOUNDARIES = ("cluster_boundary", "external_unspecified")
_K8S_SCOPE_KINDS = ("node", "namespace", "pod")
_K8S_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}")


class IncompleteQueryPlan(ValueError):
    """The model left out a read or selected an unsupported roster option."""


def _typed_screen(screen):
    return ("k8s_scope" in screen or screen.get("group_by") == "namespace"
            or any(key in screen for key in TYPED_QUERY_FILTERS))


def schema(*, combined=True, has_code=True, recover=False) -> dict:
    """The plan the model writes. With combined (the router's plan) the target
    comes first: which process, then which screens, then the need."""
    screen = {"type": "object", "additionalProperties": False, "required": ["view"],
              "properties": {"view": {"type": "string", "enum": list(VIEWS)},
                             "inherit": {"anyOf": [query_context.INHERIT_SCHEMA, {"type": "null"}]},
                             "kind": {"type": "string", "enum": _ALL_KINDS},
                             "query": {"type": "string", "minLength": 1, "maxLength": 80},
                             "value_match": {"type": "string", "enum": list(VALUE_MATCHES)},
                             "section": {"type": "string", "enum": list(POD_SECTIONS)},
                             "option": {"type": "array", "maxItems": OPTION_LIMIT,
                                        "items": {"type": "string", "enum": _ALL_OPTIONS}},
                             "comm": {"type": "string", "minLength": 1, "maxLength": 64},
                             "exclude_namespace": {"type": "array", "items": {"type": "string", "minLength": 1,
                                                                              "maxLength": 63}}}}
    # Make the model choose the endpoint scope even when it means all addresses.
    # Otherwise an omitted field is indistinguishable from an unscoped request.
    scoped_screens = []
    for view, field in _IP_SCOPE_FIELD.items():
        base = {**screen["properties"], "view": {"const": view}}
        if view == "conntrack":
            base.pop("value_match")
        non_address_choices = ["all", *(_BOUNDARIES if view == "conntrack" else ())]
        scoped_screens.append({**screen, "required": ["view", "inherit", field], "properties": {
            **base, field: {"type": "string", "enum": non_address_choices},
        }})
        scoped_screens.append({**screen, "required": ["view", "inherit", field, "scope_text"], "properties": {
            **base, field: {"type": "string", "enum": list(IP_SCOPES)},
            "scope_text": {"type": "string", "minLength": 1, "maxLength": 80},
        }})
    scope = {"type": "object", "required": ["kind", "value"], "additionalProperties": False,
             "properties": {"kind": {"enum": list(_K8S_SCOPE_KINDS)},
                            "value": {"type": "string", "minLength": 1, "maxLength": 317}}}
    unscoped = {key: spec for key, spec in screen["properties"].items() if key != "value_match"}
    for view in ("pods", "pod"):
        selectors = {**unscoped, "view": {"const": view}, "k8s_scope": scope}
        selectors.pop("option")
        required = ["view"]
        if view == "pods":
            selectors["group_by"] = {"enum": ["node", "namespace", "none"]}
            selectors["query"] = {**selectors["query"], "pattern": f"^{_NAMESPACE_NAME.pattern}$"}
            if recover:
                required.append("group_by")
        else:
            selectors["k8s_scope"] = {**scope, "properties": {**scope["properties"], "kind": {"const": "pod"}}}
        scoped_screens.append({**screen, "required": required, "properties": selectors})
    scoped_screens.append({**screen, "properties": {**unscoped, "view": {"const": "processes"},
                                                    "exec_layer": {"type": "string", "enum": list(EXEC_LAYERS)}}})
    unscoped_views = [view for view in VIEWS if view not in (*_IP_SCOPE_FIELD, "pods", "pod", "processes")]
    scoped_screens.append({**screen, "properties": {**unscoped, "view": {"enum": unscoped_views}}})
    screen = {"oneOf": scoped_screens}
    properties = {}
    if combined:
        properties["target"] = {"type": "object", "additionalProperties": False, "required": ["from"],
                                "properties": {"from": {"type": "string", "enum": list(TARGET_FROM)},
                                               "pid": {"type": "integer", "minimum": 1, "maximum": 2147483647},
                                               "name": {"type": "string", "minLength": 1, "maxLength": 64}}}
    properties["screens"] = {"type": "array", "minItems": 0 if combined else 1, "maxItems": MAX_SCREENS, "items": screen}
    properties["need"] = {"type": "string", "enum": list(_UNIFIED_NEEDS if combined else NEEDS)}
    if combined:
        properties["intent"] = {"type": "string", "enum": [*_READ_INTENTS, NO_INTENT]}
        properties["ask"] = {"type": "string", "enum": list(ASKS)}
        properties["compare"] = {"type": "string", "minLength": 1, "maxLength": 96}
        properties["memory_output"] = {"type": "string", "enum": ["count", "preview"]}
        if has_code:
            from ..code_followup import CODE_FACETS, CODE_REQUEST_KINDS
            properties["code_request"] = {"type": "object", "additionalProperties": False, "required": ["kind"],
                                          "properties": {
                                              "kind": {"type": "string", "enum": list(CODE_REQUEST_KINDS)},
                                              "line": {"type": "integer", "minimum": 1, "maximum": 99999},
                                              "facets": {"type": "array", "maxItems": len(CODE_FACETS),
                                                         "items": {"type": "string", "enum": list(CODE_FACETS)}}}}
    required = ["target", "screens", "need"] if combined else ["screens", "need"]
    if combined and recover:
        required.append("intent")
    ordinary = {"type": "object", "additionalProperties": False, "required": required, "properties": properties}
    if not combined:
        return ordinary
    refinement = {"type": "object", "additionalProperties": False, "required": ["refine"],
                  "properties": {"refine": query_context.REFINEMENT_SCHEMA}}
    return {"oneOf": [ordinary, refinement]}


def _screen(item) -> dict:
    """One screen, keeping only the selectors rrudrok accepts for it."""
    if not isinstance(item, dict) or set(item) - {
        "view", "process", "scope_text", "inherit", "k8s_scope", "group_by", *SELECTORS,
    }:
        raise ValueError("Unexpected screen fields")
    view = item.get("view")
    if view not in VIEWS:
        raise ValueError("Invalid query plan")
    screen = {"view": view}
    kind, query, section = item.get("kind"), item.get("query"), item.get("section")
    if view == "activities" and kind in OLD_VERBS:
        kind = OLD_VERBS[kind]  # a 27204e2 verb: the KAIROS verb for the same act, or none
    if isinstance(kind, str) and kind in KINDS.get(view, ()):
        screen["kind"] = kind
    if (isinstance(query, str) and view in QUERY_VIEWS and 0 < len(query) <= 80
            and not query.startswith("-") and not any(ord(c) < 32 for c in query)
            and (view != "pods" or _NAMESPACE_NAME.fullmatch(query))):
        screen["query"] = query
    if isinstance(section, str) and view == "pod" and section in POD_SECTIONS:
        screen["section"] = section
    comm = item.get("comm")
    if "comm" in COMMANDS[view] and isinstance(comm, str) and _PROCESS_NAME.fullmatch(comm):
        screen["comm"] = comm
    namespaces = item.get("exclude_namespace")
    if "exclude_namespace" in COMMANDS[view] and isinstance(namespaces, list):
        names = [ns for ns in namespaces if isinstance(ns, str) and _NAMESPACE_NAME.fullmatch(ns)]
        if names:
            screen["exclude_namespace"] = list(dict.fromkeys(names))
    process = item.get("process")
    if isinstance(process, str) and _PROCESS_NAME.fullmatch(process) and "pid" in GLOBAL_FILTERS.get(view, ()):
        # The process the question is about; code resolves it to one PID and node.
        screen["process_comm"] = process
    option = item.get("option")
    if view in ("pods", "pod") and option:
        raise IncompleteQueryPlan("Pod grouping is a separate selector")
    if isinstance(option, list) and len(option) <= OPTION_LIMIT:
        allowed = OPTIONS.get(view, {})
        chosen = list(dict.fromkeys(o for o in option if isinstance(o, str) and o in allowed and o not in INTERNAL_OPTIONS))
        if chosen:
            screen["option"] = chosen
    typed_filters = {key: item[key] for key in TYPED_QUERY_FILTERS if key in item}
    if any(not isinstance(value, str) for value in typed_filters.values()):
        raise ValueError("Invalid typed query filter")
    scope_field = _IP_SCOPE_FIELD.get(view)
    if typed_filters.get(scope_field) == "all":
        typed_filters.pop(scope_field)
    if view == "conntrack" and typed_filters.get("destination_scope") in _BOUNDARIES:
        screen["network_scope"] = typed_filters.pop("destination_scope")
    elif view == "conntrack" and typed_filters.get("destination_scope") == "public":
        screen["network_scope"] = "public_destination"
    if "value_match" in typed_filters and "query" not in screen and item.get("inherit") is None:
        raise ValueError("A value match requires a query")
    option_arguments(view, screen.get("option"), **typed_filters)
    screen.update(typed_filters)
    if item.get("inherit") is not None:
        screen["inherit"] = query_context.parse_inheritance(item["inherit"])
    if "scope_text" in item:
        quote = item["scope_text"]
        if view not in _IP_SCOPE_FIELD or not isinstance(quote, str) or not 1 <= len(quote) <= 80:
            raise ValueError("Invalid address scope phrase")
        screen["scope_text"] = quote
    if "group_by" in item:
        if view != "pods" or item["group_by"] not in ("node", "namespace", "none"):
            raise ValueError("Invalid Pod grouping")
        if item["group_by"] != "none":
            screen["group_by"] = item["group_by"]
    if "k8s_scope" in item:
        scope = item["k8s_scope"]
        if (view not in ("pods", "pod") or not isinstance(scope, dict) or scope.keys() != {"kind", "value"}
                or scope["kind"] not in _K8S_SCOPE_KINDS or not isinstance(scope["value"], str)):
            raise ValueError("Invalid Kubernetes scope")
        kind, value = scope["kind"], scope["value"]
        if kind == "pod":
            parts = value.split("/")
            valid = (len(parts) == 1 and _K8S_NAME.fullmatch(value)
                     or len(parts) == 2 and _NAMESPACE_NAME.fullmatch(parts[0]) and _K8S_NAME.fullmatch(parts[1]))
        elif kind == "namespace":
            valid = view == "pods" and _NAMESPACE_NAME.fullmatch(value)
        else:
            valid = view == "pods" and _K8S_NAME.fullmatch(value)
        if not valid or "query" in screen:
            raise ValueError("Invalid or conflicting Kubernetes name")
        screen["k8s_scope"] = scope
    return screen


def _parse_target(value) -> dict | None:
    """plan.target: the process the model says the question is about, or None."""
    if not isinstance(value, dict) or value.keys() - {"from", "pid", "name"} or value.get("from") not in TARGET_FROM:
        raise ValueError("Invalid target")
    if "pid" in value and (type(value["pid"]) is not int or not 1 <= value["pid"] <= 2147483647):
        raise ValueError("Invalid target PID")
    if "name" in value and (not isinstance(value["name"], str) or not _PROCESS_NAME.fullmatch(value["name"])):
        raise ValueError("Invalid target name")
    source = value["from"]
    if source == "question":
        named = {key: value[key] for key in ("pid", "name") if key in value}
        return {"from": source, **named} if named else None
    return {"from": source} if source != "none" else None


def _parse_plan(value, *, combined) -> dict:
    if isinstance(value, dict) and "refine" in value:
        if not combined or set(value) != {"refine"}:
            raise ValueError("A refinement cannot include a new lookup")
        item = query_context.parse_refinement(value["refine"])
        return {"need": SHOW, "mode": "fixed", "screens": [{"refine": item}]}
    required = {"need", "screens"}
    # basis, process_pid and process_name are the fields target replaced (12-08);
    # stored plans and tests still use them, so they are read as the same target.
    allowed = required | ({"target", "intent", "ask", "compare", "code_request", "basis", "process_pid", "process_name",
                           "memory_output", "network_scope"} if combined else set())
    if not isinstance(value, dict) or not required <= value.keys() <= allowed:
        raise ValueError("Unexpected plan fields")
    if value["need"] not in (_UNIFIED_NEEDS if combined else NEEDS):
        raise ValueError("Invalid need")
    if "intent" in value and value["intent"] not in (*_READ_INTENTS, NO_INTENT):
        raise ValueError("Invalid read intent")
    intent = value.get("intent") if value.get("intent") != NO_INTENT else None
    minimum = 0 if intent in _APP_READ_INTENTS or value.get("network_scope") in (
        "external_unspecified", "cluster_boundary"
    ) else 1
    if minimum and value["screens"] == []:
        raise IncompleteQueryPlan("A read needs a screen or an app-owned intent")
    if not isinstance(value["screens"], list) or not minimum <= len(value["screens"]) <= MAX_SCREENS:
        raise ValueError("Invalid screens")
    screens = []
    scope_choices = set()
    if "network_scope" in value:
        if value["network_scope"] not in network_scope.NETWORK_SCOPE_CHOICES:
            raise ValueError("Invalid network scope intent")
        scope_choices.add(value["network_scope"])
    for item in value["screens"]:
        screen = _screen(item)
        if scope := screen.pop("network_scope", None):
            scope_choices.add(scope)
        if screen not in screens:
            screens.append(screen)
    if intent in ("indicator_inventory", "indicator_status"):
        if any(screen["view"] != "indicators" for screen in screens) or (
                intent == "indicator_status" and len(screens) > 1):
            raise ValueError("Indicator inventory needs indicator screens")
        if not screens and intent == "indicator_inventory":
            screens = [{"view": "indicators"}]
    if screens and all(screen["view"] in ("pods", "pod") for screen in screens):
        # Pod rosters and dossiers use Kubernetes scope. No process selector
        # participates in that lookup, even if the model filled the field.
        value = {key: item for key, item in value.items() if key not in ("target", "process_name", "process_pid")}
    need = value["need"]
    mode = "fixed" if need == SHOW else "evidence" if combined else "codeact"
    plan = {"need": need, "mode": mode, "screens": screens}
    if intent:
        plan["intent"] = intent
    if scope_choices:
        if len(scope_choices) != 1 or not scope_choices.issubset(network_scope.NETWORK_SCOPE_CHOICES):
            raise ValueError("Invalid network scope intent")
        plan["network_scope"] = next(iter(scope_choices))
    target = _parse_target(value["target"]) if "target" in value else None
    if "basis" in value and value["basis"] not in ("previous", "current"):
        raise ValueError("Invalid subject basis")
    if "process_pid" in value and (type(value["process_pid"]) is not int or not 1 <= value["process_pid"] <= 2147483647):
        raise ValueError("Invalid process PID")
    if "process_name" in value and (not isinstance(value["process_name"], str)
                                    or not _PROCESS_NAME.fullmatch(value["process_name"])):
        raise ValueError("Invalid process name")
    if target is None and ("process_pid" in value or "process_name" in value):
        target = {"from": "question", **{key: value[f"process_{key}"] for key in ("pid", "name")
                                         if f"process_{key}" in value}}
    elif target is None and value.get("basis") == "previous" and intent in ("process_purpose", "process_memory"):
        target = {"from": "current"}
    if target:
        plan["target"] = target
        if intent == "indicator_status" and not screens:
            plan["screens"] = [{"view": "indicators"}]
    if intent in _SUBJECT_INTENTS:
        # The checked reads (grounded.py, lookup.py) take the subject as these fields.
        if target and target["from"] == "question":
            plan.update({f"process_{key}": target[key] for key in ("pid", "name") if key in target})
        if intent == "provenance" or (target and target["from"] in ("current", "refs")):
            plan["basis"] = value.get("basis", "previous") if intent == "provenance" else "previous"
        elif value.get("basis") == "current":
            plan["basis"] = "current"
    if "memory_output" in value:
        if intent != "process_memory" or value["memory_output"] not in ("count", "preview"):
            raise ValueError("Invalid memory output")
        plan["memory_output"] = value["memory_output"]
    if "ask" in value:
        if value["ask"] not in ASKS:
            raise ValueError("Invalid ask")
        plan["ask"] = value["ask"]
    if "compare" in value:
        if intent in (*_CHECKED_INTENTS, "process_memory", "indicator_status"):
            raise ValueError("Scoped read intent cannot compare runs")
        if not isinstance(value["compare"], str) or not _COMPARE_NAME.fullmatch(value["compare"]):
            raise ValueError("Invalid comparison run")
        plan["compare"] = value["compare"]
    if "code_request" in value:
        if intent or [s["view"] for s in screens] != ["code"] or need not in (SHOW, EXPLAIN) or "compare" in value:
            raise ValueError("Code follow-up must select one code screen")
        plan["code_request"] = _parse_code_request(value["code_request"])
        if target and "pid" in target:
            plan["code_request"].setdefault("pid", target["pid"])
    if not combined and need == INVESTIGATE and len(screens) < 2:
        # One command has nothing to follow or combine: show it as it is.
        plan.update(need=SHOW, mode="fixed", asked=INVESTIGATE)
    return plan


def _parse_code_request(value) -> dict:
    from ..code_followup import CODE_FACETS, CODE_REQUEST_KINDS

    if (not isinstance(value, dict) or value.get("kind") not in CODE_REQUEST_KINDS
            or value.keys() - {"kind", "line", "pid", "facets"}):
        raise ValueError("Invalid code request")
    for field, maximum in (("line", 99999), ("pid", 2147483647)):
        if field in value and (type(value[field]) is not int or not 1 <= value[field] <= maximum):
            raise ValueError("Invalid code selector")
    facets = value.get("facets", [])
    if (not isinstance(facets, list) or len(facets) > len(CODE_FACETS)
            or any(not isinstance(field, str) or field not in CODE_FACETS for field in facets)):
        raise ValueError("Invalid code facets")
    kind = value["kind"]
    if ((kind == "purpose" and ("line" in value or facets)) or
            (kind == "excerpt" and ("line" not in value or facets))):
        raise ValueError("Invalid selection for the code request")
    return {**value, "facets": list(dict.fromkeys(facets))}


def parse_plan(raw: str, *, combined=False) -> dict:
    """Validate the model's choice before passing any selector to the service."""
    return _parse_plan(json.loads(raw), combined=combined)


def _word_in(word: str, text: str) -> bool:
    """A Korean word anywhere; an English word only where a word starts
    ("masquerad" in "masquerading", "connect" not in "disconnect")."""
    if word.isascii():
        return re.search(rf"(?<![a-z0-9_]){re.escape(word)}", text) is not None
    return word in text


def _names(text: str, kind: str) -> bool:
    """The question names this kind: one of its words, or its own name as a
    whole word ("http" is not in "httpd"; names of one or two letters only by word)."""
    if kind in CONTAINER_DRIFT_KINDS:
        # A path search (e.g. /dev/shm) can include several kinds, even on older DBs.
        text = _PATH_LITERAL.sub(" ", text)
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


def _literal_name(name: str, text: str) -> bool:
    return re.search(rf"(?<![a-z0-9_.-]){re.escape(name.lower())}(?![a-z0-9_.-])", text) is not None


_PORT_PATTERNS = (
    re.compile(r"(?<![a-z0-9_.:/])([0-9]{1,5})\s*(?:번\s*)?(?:포트|ports?\b)"),
    re.compile(r"(?<![a-z0-9_])(?:포트|ports?\b)\s*(?:번호\s*)?[:=(]?\s*([0-9]{1,5})(?![a-z0-9_.:/])"),
)
_PORT_VIEWS = ("sockets", "conntrack")
# Literal values from the question that fill an empty search word.
_IP_QUERY_VIEWS = ("sessions", "activities", "between", "indicators")
_PATH_QUERY_VIEWS = ("drift", "files", "open-files", "vmas")
_PATH_LITERAL = re.compile(r"(?<![\w:/.])(/[A-Za-z0-9_~.%+-][A-Za-z0-9_~.%+/-]*)")
_FILE_LITERAL = re.compile(r"(?<![\w./-])([A-Za-z0-9_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*\.(?:json|ya?ml|conf|cfg|ini|"
                           r"toml|txt|log|sh|py|so|db|sqlite|pem|key|crt|env|state|tar|gz|zip|bin|preload))(?![\w./-])", re.I)
_LIFECYCLE_IN_COMPOUND = {
    "live": re.compile(r"(?:실행\s*중인|살아\s*있는)\s+[a-z0-9_.-]{1,64}\s+프로세스"),
    "exited_slab": re.compile(r"(?:종료된|끝난)\s+[a-z0-9_.-]{1,64}\s+프로세스"),
}
_IP_LITERAL = re.compile(r"(?<![a-z0-9_.:])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![a-z0-9_.])")
# Older plans without a typed roster scope retain their namespace shorthand.
_NAMESPACE = re.compile(r"(?<![\w./-])([a-z0-9][a-z0-9.-]{0,62})\s+(?:네임스페이스(?:의)?\s+)?파드\s*목록")
_FIND_LITERAL = re.compile(r"(?<![\w./-])([A-Za-z0-9/][A-Za-z0-9_./:%-]{0,79})\s+전체\s*검색")
_GROUP_BY_NODE = re.compile(r"노드\s*(?:별(?:로)?|단위로)|\bby node\b", re.I)
_AMBIGUOUS = re.compile(r"말고|빼고|제외|아닌|없는\s+쪽|비교|또는|그리고\s+다른")


def _bind_request(screens, question, changes):
    """Apply the grouping the question asks for ("노드별") to a pod list.

    The process a question is about comes from the model (plan.target) and is
    checked against the run's rows (agent/subject.py), not read from the
    question's wording (12-08: "pid 6189" and "PID 6189" took different paths)."""
    bound = []
    for original in screens:
        screen = dict(original)
        if screen["view"] == "pods" and "group_by" not in screen and _GROUP_BY_NODE.search(question):
            screen["group_by"] = "node"
        if screen not in bound:
            bound.append(screen)
    if bound != screens:
        changes.append("질문에 명시한 범위를 조회에 적용")
    return bound, False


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


_ADDRESS_LIKE = re.compile(r"^[0-9a-f:.\[\]/]+$", re.I)


def _process_in_query(view: str, query) -> bool:
    """A search word that cannot be what this screen searches, but reads as a process name."""
    if not isinstance(query, str) or not _PROCESS_NAME.fullmatch(query):
        return False
    if view in _PORT_VIEWS:
        return not (query.isdigit() or (_ADDRESS_LIKE.fullmatch(query) and any(c in query for c in ".:")))
    if view in ("open-files", "vmas"):
        return "/" not in query and "." not in query
    return view == "bindings" and ":" not in query


def _option_supported(view: str, option: str, text: str) -> bool:
    return any(_word_in(word, text) for word in OPTION_STEMS.get(view, {}).get(option, ()))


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


def _ground_selectors(screen: dict, question: str, text: str, changes: list[str], pid=None) -> dict:
    """Fill what the model left out; never replace what it chose."""
    view = screen["view"]
    if view == "processes":
        # A plain process request ("종료된 curl 프로세스 있어?") parses exactly with
        # the process grammar; then its state and name are the conditions (the
        # model once put "종료된" into comm). Anything else stays the model's.
        selectors = process_selectors(question)
        if selectors is not None and (selectors.get("kind") or screen.get("query")):
            for key in ("kind", "query"):
                if screen.get(key) != selectors.get(key):
                    changes.append(f"질문에 명시한 프로세스 조건으로 조회({key}={selectors.get(key, '없음')})")
                if key in selectors:
                    screen[key] = selectors[key]
                else:
                    screen.pop(key, None)
        elif selectors and not screen.get("query") and selectors.get("query"):
            screen["query"] = selectors["query"]
            changes.append(f"질문에 명시한 프로세스 조건으로 조회(query={selectors['query']})")
        if isinstance(screen.get("query"), str):
            # rrudrok matches comm, which the kernel cuts at 15 bytes.
            screen["query"] = comm_prefix(screen["query"])
    proposed = screen.get("option", [])
    named = [option for option in OPTIONS.get(view, {}) if _option_named(view, option, text)]
    chosen = list(dict.fromkeys([*proposed, *named]))[:OPTION_LIMIT]
    if chosen != proposed:
        changes.append(f"질문의 표현으로 옵션 지정({view}: {', '.join(chosen)})")
    if chosen:
        screen["option"] = chosen
    else:
        screen.pop("option", None)
    if view in _PORT_VIEWS:
        ports = _ports(text)
        query = screen.get("query", "")
        if query.isascii() and query.isdigit() and (query == str(pid) or query not in text):
            screen.pop("query")
            changes.append("포트로 지정되지 않은 숫자 조건은 빼고 조회")
        if len(ports) == 1 and not screen.get("query"):
            port = next(iter(ports))
            screen["query"] = port
            changes.append(f"질문의 포트 번호로 조회({port})")
        elif not ports and not screen.get("query") and (address := _ip_literal(text)):
            screen["query"] = address
            changes.append(f"질문의 IP 주소로 조회({address})")
    elif view in _IP_QUERY_VIEWS and not screen.get("query") and (address := _ip_literal(text)):
        screen["query"] = address
        changes.append(f"질문의 IP 주소로 조회({address})")
    if view in (*_PATH_QUERY_VIEWS, "activities") and not screen.get("query"):
        paths = list(dict.fromkeys(p.rstrip("?.!,") for p in _PATH_LITERAL.findall(question)))
        names = [] if paths else list(dict.fromkeys(_FILE_LITERAL.findall(question)))
        found = paths or names
        if len(found) == 1:
            screen["query"] = found[0]
            changes.append(f"질문의 경로·파일 이름으로 조회({found[0]})")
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


_WHOLE_VIEW = re.compile(r"전체|전부|모두|모든|다\s*보여|\ball\b")


def _carried(previous) -> set:
    """(view, selector, value) the previous question's plan used."""
    found = set()
    for screen in previous or ():
        if not isinstance(screen, dict) or not isinstance(screen.get("view"), str):
            continue
        view = screen["view"]
        for key in ("kind", "query"):
            if isinstance(screen.get(key), str):
                found.add((view, key, screen[key]))
        for option in screen.get("option") or ():
            if isinstance(option, str):
                found.add((view, "option", option))
    return found


_POD_SCOPED_QUERY_VIEWS = ("pods", "pod", "between", "find")


_STAGE_NAMED = re.compile(r"(?<![A-Za-z0-9])(S\d{1,2}|T\s*\+\s*\d{1,4})(?![A-Za-z0-9])", re.I)
_COMPARE_WORDS = re.compile(r"비교|달라|다른\s*점|차이|바뀌|바뀐|변화|대비|compare|diff", re.I)


def compared_stage(question: str, run_id: str | None) -> str | None:
    """The other capture point a comparison question names ("S0이랑 비교해서"), not the current one."""
    if not _COMPARE_WORDS.search(question or ""):
        return None
    current = set(re.split(r"[-_.]+", (run_id or "").casefold()))
    for match in _STAGE_NAMED.finditer(question):
        stage = re.sub(r"\s+", "", match[1]).upper()
        if stage.casefold().replace("+", "plus") not in current:
            return stage
    return None


def _shown_text(agent) -> str:
    """Everything the model read in the memo: the current subject, the previous
    screen's rows, the displayed function and the previous receipt.

    A search word or process the model took from there has a basis. This used
    to count only when the question had a pointing word (그·이·해당), so "얘",
    "이거" and every other way of pointing lost the value (12-08)."""
    from .. import subject
    from ..grounded import previous_receipt
    from ..memo import last_code

    state = agent.state
    parts = [str(item.get("label") or "") for item in (getattr(agent, "targets", None) or {}).get("items", ())
             if isinstance(item, dict)]
    parts += [str(item.get("label") or "") for item in ((state.get("memo") or {}).get("items") or ())
              if isinstance(item, dict)]
    if current := subject.current(state):
        parts.append(subject.describe(current))
    if code := last_code(state):
        parts.append(str(code.get("name") or ""))
    parts += [str(claim.get("label") or "") for claim in previous_receipt(state)]
    # [앞 대화] (12-08): a search word from an earlier answer or its lookup has a basis too
    # ("그중에 sockets에서 나온 거" after "45로 시작하는 ip").
    parts += [f"{turn.get('answer') or ''} {turn.get('reads') or ''}"
              for turn in ((state.get("memo") or {}).get("dialogue") or ()) if isinstance(turn, dict)]
    return " ".join(part for part in parts if part)


def ground(plan: dict, question: str, *, previous=(), basis: str = "", pod: str | None = None,
           state: dict | None = None) -> dict:
    """Keep the model's plan; check it against the question; note every change.

    The model chooses screens, kinds, options and search words by meaning.
    Code does not second-guess that choice with word lists: on 12-03, 24 of
    45 rephrased questions lost a correct kind or option that way ("이미 죽은
    프로세스" lost exited_slab, "패킷 필터" lost --filters). Code removes only

    - a kind or option carried over from the previous question that this
      question does not name ("변조 흔적 전체 보여 줘" after a memfd question
      kept kind=memfd_fileless, 12-01 RS04), or any unnamed kind when the
      question asks for the whole list;
    - a search word that is neither in the question nor in the rows it points
      at (basis): search words are values, and an invented one turns into a
      false "없음".

    It fills what the model left out when the question names it (a kind, an
    option, a port, an IP, a function name), and it adds a screen whose title
    the question names. Word lists replace the model's screen only when the
    model chose an overview (summary, nodes, pods, ...) for a question that
    names a specific one.

    Process names are not checked here against the question's wording: the
    run's process rows decide whether a name exists (agent/subject.py,
    query_fixed._process_scope). 12-08: "ioc" passed as a process name only
    because the word was in the question."""
    question = question or ""
    target_pid = (plan.get("target") or {}).get("pid")
    text = question.lower()
    basis_text = text + " " + (basis or "").lower()
    carried = _carried(previous)
    whole = bool(_WHOLE_VIEW.search(text))
    # A pod dossier with no pod named or picked is no answer either: treat it as an overview.
    overview_only = all(s["view"] in _OVERVIEWS or (s["view"] == "pod" and not pod and not s.get("section"))
                        for s in plan["screens"])
    changes = []
    screens = []
    inherited_read = False
    for screen in plan["screens"]:
        screen = dict(screen)
        view = screen["view"]
        inherited = ()
        if state is not None:
            screen, inherited = query_context.bind(state, screen, question)
            inherited_read |= bool(inherited)
        if (view == "pods" and (namespace := screen.get("query")) and "query" not in inherited
                and not _literal_name(namespace, text)):
            screen.pop("query")
            changes.append("이번 질문과 참조한 조회에 없는 네임스페이스 조건을 제외")
        if _typed_screen(screen) or inherited:
            # An explicit predicate is a single contract. A rejected operand
            # must not turn the planned read into an unfiltered listing.
            query = screen.get("query")
            if query and query.lower() not in basis_text and "query" not in inherited:
                octet = query.removesuffix(".")
                normalized_prefix = (screen.get("value_match") == "prefix" and screen.get("kind") == "ip"
                                     and query.endswith(".") and octet.replace(".", "").isascii()
                                     and octet.replace(".", "").isdigit() and _literal_name(octet, basis_text))
                if not normalized_prefix:
                    raise ValueError("Query filter is not grounded in the question or previous read")
            screens.append(screen)
            continue
        kind = screen.get("kind")
        if kind and kind not in KINDS.get(view, ()):
            screen.pop("kind")
            changes.append(f"이 화면에 없는 종류 조건(kind={kind})은 빼고 조회")
            kind = None
        if kind and not _names(text, kind):
            if (view, "kind", kind) in carried:
                screen.pop("kind")
                changes.append(f"직전 질문의 조건(kind={kind})은 이번 질문에 없어 빼고 조회")
            elif whole:
                screen.pop("kind")
                changes.append(f"전체를 요청해 종류 조건(kind={kind}) 없이 조회")
        options = screen.get("option") or []
        # An option narrows the rows: the question has to say something toward it
        # (a stem), and one carried over from the previous question needs its full word.
        kept = [o for o in options if _option_named(view, o, text)
                or (_option_supported(view, o, text) and (view, "option", o) not in carried)]
        if kept != options:
            dropped = ", ".join(o for o in options if o not in kept)
            changes.append(f"질문에 없는 조건(option={dropped})은 빼고 조회")
            if kept:
                screen["option"] = kept
            else:
                screen.pop("option", None)
        query = screen.get("query")
        if (pod and query and view not in _POD_SCOPED_QUERY_VIEWS and len(query) >= 3
                and query.lower() in pod.lower()):
            # The model put the pod the question names into the search word;
            # the pod already scopes the read (12-03 EC2: "payment-dispatcher
            # 파드 행위 기록" → activities --object payment-dispatcher).
            screen.pop("query")
            changes.append(f"파드 이름({query})은 검색어가 아니라 파드 범위로 조회")
        query = screen.get("query")
        # With an explicit bindings name filter, query is the separate object ID.
        moved = not screen.get("comm") and _process_in_query(view, query)
        if moved:
            # 12-03 EC2: the router put a process name into an IP or path search
            # ("sockets --ip pkt-observer"). The name names the process instead.
            screen.pop("query")
            if plan.get("target"):
                changes.append(f"검색어 {query}는 프로세스로 보고 대상 프로세스 조건으로 조회")
            elif "pid" in GLOBAL_FILTERS.get(view, ()) and not screen.get("process_comm"):
                screen["process_comm"] = query
                changes.append(f"검색어 {query}는 프로세스 이름으로 보고 그 프로세스로 조회")
            else:
                changes.append(f"이 화면의 검색어로 쓸 수 없는 값({query})은 빼고 조회")
        namespaces = screen.get("exclude_namespace")
        if namespaces:
            excluded = [ns for ns in namespaces if _literal_name(ns, text)] if _EXCLUSION.search(text) else []
            if excluded != namespaces:
                changes.append("질문에서 제외를 요청한 네임스페이스 이름만 사용")
            if excluded:
                screen["exclude_namespace"] = excluded
            else:
                screen.pop("exclude_namespace")
        query = screen.get("query")
        if query and not _query_named(query, basis_text) and not (
                view in _PORT_VIEWS and query.isascii() and query.isdigit() and query in text):
            screen.pop("query")
            changes.append(f"질문에 없는 검색어({query})는 빼고 조회")
        name = function_name(question) if view == "code" else None
        if name and screen.get("query") not in (None, name) and screen["query"].lower() in text:
            # 12-04 EC2: "compute-worker의 main.main 의사코드" came back as code query=compute-worker
            # (that process's 29 functions). The function the question names is the search; the
            # process name stays in the question, which picks among same-name candidates.
            changes.append(f"검색어 {screen['query']} 대신 질문의 함수 이름 {name}로 조회")
            screen["query"] = name
        if view == "code" and "query" not in screen and name:
            screen["query"] = name
            changes.append(f"질문의 함수 이름으로 검색어 지정(query={name})")
        named = [k for k in KINDS.get(view, ()) if _names(text, k)] if not whole else []
        alternative = None
        if len(named) == 1 and "kind" not in screen:
            screen["kind"] = named[0]
            changes.append(f"질문의 표현으로 종류 지정(kind={named[0]})")
        elif len(named) == 1 and screen.get("kind") != named[0] and not _names(text, screen["kind"]):
            # The model's kind and the question's wording disagree: keep the
            # model's choice and show the worded one next to it.
            alternative = dict(screen, kind=named[0])
        if screen not in screens:
            screens.append(screen)
        if alternative is not None and alternative not in screens and len(plan["screens"]) < MAX_SCREENS:
            screens.append(alternative)
            changes.append(f"질문의 표현과 같은 종류도 함께 조회({view}, kind={named[0]})")
    if inherited_read or any(_typed_screen(screen) for screen in screens):
        # Keep the router's combination intact when it names a precise scope.
        # In particular, do not add a second unfiltered traffic screen.
        fixed = [screen if _typed_screen(screen) or inherited_read else _ground_selectors(screen, question, text, changes, pid=target_pid)
                 for screen in screens]
        return {**plan, "screens": fixed, **({"adjusted": changes} if changes else {})}
    if overview_only:
        # The model chose an overview; a question that names a specific screen,
        # kind or condition gets that screen instead.
        preferred = "files" if plan.get("intent") == "deleted_files" else _specific_view(text)
        named_kinds = [(view, kind) for view, kinds in KINDS.items() for kind in kinds if _names(text, kind)]
        if len(named_kinds) == 1 and (preferred is None or preferred == named_kinds[0][0]):
            view, kind = named_kinds[0]
            if not any(s["view"] == view for s in screens):
                changes.append(f"질문이 말한 종류를 보여 주는 화면으로 바꿈({screens[0]['view']} → {view}, kind={kind})")
                screens = [{"view": view, "kind": kind}]
        named_views = [preferred] if preferred else [
            view for view, words in VIEW_WORDS.items() if any(_word_in(word, text) for word in words)]
        if len(named_views) == 1 and not any(s["view"] == named_views[0] for s in screens):
            wanted = named_views[0]
            new = {"view": wanted}
            if wanted == "code" and (name := function_name(question)):
                new["query"] = name
            named = [k for k in KINDS.get(wanted, ()) if _names(text, k)]
            if len(named) == 1:
                new["kind"] = named[0]
            changes.append(f"질문이 말한 화면으로 바꿈({'+'.join(s['view'] for s in screens)} → {wanted})")
            screens = [new]
    else:
        # A screen the question names (its title, or a condition only it has),
        # next to the model's own screens.
        specific = _specific_view(text)
        named_views = [specific] if specific else [
            view for view, words in VIEW_WORDS.items() if any(_word_in(word, text) for word in words)]
        if len(named_views) == 1:
            wanted = named_views[0]
            covered = any(s["view"] == wanted or (s["view"] == "pod" and wanted in _SECTION_FOR
                                                   and s.get("section") == _SECTION_FOR[wanted])
                          for s in screens)
            if not covered and len(screens) < MAX_SCREENS:
                new = {"view": wanted}
                if wanted == "code" and (name := function_name(question)):
                    new["query"] = name
                screens.append(new)
                changes.append(f"질문이 말한 화면 추가({wanted})")
    # A screen rrudrok no longer has: the nearest one, said on the screen.
    for words, view, why in REMOVED_SCREENS:
        if any(_word_in(word, text) for word in words):
            if not any(s["view"] == view for s in screens):
                screens = [{"view": view}] if overview_only else [*screens, {"view": view}][:MAX_SCREENS]
            changes.append(why)
    # A search for what rrudrok keeps under another name, next to the question's own words.
    for view, query, why, words in RELATED_QUERIES:
        new = {"view": view, "query": query}
        if any(word in text for word in words) and new not in screens and len(screens) < MAX_SCREENS:
            screens.append(new)
            changes.append(f"관련 검색어로 한 번 더 조회({view}, query={query}: {why})")
    grounded = dict(plan, screens=[])
    for screen in screens:
        fixed = _ground_selectors(screen, question, text, changes, pid=target_pid)
        if fixed not in grounded["screens"]:
            grounded["screens"].append(fixed)
    if grounded.get("mode") == "codeact" and len(grounded["screens"]) < 2:
        grounded.update(need=SHOW, mode="fixed", asked=INVESTIGATE)
    if changes:
        grounded["adjusted"] = changes
    return grounded


def describe(screen: dict) -> str:
    """drift(kind=memfd_fileless): one screen as plain text for prompts and logs."""
    extra = ", ".join(f"{key}={screen[key]}" for key in SELECTORS if screen.get(key))
    return screen["view"] + (f"({extra})" if extra else "")


def request(state: dict, matched=None, *, scope=None, explain_code=False, combined=False) -> str:
    """The short follow-up turn: only what changed after the router answered.

    The plan's fields, the screens and the intents are already in this
    conversation ([조회 계획]); they are not repeated here (12-08: the same
    words in two places, defined two ways)."""
    from ..memo import clean
    if scope is None:
        scope = state.get("focus") or {}
    focus = scope.get("pod_label") or scope.get("pod")
    lines = ["[도구 고르기] 바로 위 질문의 plan을 [조회 계획]대로 쓴다.",
             "[현재 선택] run={} pod={}".format(clean(state.get("run_id"), 40) if state.get("run_id") else "없음",
                                            clean(focus, 60) if focus else "없음")]
    if matched:
        lines.append("[이름 확인] " + ", ".join(clean(m, 80) for m in list(matched)[:3]))
    return "\n".join(lines)


def pick(model, base_messages: list[dict], request_text: str, *, combined=False, explain_code=False, recover=False) -> dict:
    """Resolve a deferred plan in the router's own conversation (its manual and rules included)."""
    messages = [*base_messages, {"role": "user", "content": request_text}]
    return parse_plan(model.chat(messages, schema(combined=combined, has_code=explain_code, recover=recover)),
                      combined=combined)


def _base_messages(agent) -> list[dict]:
    router = agent.router
    question = agent.state["question"]
    turn = getattr(router, "last_turn", None)
    if isinstance(turn, dict) and turn.get("question") == question:
        return turn["messages"]
    # No router answer for this question (tests, direct calls): same prefix,
    # memo and question; only the router's answer is missing.
    return router.messages(question, agent.state)


def _read_plan(agent, decision, raw_plan):
    retry = False
    if raw_plan is not None:
        try:
            return _parse_plan(raw_plan, combined=True)
        except IncompleteQueryPlan:
            retry = True
    from ..resolve import pod_scope
    matched = (getattr(agent, "targets", None) or {}).get("matched")
    step = getattr(agent, "step", None)
    if callable(step):
        step("분석기 명령 고르는 중 (모델)")
    _, scope = pod_scope(agent)
    explain_code = decision.action == "explain_code"
    instruction = request(agent.state, matched, scope=scope, explain_code=explain_code, combined=True)
    messages = agent.router.messages(agent.state["question"], agent.state) if retry else _base_messages(agent)
    return pick(agent.model, messages, instruction, combined=True, explain_code=explain_code, recover=retry)


def _record(agent, decision, mode, view, filters):
    """The cell's choice on this turn's decision and on the one the memo reads.

    With LangGraph the cell gets a copy of the router decision."""
    targets = [decision]
    remembered = getattr(agent, "_decision", None)
    if remembered is not None and remembered is not decision:
        targets.append(remembered)
    for target in targets:
        target.mode, target.view, target.filters = mode, view, dict(filters)


def _explain_displayed_code(agent, decision, plan):
    from .. import code_followup

    request = plan.get("code_request")
    if request is None:
        return {"status": "clarification", "message": "직전 의사코드의 어느 줄이나 어떤 동작을 볼까요?"}
    target = dict((getattr(agent, "targets", None) or {}).get("code_unit") or {})
    if decision.refs and not target:
        return {"status": "clarification", "message": "가리킨 항목에 함수 의사코드가 없습니다. 설명할 함수를 선택해 주세요."}
    pid = request.get("pid")
    if pid is not None and target.get("pid") not in (None, pid):
        return {"status": "clarification", "message": "설명할 함수의 PID를 하나 지정해 주세요."}
    if pid is not None:
        target["pid"] = pid
    screen = plan["screens"][0]
    if name := screen.get("query"):
        target["name"] = name
    if process := screen.get("process_comm"):
        target["process"] = process
    _record(agent, decision, "fixed", "code", {})
    return code_followup.answer_routed(agent, request, target=target)


def _read_follow_up(agent, original_run, request):
    """Execute one provenance-bound read under the same run and Pod scope."""
    from mcp_server.service import ADDRESS_FIELDS, IP_FIELDS, ROW_FIELDS, ROW_OPERATORS, Service
    from ..resolve import pod_scope
    from .query_fixed import run as read

    view, where = request.get("view"), request.get("where")
    if (agent.state.get("run_id") != original_run or not isinstance(view, str) or view not in ROW_FIELDS
            or not isinstance(where, dict) or not 1 <= len(where) <= 6
            or not where.keys() <= Service._row_fields(view)
            or any(type(value) not in (str, int) for value in where.values())
            or any(isinstance(value, str) and field not in ROW_OPERATORS["eq"] | IP_FIELDS | ADDRESS_FIELDS
                   for field, value in where.items())):
        return {"status": "unverified", "message": "추가 조회에 필요한 근거 범위를 확인하지 못했습니다."}
    pinned, _ = pod_scope(agent, run_id=original_run)
    follow_pod, _ = pod_scope(agent, view, run_id=original_run)
    if pinned and follow_pod != pinned:
        return {"status": "unverified", "message": "이 추가 조회에는 선택된 파드 범위를 적용할 수 없습니다."}
    exact = {field: {"op": "eq", "value": value} if field in ROW_OPERATORS["eq"] else value
             for field, value in where.items()}
    return read(agent, RouteDecision("query", view=view, filters={"where": exact}),
                run_id=original_run, infer_pid=False, answer_role="view")


def _answer_evidence(agent, decision, plan, result):
    if plan["need"] == SHOW or result.get("status") not in {"ok", "limited"}:
        return result
    if plan["need"] == EXPLAIN and plan.get("intent") in (None, "network_delivery"):
        # 12-04 EC2: the claim-by-claim explanation took 80-150 s on CPU and was
        # dropped as unmatched every time (also for the delivery checks, 140 s);
        # the app's findings and the answer node's short checked answer answer instead.
        return result
    from .. import query_answer
    from . import query_codeact

    run_id = agent.state["run_id"]
    allow_more = plan.get("intent") != "network_delivery"

    def follow_up(request):
        return _read_follow_up(agent, run_id, request)

    def codeact():
        evidence = result.get("evidence")
        envelopes = evidence if isinstance(evidence, list) else [evidence]
        seed = [{"status": "ok", "evidence": env} for env in envelopes
                if isinstance(env, dict) and env.get("run_id") == run_id]
        if not seed or agent.state.get("run_id") != run_id:
            return result
        _record(agent, decision, "codeact", NO_VIEW, {})
        plan["mode"] = "codeact"
        return query_codeact.run(agent, decision, seed=seed)

    return query_answer.respond(agent, plan, result, follow_up=follow_up if allow_more else None,
                                codeact=codeact if allow_more and plan["need"] == INVESTIGATE else None)


def _run_checked(agent, decision, plan, question):
    from .. import grounded, query_answer
    from . import lookup, query_fixed

    agent.query_plan = plan
    intent, screens = plan["intent"], plan["screens"]
    _record(agent, decision, "evidence", screens[0]["view"] if screens else NO_VIEW, {})
    if not agent.state.get("run_id"):
        return grounded.checked(agent.need_run(), None)
    if intent == "provenance":
        return grounded.explain_previous(agent, plan)
    if intent == "process_purpose":
        result, claims = grounded.purpose_sources(agent, plan)
        return query_answer.respond_checked(agent, plan, result, claims)
    if intent == "process_memory":
        target = lookup.process_memory_target(agent, plan, question)
        if target:
            if getattr(agent, "scoped_process_evidence", False) and target.get("needs_peer_scope"):
                return grounded.checked({"status": "limited", "message": "현재 조회로는 특정 연결에서 오간 본문을 확인할 수 없습니다."}, None)
            result = lookup.process_memory(agent, target)
            if getattr(agent, "scoped_process_evidence", False) and result.get("status") != "ok":
                return grounded.checked(result, None)
            return result
        return grounded.checked({"status": "clarification", "message": "통신을 확인할 프로세스의 이름, 파드 또는 PID를 지정해 주세요."}, None)

    allowed = grounded.INCIDENT_VIEWS if intent == "incident_assessment" else {"indicators"}
    if not screens:
        screens = [{"view": view} for view in ("drift", "activities", "sessions")]
    if any(screen["view"] not in allowed for screen in screens):
        return grounded.checked({"status": "clarification", "message": "확인할 메모리 관측 범위를 지정해 주세요."}, None)
    plan = ground({**plan, "screens": screens}, question)
    plan["screens"] = [screen for screen in plan["screens"] if screen["view"] in allowed]
    if not plan["screens"]:
        return grounded.checked({"status": "clarification", "message": "확인할 결과 화면을 지정해 주세요."}, None)
    agent.query_plan = plan
    result = query_fixed.run_screens(agent, plan["screens"])
    return query_answer.respond_checked(agent, plan, result)


def run(agent, decision):
    from . import analyze, lookup, query_codeact, query_fixed

    question = agent.state.get("question", "")
    if agent.offline:
        if not agent.state["run_id"]:
            return agent.need_run()
        if decision.mode == "codeact":
            return query_codeact.run(agent, decision)
        if decision.view in VIEWS:
            return query_fixed.run(agent, decision)
        return {"status": "clarification",
                "message": "어떤 결과를 볼까요? 요약, 파드 목록, 변조 흔적, 통신, 세션, 타임라인 중에서 알려 주세요."}
    raw_plan = getattr(decision, "plan", None)
    try:
        plan = _read_plan(agent, decision, raw_plan)
        if len(plan["screens"]) == 1 and (refinement := plan["screens"][0].get("refine")):
            if decision.action == "explain_code":
                raise ValueError("Code follow-up action required")
            screen = query_context.refine(agent.state, refinement, question)
            agent.query_plan = {**plan, "screens": [screen]}
            _record(agent, decision, "fixed", screen["view"],
                    {key: screen[key] for key in query_fixed.FIXED_SELECTORS if screen.get(key)})
            # Scope comes from the executed lookup. The current focus and
            # slots guessed for a new query must not change these rows.
            return query_fixed.run(agent, decision, whole_run=True, infer_pid=False)
        intent = plan.get("intent")
        if intent in _CHECKED_INTENTS or intent == "process_memory":
            if decision.action == "explain_code":
                raise ValueError("Code follow-up action required")
        elif decision.action != "explain_code":
            if "code_request" in plan:
                raise ValueError("Code follow-up action required")
            if intent == "deleted_files" and not any(s["view"] == "files" for s in plan["screens"]):
                # Deleted files are rows of the files screen (activities has no
                # delete verb); the app reads it for this intent (12-08).
                plan["screens"] = [*plan["screens"], {"view": "files"}][-MAX_SCREENS:]
            if plan["screens"]:
                plan["screens"] = query_context.repair_scopes(agent, plan["screens"], question)
                memo_last = (agent.state.get("memo") or {}).get("last") or {}
                named_pod = ((getattr(agent, "targets", None) or {}).get("pod") or {}).get("label")
                plan = ground(plan, question, previous=memo_last.get("screens") or (), basis=_shown_text(agent),
                              pod=named_pod or agent.state.get("focus", {}).get("pod_label"), state=agent.state)
            changes = plan.get("adjusted", [])
            plan["screens"], _ = _bind_request(plan["screens"], question, changes)
            if plan.get("intent") == "deleted_files":
                for screen in plan["screens"]:
                    if screen["view"] == "files" and "unlinked" not in screen.get("option", ()):
                        screen["option"] = ["unlinked", *screen.get("option", ())][:OPTION_LIMIT]
                        changes.append("삭제 상태를 확인하도록 파일 조회에 링크 해제 조건을 적용")
            if changes:
                plan["adjusted"] = changes
    except query_context.RefinementError as exc:
        agent.query_plan = {"screens": [], "invalid": True}
        return {"status": "clarification", "message": str(exc)}
    except (ValueError, TypeError, KeyError):
        agent.query_plan = {"screens": [], "invalid": True}
        if decision.action == "explain_code":
            return {"status": "clarification", "clarification_kind": "code_followup",
                    "message": "의사코드에서 확인할 줄이나 동작을 다시 지정해 주세요."}
        return {"status": "clarification", "message": "조회할 화면을 정하지 못했습니다. 확인할 대상이나 결과를 지정해 주세요."}
    agent.query_plan = plan
    if agent.state.get("run_id"):
        from ..resolve import mention_scope, roster_selectors
        for screen in plan["screens"]:
            if screen["view"] == "pods" and "k8s_scope" not in screen:
                scope, early = mention_scope(agent)
                if early:
                    return early
                if scope:
                    screen["k8s_scope"] = scope
                    if screen.get("query") == scope["value"] and scope["kind"] != "namespace":
                        screen.pop("query")
            if k8s_scope := screen.get("k8s_scope"):
                selectors, early = roster_selectors(agent, screen["view"], k8s_scope)
                if early:
                    return early
                screen.update(selectors)
    if plan.get("network_scope") == "public_destination" and not any(
            screen.get("destination_scope") == "public" for screen in plan["screens"]):
        return network_scope.resolve({**plan, "network_scope": "external_unspecified"})
    if early := network_scope.resolve(plan):
        return early
    screens = plan["screens"]
    takes_process = (intent in (*_SUBJECT_INTENTS, "network_delivery")
                     or any(screen["view"] == "activities" or "pid" in GLOBAL_FILTERS.get(screen["view"], ())
                            for screen in screens))
    if agent.state.get("run_id") and decision.action != "explain_code" and takes_process:
        # The process the model says the question is about, checked against
        # this run's rows and applied to every screen that can take it.
        from .. import subject
        early = subject.resolve(agent, plan)
        if early is not None:
            return early
    if intent in _CHECKED_INTENTS or intent == "process_memory":
        return _run_checked(agent, decision, plan, question)
    if not agent.state["run_id"]:
        return agent.need_run()
    inventory_counts = plan.get("ask") == "count" and plan["need"] == SHOW and screens == [{"view": "indicators"}]
    if intent == "indicator_status" or inventory_counts:
        from . import indicator_status
        _record(agent, decision, "fixed", "indicators", {})
        scope = (getattr(agent, "targets", None) or {}).get("pod") or {}
        if not screens and scope.get("run_id") == agent.state["run_id"] and scope.get("uid"):
            screens = [{"view": "indicators"}]
        return indicator_status.run(agent, screens)
    if decision.action == "explain_code":
        result = _explain_displayed_code(agent, decision, plan)
        if result.get("status") == "clarification":
            return dict(result, clarification_kind="code_followup")
        if result.get("code_question") == "purpose":
            return result  # the answer node interprets the function from its calls and strings
        # Older show plans retain the checked deterministic explanation of the cited operation.
        if result.get("status") == "ok" and (plan["need"] == EXPLAIN or raw_plan is not None):
            from .. import query_answer
            plan.update(need=EXPLAIN, mode="evidence")
            return query_answer.respond(agent, plan, result)
        return result
    if plan.get("intent") == "network_delivery":
        # The app writes the delivery conclusion from the four checks; the
        # model explains it only when the question asks for an explanation.
        if plan["need"] != SHOW:
            plan.update(need=EXPLAIN, mode="evidence")
        _record(agent, decision, "evidence", screens[0]["view"] if screens else NO_VIEW, {})
        result = lookup.network_delivery(agent, question, screens=screens,
                                         pid=(plan.get("target") or {}).get("pid"))
        return _answer_evidence(agent, decision, plan, result)
    if screens:
        chosen = {screen["view"] for screen in screens}
        if chosen <= {"summary", "nodes", "pods", "coverage", "diagnostics", "inputs"} and re.search(
                r"수집\s*범위|커버리지|coverage|빠진\s*(?:노드|파드)|메모리를\s*어디까지", question, re.I):
            _record(agent, decision, "fixed", "summary", {})
            return analyze.read_coverage(agent)
        if not plan.get("compare") and (stage := compared_stage(question, agent.state.get("run_id"))):
            plan["compare"] = stage  # 12-04 EC2: "S0이랑 비교해서 …" came back without compare
            plan.setdefault("adjusted", []).append(f"질문의 {stage}와 비교")
        if plan.get("compare"):
            _record(agent, decision, "fixed", screens[0]["view"], {})
            return lookup.compare_runs(agent, plan["compare"], screens[0])
    first = screens[0]
    ranked_indicators = (len(screens) == 1 and plan["need"] == SHOW and plan.get("ask") not in ("count", "exists")
                         and first["view"] == "indicators" and "with_reputation" in (first.get("option") or ()))
    if ranked_indicators:
        # A reputation rank is per indicator value. Native distinct rows still
        # include observation counts and source summaries for each value.
        first["option"] = list(dict.fromkeys([*first["option"], "distinct"]))
    _record(agent, decision, plan["mode"], first["view"],
            {key: first[key] for key in query_fixed.FIXED_SELECTORS if first.get(key)})
    if ranked_indicators:
        from . import indicator_status
        return indicator_status.show_ranked(agent, first)
    result = query_fixed.run(agent, decision, infer_pid=False) if len(screens) == 1 else query_fixed.run_screens(agent, screens)
    if len(screens) == 1 and first["view"] == "code":
        result = lookup.clarify_code_candidates(result, question)
    if plan.get("adjusted") and result.get("status") == "ok":
        result = dict(result, adjusted=plan["adjusted"])
    return _answer_evidence(agent, decision, plan, result)

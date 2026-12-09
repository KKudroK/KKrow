"""kkrow `show` (Schema v13) as JSON, one subprocess per call.

Revision 27204e2 (12-02) rebuilt `show` around 43 commands and an rr-agent
JSON profile (KKROW_JSON_PROFILE=rr-agent): lists come back as a bare array,
single items as a bare object, pod rows carry node_name and
target_dump_count, and errors also go to stderr as "error [code]: message".

COMMANDS defines the CLI arguments for kind and query. Section is interpreted
by kk-agent, and OPTIONS defines the allowed extra arguments by view.
Global filters (--pod, --node,
--pid) are passed only to commands that list them in
`kkrow show capabilities --json` (GLOBAL_FILTERS is that list for
27204e2; the service replaces it with the live one, see Service.capabilities).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import tempfile

PROFILE = "rr-agent"  # Older kkrow binaries only recognize this profile name.
POSITIONAL = "<positional>"

# kk-agent command -> {selector: kkrow flag}. section is pod-only and is
# applied by kk-agent itself (revision 27204e2 has no `pod --section`).
COMMANDS = {
    "summary": {}, "nodes": {}, "inputs": {"kind": "--kind"}, "coverage": {"query": "--subsystem"},
    "diagnostics": {"kind": "--severity", "query": "--code"},
    "pods": {"kind": "--state", "query": "--namespace"}, "pod": {"section": None},
    "processes": {"kind": "--lifecycle", "query": "--comm", "exclude_namespace": "--exclude-namespace",
                  "exec_layer": "--exec-layer"},
    "threads": {"query": "--syscall"}, "anomalies": {"kind": "--kind"}, "vmas": {"query": "--path"},
    "namespaces": {"kind": "--kind"}, "open-files": {"kind": "--kind", "query": "--path"},
    "files": {"query": "--path", "exclude_namespace": "--exclude-namespace"}, "pipes": {},
    "sockets": {"kind": "--protocol", "query": "--ip"},
    "conntrack": {"kind": "--protocol", "query": "--ip", "destination_scope": "--destination-scope",
                  "destination_ip": "--destination-ip", "destination_match": "--destination-match",
                  "destination_counts": "--destination-counts"},
    "neighbors": {"query": "--ip"}, "buffers": {"kind": "--kind", "query": "--search"},
    "host-accesses": {"kind": "--kind"}, "log": {"query": "--search"},
    "carved": {"kind": "--kind", "query": "--search"},
    "code": {"kind": "--dialect", "query": "--name"}, "flow": {"query": POSITIONAL},
    "goroutines": {"query": "--func"}, "objects": {"kind": "--kind", "query": "--search"},
    "bindings": {"kind": "--runtime", "query": "--object", "comm": "--comm"},
    "secrets": {"kind": "--kind"}, "sessions": {"kind": "--protocol", "query": "--search"},
    "between": {"kind": "--kind", "query": "--peer"}, "drift": {"kind": "--kind", "query": "--path"},
    "diff": {"kind": "--category", "query": "--stem"},
    "indicators": {"kind": "--kind", "query": "--value", "scope": "--scope", "value_match": "--value-match"},
    "activities": {"kind": "--verb", "query": "--object", "exclude_namespace": "--exclude-namespace"},
    "timeline": {"kind": "--state", "exclude_namespace": "--exclude-namespace"},
    "find": {"query": POSITIONAL},
}
OPTION_LIMIT = 3
INTERNAL_OPTIONS = frozenset({"group_namespace"})
SHOW_FILTERS = ("scope", "destination_scope", "destination_ip", "destination_match", "destination_counts",
                "value_match", "distinct", "target_only", "exclude_namespace", "comm", "exec_layer")
EXEC_LAYERS = ("overlay_lower", "overlay_upper", "tmpfs", "memfd", "volume", "unlinked", "unknown")
IP_SCOPES = ("public", "private", "link_local", "loopback", "other")
VALUE_MATCHES = ("prefix", "contains", "eq")
TYPED_QUERY_FILTERS = ("scope", "destination_scope", "destination_ip", "destination_match", "value_match", "exec_layer")
OPTIONS = {
    "pods": {"group_namespace": ("--group-by-namespace",)},
    "sockets": {"filters": ("--filters",), "timewait": ("--timewait-only",)},
    "secrets": {"cross_pod": ("--cross-pod",), "cross_node": ("--cross-node",), "sightings": ("--sightings",)},
    "between": {"cross_node": ("--cross-node-only",)},
    "processes": {"unlinked": ("--unlinked-only",), "cred": ("--cred-differs",), "target_only": ("--target-only",)},
    "timeline": {"target_only": ("--target-only",)},
    "activities": {"target_only": ("--target-only",)},
    "drift": {"unlinked": ("--unlinked-only",)},
    "files": {"unlinked": ("--unlinked-only",), "cached": ("--cached-only",), "target_only": ("--target-only",)},
    "namespaces": {"host": ("--host-only",)},
    "indicators": {"with_reputation": ("--with-reputation",), "public": ("--scope", "public"), "distinct": ("--distinct",)},
    "bindings": {"socket": ("--resource-kind", "socket"), "object_backed": ("--object-backed",)},
}
PORT_VIEWS = frozenset({"sockets", "conntrack"})
VIEWS = frozenset(COMMANDS)
# `show capabilities --json` global_filters for revision 27204e2 (fallback only).
GLOBAL_FILTERS = {
    "summary": (), "nodes": ("node",), "inputs": ("node",), "coverage": ("node",), "diagnostics": ("node",),
    "pods": ("node", "pod"), "pod": ("node",), "processes": ("node", "pod", "pid"),
    "threads": ("node", "pod", "pid"), "anomalies": ("node", "pod", "pid"), "vmas": ("node", "pod", "pid"),
    "namespaces": ("node",),
    "open-files": ("node", "pod", "pid"), "files": ("node",), "pipes": ("node",),
    "sockets": ("node", "pod", "pid"), "conntrack": ("node",), "neighbors": ("node",),
    "buffers": ("node", "pod", "pid"), "host-accesses": ("node", "pod", "pid"), "log": ("node",),
    "carved": ("node", "pod"), "code": ("node", "pod", "pid"), "flow": ("node", "pod", "pid"),
    "goroutines": ("node", "pod", "pid"), "objects": ("node", "pod", "pid"), "bindings": ("node", "pod", "pid"),
    "secrets": ("node", "pod"),
    "sessions": ("node", "pod", "pid"), "between": ("node", "pod"), "drift": ("node", "pod", "pid"),
    "diff": ("node", "pod"), "indicators": ("node", "pod", "pid"), "activities": ("node", "pod"),
    "timeline": ("node", "pod"), "find": ("node", "pod"),
}
CODE_VIEWS = ("summary", "pseudocode", "disasm", "rust-like", "cfg", "calls", "literals", "all")


def option_arguments(view, option, **filters):
    """Resolve plan options and named MCP filters to the same CLI arguments."""
    if option is None:
        option = []
    allowed = OPTIONS.get(view, {})
    if (not isinstance(option, list) or len(option) > OPTION_LIMIT
            or any(not isinstance(key, str) or key not in allowed for key in option)
            or len(set(option)) != len(option)):
        raise ValueError(f"Invalid options for show {view}")
    arguments = [allowed[key] for key in option]
    for name, value in filters.items():
        if name not in SHOW_FILTERS:
            raise ValueError(f"Unknown show filter: {name}")
        if value is None:
            continue
        if name in ("distinct", "target_only"):
            if name not in allowed or type(value) is not bool or (not value and name in option):
                raise ValueError(f"Invalid {name} for show {view}")
            if value:
                arguments.append(allowed[name])
            continue
        flag = COMMANDS.get(view, {}).get(name)
        if not flag:
            raise ValueError(f"show {view} does not take {name}")
        if name == "destination_counts":
            if type(value) is not bool:
                raise ValueError("Invalid destination count request")
            if value:
                arguments.append((flag,))
            continue
        if name == "scope" and (value not in IP_SCOPES or ("public" in option and value != "public")):
            raise ValueError("Invalid indicator scope")
        if name == "destination_scope" and value not in IP_SCOPES:
            raise ValueError("Invalid destination IP scope")
        if name in ("value_match", "destination_match") and value not in VALUE_MATCHES:
            raise ValueError("Invalid value match")
        if name == "exec_layer" and (not isinstance(value, str) or value.lower() not in EXEC_LAYERS):
            raise ValueError("Invalid exec_layer")
        values = value if name == "exclude_namespace" and isinstance(value, list) else [value]
        arguments.extend((flag, selector(item, name)) for item in values)
    return tuple(dict.fromkeys(arguments))


def selector(value, name="selector") -> str:
    if not isinstance(value,str) or not value or len(value)>512 or value.startswith("-") or any(ord(c)<32 for c in value):
        raise ValueError(f"Invalid {name}")
    return value


def unwrap(value):
    """Without the rr-agent profile kkrow wraps results: {"schema","items",...} / {"schema","item"}."""
    if isinstance(value,dict) and "schema" in value and ("items" in value or "item" in value):
        return value.get("items",value.get("item"))
    return value


class CLIError(RuntimeError):
    pass


class CLITimeout(CLIError):
    pass


def error_text(raw: str) -> str:
    """The kkrow error line ("error [code]: message") without the rest of stderr."""
    for line in raw.splitlines():
        if line.startswith("error ["):
            return line.strip()
    return raw.strip()


class RrudrokCLI:
    # agent.answer matches the legacy wording of timeout, missing executable,
    # invalid JSON, and unsupported view errors to its localized messages.
    def __init__(self, executable="kkrow", *, timeout_s=60, max_bytes=16777216):
        self.executable, self.timeout_s, self.max_bytes = executable, timeout_s, max_bytes
        self.global_filters = dict(GLOBAL_FILTERS)
        self.command_filters = {}

    def run_json(self,args,*,timeout_s=None,profile=True):
        # Temporary streams avoid unbounded in-memory capture; raw bytes never reach the model.
        env = dict(os.environ)
        if profile:
            env["KKROW_JSON_PROFILE"] = env["RRUDROK_JSON_PROFILE"] = PROFILE
        else:
            env.pop("KKROW_JSON_PROFILE", None)
            env.pop("RRUDROK_JSON_PROFILE", None)
        with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
            try:
                p=subprocess.run([self.executable,"--json","--color","never",*map(str,args)],shell=False,stdout=stdout,stderr=stderr,timeout=self.timeout_s if timeout_s is None else timeout_s,env=env)
            except subprocess.TimeoutExpired as exc:
                raise CLITimeout("rrudrok query timed out") from exc
            except OSError as exc:
                raise CLIError("rrudrok executable is unavailable; configure paths.kkrow") from exc
            if stdout.tell()>self.max_bytes:
                raise CLIError("kkrow JSON exceeds configured raw result limit; narrow the query")
            stdout.seek(0); stderr.seek(0)
            raw=stdout.read(self.max_bytes).decode("utf-8",errors="replace")
            error=stderr.read(4096).decode("utf-8",errors="replace")
            if p.returncode:
                if not error:
                    try:
                        payload = json.loads(raw)
                    except json.JSONDecodeError:
                        payload = None
                    info = payload.get("error") if isinstance(payload,dict) else None
                    if isinstance(info,dict) and isinstance(info.get("message"),str):
                        error = info["message"]
                raise CLIError(f"kkrow exited {p.returncode}: {error_text(error)}")
            try:
                value=json.loads(raw)
            except json.JSONDecodeError as exc:
                raise CLIError("rrudrok returned invalid JSON") from exc
            return unwrap(value) if profile else value

    def check(self,case_file:Path):
        return self.run_json(["analyze","--case",case_file,"--check-inputs"])

    def capabilities(self) -> dict:
        """`show capabilities`: {schema_version, commands: {name: {global, filters}}}."""
        raw=self.run_json(["show","capabilities"])
        commands={}
        for item in raw.get("commands",[]) if isinstance(raw,dict) else []:
            if isinstance(item,dict) and isinstance(item.get("command"),str):
                commands[item["command"]]={"global":tuple(f.lstrip("-") for f in item.get("global_filters") or [] if isinstance(f,str)),
                                           "filters":tuple(f for f in item.get("command_filters") or [] if isinstance(f,str))}
        return {"schema_version":raw.get("schema_version") if isinstance(raw,dict) else None,"commands":commands}

    def use_capabilities(self,caps:dict):
        for name,item in (caps.get("commands") or {}).items():
            if name in COMMANDS:
                self.global_filters[name]=tuple(item.get("global") or ())
                if "filters" in item:
                    self.command_filters[name]=frozenset(item["filters"])

    def _filter(self, view, flag):
        if view in self.command_filters and flag not in self.command_filters[view]:
            raise ValueError(f"show {view} does not take {flag}")
        return flag

    def _globals(self,args,view,pod,node,pid):
        allowed=self.global_filters.get(view,())
        for key,value in (("pod",pod),("node",node)):
            if value is not None:
                if key not in allowed: raise ValueError(f"show {view} does not take --{key}")
                args += ["--"+key,selector(value,key)]
        if pid is not None:
            if type(pid) is not int or pid<1: raise ValueError("Invalid host PID")
            if "pid" not in allowed: raise ValueError(f"show {view} does not take --pid")
            args += ["--pid",str(pid)]

    def show_page(self, result_dir, view, **kwargs):
        """Keep the native JSON list envelope and its pagination metadata."""
        return self.show(result_dir, view, _page=True, **kwargs)

    def show(self, result_dir:Path, view:str, *, pod=None,kind=None,query=None,section=None,option=None,limit=50,offset=0,pid=None,node=None,detail=False,all=False,_page=False,_timeout_s=None,**filters):
        if view not in COMMANDS:
            raise ValueError("Unsupported rrudrok view")
        if filters.get("value_match") is not None and query is None:
            raise ValueError("value_match requires an indicator query")
        if filters.get("destination_match") is not None and not filters.get("destination_ip"):
            raise ValueError("destination_match requires a destination_ip")
        if type(limit) is not int or not 1<=limit<=1000 or type(offset) is not int or offset<0:
            raise ValueError("Invalid pagination")
        args=["show","--out",str(result_dir),"--limit",str(limit),"--offset",str(offset)]
        if all is True: args.append("--all")  # every row; the service counts and pages them
        if detail: args.append("--detail")
        # `show pod` takes its Pod as the selector only (kkrow refuses "--pod X pod X").
        self._globals(args,view,None if view=="pod" else pod,node,pid)
        args.append(view)
        flags=COMMANDS[view]
        if view=="pod":
            args.append(selector(pod,"pod"))
        if query is not None:
            if "query" not in flags: raise ValueError("This view does not accept a query")
            value = selector(query, "query")
            flag = flags["query"]
            if view in PORT_VIEWS and value.isdecimal():
                if not value.isascii() or not 1 <= int(value) <= 65535:
                    raise ValueError("Invalid port")
                flag, value = "--port", str(int(value))
            if flag == POSITIONAL:
                args.append(value)
            else:
                args += [self._filter(view, flag), value]
        elif flags.get("query")==POSITIONAL and view=="find":
            raise ValueError("This view requires query")
        if kind is not None:
            if "kind" not in flags: raise ValueError("This view does not support kind")
            args += [self._filter(view, flags["kind"]),selector(kind,"kind")]
        if section is not None and view!="pod":
            raise ValueError("Only the pod view has sections")
        for flag, *values in option_arguments(view, option, **filters):
            args.extend((self._filter(view, flag), *values))
        options = {"profile": False} if _page else {}
        if _timeout_s is not None:
            options["timeout_s"] = min(self.timeout_s, _timeout_s)
        return self.run_json(args, **options)

    def socket_entity(self, result_dir: Path, address: str, *, node: str):
        """Resolve an exact socket from a filter row, scoped to its node."""
        if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,16}", address):
            raise ValueError("Invalid socket address")
        return self.run_json(["show", "--out", str(result_dir), "--node", selector(node, "node"),
                              "entity", "socket", address], timeout_s=min(self.timeout_s, 2))

    def code_unit(self, result_dir:Path, unit:str, *, view="pseudocode", pod=None, pid=None, node=None):
        """One reconstructed function: `show code <unit_id|name|0xaddr> --view V`."""
        if view not in CODE_VIEWS: raise ValueError("Invalid code view")
        args=["show","--out",str(result_dir)]
        self._globals(args,"code",pod,node,pid)
        args += ["code",selector(unit,"unit"),"--view",view]
        return self.run_json(args)


KkrowCLI = RrudrokCLI

from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone

from .audit import AuditStore
from .config import Config, confined, identifier
from .digest import ALL_POD_LISTS, POD_LISTS, order, page, pod_label, pod_part, shown_lists, summarize
from .rrudrok_cli import CLIError, RrudrokCLI, error_text, option_arguments
from .shaping import bounded, canonical, digest, redact, shape, view_metadata


TOOL_ARGUMENTS = {
    "list_dumps": set(), "list_runs": set(), "server_status": set(),
    "check_case": {"case_id"}, "start_analysis": {"case_id","verify_hashes"},
    "get_status": {"run_id"}, "list_pods": {"run_id"},
    "get_result": {"run_id","view","pod","kind","query","section","option","limit","offset","pid","node","detail","unit"},
    "find_rows": {"run_id","view","where","fields","limit","pod","kind","query","section","option","pid","node"},
    "get_audit": {"run_id","limit"}, "cleanup": {"target","dry_run"},
    "extract_iocs": {"run_id"}, "lookup_iocs": {"run_id","items"},
    "get_evidence": {"run_id","evidence_id"},
    "build_report": {"run_id","format","summary_text"}, "list_reports": {"run_id"},
}


def atomic_json(path: Path, value):
    path.parent.mkdir(parents=True,exist_ok=True)
    temp=path.with_name(path.name+"."+secrets.token_hex(4)+".tmp")
    temp.write_bytes(canonical(value))
    temp.replace(path)


def process_alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = (wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD))
        kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = kernel.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            return bool(kernel.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == 259
        finally:
            kernel.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except ProcessLookupError:
        return False


class Service:
    """Only this trusted layer resolves paths, starts jobs or grants approvals."""
    def __init__(self,config:Config,cli=None):
        self.config=config
        for key in ("runs","reports","state"):
            getattr(config.paths,key).mkdir(parents=True,exist_ok=True)
        self.jobs=config.paths.state/"jobs"
        self.jobs.mkdir(exist_ok=True)
        self.cli=cli or RrudrokCLI(config.paths.rrudrok,timeout_s=config.limits.query_timeout_s,max_bytes=config.limits.raw_result_bytes)
        self.roots=[config.paths.dumps,config.paths.runs,config.paths.reports,config.paths.state,*config.cases.values(),*config.runs.values()]
        for case_file in config.cases.values():
            self._remember_inputs(case_file)
        self.audit=AuditStore(config.paths.state/"audit.db",self.roots)
        self.pending={}
        self.lock=threading.RLock()

    @classmethod
    def from_config(cls,path):
        return cls(Config.load(path))

    def _remember_inputs(self,case_file):
        try:
            data=json.loads(case_file.read_text(encoding="utf-8"))
            for node in data.get("nodes",[]):
                for key in ("kernel_dump","isf","pod_manifests","pod_core_dirs","daemon_cores"):
                    values=node.get(key,[])
                    if isinstance(values,str):values=[values]
                    for value in values:
                        if isinstance(value,str) and value.startswith("/") and value not in self.roots:self.roots.append(value)
                        path=(case_file.parent/value).resolve()
                        if path not in self.roots:self.roots.append(path)
        except (OSError,ValueError,TypeError):
            pass  # rrudrok check_case reports invalid/missing inputs.

    def call(self,name:str,arguments:dict|None=None):
        arguments=arguments or {}
        try:
            if name not in TOOL_ARGUMENTS or not isinstance(arguments,dict):
                raise ValueError("Unknown tool")
            if set(arguments)-TOOL_ARGUMENTS[name]:
                raise ValueError("Unsupported tool arguments")
            started=time.monotonic()
            result=getattr(self,name)(**arguments)
            self.audit.record(name,redact(arguments,self.roots),result,status=result.get("status","ok") if isinstance(result,dict) else "ok",
                              elapsed_ms=int((time.monotonic()-started)*1000))
            return result
        except (ValueError,OSError,RuntimeError,TypeError,KeyError) as e:
            result={"status":"error","error":redact(str(e),self.roots)}
            self.audit.record(name,redact(arguments,self.roots),result,status="error")
            return result

    def _case(self,case_id):
        identifier(case_id)
        if case_id in self.config.cases:
            path=self.config.cases[case_id]
            if not path.is_file(): raise ValueError("Registered case file is missing")
            self._remember_inputs(path)
            return path
        root=confined(self.config.paths.dumps,self.config.paths.dumps/case_id,must_exist=True)
        direct=root/"case.json"
        if direct.is_file():
            self._remember_inputs(direct)
            return confined(root,direct,must_exist=True)
        kernel=confined(root,root/"kernel",must_exist=True)
        symbols=[p for p in kernel.iterdir() if p.is_file() and p.name!="manifest.json" and (p.name.endswith(".json") or p.name.endswith(".json.xz"))]
        isf=kernel/"isf"
        if isf.is_dir(): symbols=[isf]
        if len(symbols)!=1: raise ValueError("Expected one ISF JSON/XZ file or kernel/isf directory; register a case.json for other layouts")
        pods=[]
        podroot=root/"pod"
        if podroot.is_dir():
            pods=[confined(root,p,must_exist=True) for p in podroot.rglob("manifest.json")]
        node={"kernel_dump":str(kernel),"isf":str(confined(root,symbols[0],must_exist=True)),"pod_manifests":[str(p) for p in sorted(pods)],"pod_core_dirs":[str(p.parent) for p in sorted(pods)]}
        case=self.config.paths.state/"cases"/(case_id+".json")
        value={"version":1,"cluster":case_id,"nodes":[node]}
        if not case.exists() or json.loads(case.read_text(encoding="utf-8"))!=value: atomic_json(case,value)
        return case

    def select_case_file(self, path):
        """Trust a case file chosen in the local terminal for this service session."""
        case = Path(path).resolve(strict=True)
        if case.suffix.lower() != ".json" or not case.is_file():
            raise ValueError("Select a case JSON file that lists the dump inputs")
        data = json.loads(case.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict) or data.get("version") != 1 or not data.get("nodes"):
            raise ValueError("The selected JSON is not an rrudrok case file")
        case_id = "local-" + secrets.token_hex(12)
        self.config.cases[case_id] = case
        self._remember_inputs(case)
        return {"status": "ok", "case_id": case_id}

    def _fingerprint(self,case_file):
        # The approval is bound to this exact case and input inventory, not an LLM plan.
        data=json.loads(case_file.read_text(encoding="utf-8"))
        paths=[case_file]
        for node in data.get("nodes",[]):
            for key in ("kernel_dump","isf","pod_manifests","pod_core_dirs","daemon_cores"):
                values=node.get(key,[])
                if isinstance(values,str):values=[values]
                for v in values:
                    p=(case_file.parent/v).resolve()
                    if p.is_dir():
                        paths.extend(q for q in p.rglob("*") if q.is_file())
                    else: paths.append(p)
        inventory=[]
        for p in sorted(set(paths)):
            st=p.stat()
            inventory.append((str(p),st.st_size,st.st_mtime_ns))
        return digest({"case":data,"inventory":inventory})

    def list_dumps(self):
        names=set(self.config.cases)
        root=self.config.paths.dumps
        if root.is_dir(): names.update(p.name for p in root.iterdir() if p.is_dir() and not p.is_symlink() and not (hasattr(p,"is_junction") and p.is_junction()))
        entries=[]
        runs=self.list_runs()["runs"]
        for name in sorted(names):
            try:
                case=self._case(name)
                data=json.loads(case.read_text(encoding="utf-8"))
                mine=[r for r in runs if r.get("case_id")==name]
                entry={"case_id":name,"available":True,"nodes":len(data.get("nodes",[])),"pod_dumps":sum(len(n.get("pod_manifests",[])) for n in data.get("nodes",[])),
                       "runs":len(mine),"latest_run":({"run_id":mine[-1]["run_id"],"status":mine[-1]["status"]} if mine else None),
                       "check":self._check_record(name)}
                entries.append(entry)
            except (ValueError,OSError,json.JSONDecodeError) as e:
                entries.append({"case_id":name,"available":False,"reason":redact(str(e),self.roots)})
        return {"status":"ok","cases":entries}

    def _job(self,run_id):
        return confined(self.jobs,self.jobs/(identifier(run_id)+".json"))

    def _run(self,run_id):
        identifier(run_id)
        if run_id in self.config.runs:return self.config.runs[run_id]
        path=confined(self.config.paths.runs,self.config.paths.runs/run_id,must_exist=True)
        if not (path/"analysis.db").is_file():raise ValueError("Run has no analysis.db")
        return path

    def list_runs(self):
        names=set(self.config.runs)
        names.update(p.stem for p in self.jobs.glob("*.json"))
        names.update(p.name for p in self.config.paths.runs.iterdir() if p.is_dir() and not p.is_symlink())
        return {"status":"ok","runs":[self.get_status(n) for n in sorted(names)]}

    def get_status(self,run_id):
        job=self._job(run_id)
        if job.exists():
            result=json.loads(job.read_text(encoding="utf-8"))
            status=result["status"]
            if status in {"starting","running"} and result.get("worker_pid"):
                if not process_alive(result["worker_pid"]):status="interrupted"
            log=self.config.paths.state/"logs"/(run_id+".log")
            tail=""
            if log.exists():
                with log.open("rb") as f:
                    f.seek(max(0,log.stat().st_size-2048))
                    tail=redact(f.read().decode("utf-8",errors="replace"),self.roots)
            return {"run_id":run_id,"case_id":result.get("case_id"),"status":status,"exit_code":result.get("exit_code"),"log_tail":tail,"error":redact(result.get("error",""),self.roots)}
        path=self._run(run_id)
        return {"run_id":run_id,"status":"complete" if (path/"analysis.db").is_file() else "missing","imported":True}

    def server_status(self):
        disk=shutil.disk_usage(self.config.paths.runs)
        memory=None
        meminfo=Path("/proc/meminfo")
        if meminfo.exists():
            memory={k:int(v.split()[0])*1024 for k,v in (s.split(":",1) for s in meminfo.read_text().splitlines()) if k in {"MemTotal","MemAvailable"}}
        from .rrudrok_cli import COMMANDS
        caps=self.capabilities()
        rrudrok={"schema_version":caps.get("schema_version"),"commands":len(caps.get("commands") or {})}
        if caps.get("commands"):
            rrudrok["missing"]=sorted(v for v in COMMANDS if v not in caps["commands"])
        elif caps.get("error"):
            rrudrok["error"]=caps["error"]
        return {"status":"ok","disk":{"total":disk.total,"free":disk.free,"used":disk.used},"memory":memory,
                "rrudrok":rrudrok,"jobs":self.list_runs()["runs"]}

    def _check_file(self,case_id):
        return confined(self.config.paths.state,self.config.paths.state/"checks"/(identifier(case_id)+".json"))

    def _check_record(self,case_id):
        """The last input check of this case (time and outcome), if one was run."""
        try:
            value=json.loads(self._check_file(case_id).read_text(encoding="utf-8"))
            return {"at":value.get("at"),"passed":value.get("passed")} if isinstance(value,dict) else None
        except (OSError,ValueError):
            return None

    def check_case(self,case_id):
        case=self._case(case_id)
        try:
            result=self.cli.check(case)
        except CLIError:
            atomic_json(self._check_file(case_id),{"at":time.time(),"passed":False})
            raise
        problems=isinstance(result,dict) and (result.get("valid") is False or result.get("ok") is False or bool(result.get("errors")))
        atomic_json(self._check_file(case_id),{"at":time.time(),"passed":not problems})
        return {"status":"ok","case_id":case_id,"check":redact(result,self.roots),"passed":not problems}

    def _request(self,action,details,private):
        token=secrets.token_urlsafe(24)
        with self.lock:self.pending[token]={"action":action,"details":details,"private":private,"expires":time.monotonic()+self.config.limits.approval_ttl_s}
        return {"status":"approval_required","approval":{"id":token,"action":action,"details":details}}

    def start_analysis(self,case_id,verify_hashes=False):
        if type(verify_hashes) is not bool:raise ValueError("verify_hashes must be boolean")
        case=self._case(case_id)
        existing=[r for r in self.list_runs()["runs"] if r.get("case_id")==case_id and r["status"] in {"starting","running","complete"}]
        if existing:return {"status":"existing_run","run":existing[-1]}
        check=self.check_case(case_id)
        fingerprint=self._fingerprint(case)
        return self._request("start_analysis",{"case_id":case_id,"check":check,"verify_hashes":verify_hashes,"estimated_time":"case-dependent; no measured estimate available"},{"case_id":case_id,"case_file":str(case),"verify_hashes":verify_hashes,"fingerprint":fingerprint})

    def approve(self,approval_id,approved:bool):
        if type(approved) is not bool:raise ValueError("Approval must be a human boolean")
        with self.lock:item=self.pending.pop(approval_id,None)
        if item is None:return {"status":"error","error":"Approval is unknown or already consumed"}
        if time.monotonic()>item["expires"]:return {"status":"expired"}
        if not approved:
            result={"status":"denied","action":item["action"]}
        else:
            try:
                with self.lock:
                    if item["action"]=="start_analysis":result=self._start(item["private"])
                    elif item["action"]=="cleanup":result=self._cleanup(item["private"])
                    elif item["action"]=="lookup_iocs":result=self._lookup(item["private"])
                    else:raise ValueError("Unknown approval action")
            except (ValueError,OSError,RuntimeError) as e:
                result={"status":"error","error":redact(str(e),self.roots)}
        self.audit.record("human_approval",{"action":item["action"],"approved":approved},result,status=result.get("status","ok"))
        return result

    def _start(self,p):
        if self._fingerprint(Path(p["case_file"]))!=p["fingerprint"]:raise ValueError("Inputs changed after preview; request approval again")
        existing=[r for r in self.list_runs()["runs"] if r.get("case_id")==p["case_id"] and r["status"] in {"starting","running","complete"}]
        if existing:return {"status":"existing_run","run":existing[-1]}
        run_id=identifier(p["case_id"]+"-"+datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")+"-"+secrets.token_hex(3))
        job=self._job(run_id)
        atomic_json(job,{**p,"run_id":run_id,"status":"starting","started_at":time.time()})
        args=[sys.executable,"-m","mcp_server.worker",str(self.config.source),run_id]
        options={"cwd":str(Path(__file__).resolve().parents[1]),"stdin":subprocess.DEVNULL,"stdout":subprocess.DEVNULL,"stderr":subprocess.DEVNULL,"shell":False}
        if os.name=="nt":options["creationflags"]=subprocess.CREATE_NO_WINDOW|subprocess.CREATE_NEW_PROCESS_GROUP
        else:options["start_new_session"]=True
        try:
            worker=subprocess.Popen(args,**options)
        except OSError:
            state=json.loads(job.read_text(encoding="utf-8"));state.update(status="failed",error="Unable to launch job worker");atomic_json(job,state)
            raise
        return {"status":"started","run_id":run_id,"case_id":p["case_id"]}

    def capabilities(self) -> dict:
        """What this rrudrok's `show` offers (`show capabilities --json`), read once.

        rr-agent's views that rrudrok does not have are refused with rrudrok's
        own words (unrecognized subcommand) before any query, and --pod/--node/
        --pid go only to commands that list them. An rrudrok without
        capabilities (before 27204e2) leaves the built-in list in place."""
        if getattr(self,"_caps",None) is None:
            try:
                caps=self.cli.capabilities()
            except (CLIError,AttributeError,ValueError,TypeError) as exc:
                caps={"commands":{},"error":error_text(str(exc))[:200]}
            if caps.get("commands") and hasattr(self.cli,"use_capabilities"):
                self.cli.use_capabilities(caps)
            self._caps=caps
        return self._caps

    def _check_view(self,view):
        commands=self.capabilities().get("commands") or {}
        if commands and view not in commands:
            raise CLIError(f"rrudrok has no `show {view}`: unrecognized subcommand '{view}'")

    def get_result(self,run_id,view="summary",limit=50,offset=0,**kwargs):
        if type(limit) is not int or not 1<=limit<=self.config.limits.max_rows:raise ValueError("Invalid row limit")
        if type(offset) is not int or not 0<=offset<=1000000:raise ValueError("Invalid offset")
        options = kwargs.get("option")
        option_arguments(view, options)
        socket_filters = view == "sockets" and "filters" in (options or ())
        status=self.get_status(run_id)
        if status["status"]!="complete":return {"status":"not_ready","run_id":run_id,"job_status":status["status"]}
        self._check_view(view)
        selector={**kwargs,"limit":limit,"offset":offset}
        path=self._run(run_id)
        unit=kwargs.pop("unit",None)
        if unit is not None and view!="code":raise ValueError("unit is only for the code view")
        if view=="code" and (kwargs.get("query") or unit):
            return self._code(run_id,path,kwargs,limit,offset,unit=unit)
        try:
            # Every row, so the digest counts the whole result (rrudrok JSON has
            # no totals); the shown page is cut from it afterwards.
            full=self.cli.show(path,view,limit=limit,offset=0,all=True,**kwargs)
            table=summarize(view,full,selector)
            shown=page(view,pod_part(full,kwargs.get("section")) if view=="pod" else full,offset,limit)
        except CLIError as exc:
            if "raw result limit" not in str(exc):raise
            # Too large to read whole: one page, and the digest says so.
            full=self.cli.show(path,view,limit=limit,offset=offset,**kwargs)
            shown=page(view,pod_part(full,kwargs.get("section")) if view=="pod" else full,0,limit)
            table={**summarize(view,full,selector),"partial":True}
        if view=="find":
            shown=self._find_values(shown)
        raw = full
        if socket_filters and not table.get("partial") and not (kwargs.get("pod") or kwargs.get("pid")):
            shown, resolved = self._filter_owners(path, full, shown)
            if resolved:
                raw = {"rows": full, "socket_entities": resolved}
        if view == "namespaces" and "host" in (options or ()) and kwargs.get("kind") == "net":
            shown, pod_rows = self._host_network_pods(path, shown, kwargs.get("node"))
            if pod_rows is not None:
                raw = {"rows": full, "pod_netns_observations": pod_rows}
        if (kwargs.get("kind") or kwargs.get("query")) and isinstance(full,list) and view!="find" and not socket_filters:
            # How many without the condition: "memfd 있어?" → 0 of 16, and a
            # kind the question did not ask for (11-30 EC2: "타임라인 보여 줘"
            # got kind=sandbox, 2 of 76) shows its whole count beside it.
            try:
                base=self.cli.show(path,view,limit=1,offset=0,all=True,**{k:v for k,v in kwargs.items() if k not in ("kind","query")})
                if isinstance(base,list):table["unfiltered_total"]=len(base)
            except (CLIError,ValueError):
                pass
        evidence=shape(run_id,view,shown,self.config.limits.result_bytes,self.roots,selector=selector,summary=table,raw=raw,
                       protect=shown_lists(view,selector))
        self.audit.save_evidence(evidence)
        return {"status":"ok","evidence":evidence}

    def _host_network_pods(self, path, shown, node):
        """Join saved pod and host network-namespace observations on the same node."""
        if not isinstance(shown, list) or not shown:
            return shown, None
        try:
            pods = self.cli.show(path, "pods", limit=1, offset=0, all=True, **({"node": node} if node else {}))
        except (CLIError, ValueError):
            return shown, None
        if not isinstance(pods, list):
            return shown, None
        by_namespace = {}
        sources = []
        for pod in pods:
            if not isinstance(pod, dict):
                continue
            uid, node_id, inode = (pod.get(k) for k in ("pod_uid", "node_id", "netns_inum"))
            label = pod_label(pod)
            if not label or not isinstance(uid, str) or not isinstance(node_id, str) or type(inode) is not int:
                continue
            by_namespace.setdefault((node_id, inode), {})[uid] = label
            sources.append({"pod_uid": uid, "node_id": node_id, "netns_inum": inode, "pod": label})
        out = []
        for row in shown:
            if not isinstance(row, dict) or row.get("ns_kind") != "net" or row.get("is_host_init") is not True:
                out.append(row)
                continue
            node_id, inode = row.get("node_id"), row.get("ns_inum")
            if not isinstance(node_id, str) or type(inode) is not int:
                out.append(row)
                continue
            matches = by_namespace.get((node_id, inode), {})
            out.append({**row, "matching_pods": list(matches.values())[:4], "matching_pod_count": len(matches)})
        return out, sources

    def _filter_owners(self, path, full, shown):
        """Attach corroborated owners to uncommon flat filter rows on this page."""
        lookup = getattr(self.cli, "socket_entity", None)
        if not callable(lookup) or not isinstance(full, list) or not isinstance(shown, list):
            return shown, []
        commands = self.capabilities().get("commands") or {}
        if commands and "entity" not in commands:
            return shown, []

        def fingerprint(row):
            if isinstance(row, dict) and type(row.get("insn_count")) is int:
                return str(row.get("filter_kind") or ""), row["insn_count"]
            return None

        frequencies = Counter(key for row in full if (key := fingerprint(row)) is not None)
        baseline = max(frequencies.values(), default=0)
        if not baseline:
            return shown, []
        results, cached, resolved = [], {}, []
        for row in shown:
            key = fingerprint(row)
            if key is None or not 0 < frequencies[key] < baseline:
                results.append(row)
                continue
            node, address = row.get("node_id"), row.get("sock_addr")
            if not isinstance(node, str) or not isinstance(address, str):
                results.append(row)
                continue
            identity = (node, address)
            if identity not in cached and len(cached) < 4:
                cached[identity] = []
                try:
                    detail = lookup(path, address, node=node)
                except (CLIError, ValueError):
                    detail = None
                entity = detail.get("entity") if isinstance(detail, dict) and detail.get("entity_kind") == "socket" else None
                if isinstance(entity, dict) and (entity.get("node_id"), entity.get("sock_addr")) == identity:
                    owners = entity.get("owners")
                    if isinstance(owners, list):
                        safe = [
                            {key: owner[key] for key in ("process_key", "fd", "host_pid", "pod_uid", "comm", "pod_name")
                             if key in owner}
                            for owner in owners if isinstance(owner, dict)
                            and (owner.get("node_id"), owner.get("sock_addr")) == identity
                        ][:4]
                        if safe:
                            cached[identity] = safe
                            resolved.append(detail)
            owners = cached.get(identity)
            results.append({**row, "owners": owners} if owners else row)
        return results, resolved

    # find hits whose matched text is a name or a path, not a payload: shown as
    # "matched" (still string-redacted). Other previews stay masked.
    _FIND_PLAIN=frozenset({"process","file","drift_file","drift","socket","pod","code_unit","indicator",
                           "peer_relation","host_access","goroutine","node"})

    @classmethod
    def _find_values(cls,rows):
        if not isinstance(rows,list):return rows
        out=[]
        for row in rows:
            if isinstance(row,dict) and str(row.get("entity_kind")) in cls._FIND_PLAIN and "preview" in row:
                row={("matched" if k=="preview" else k):v for k,v in row.items()}
            out.append(row)
        return out

    # Pseudocode kept for one function: lines and bytes (the envelope is 12 KB).
    CODE_LINES,CODE_BYTES,CODE_LINE_CHARS=120,6500,160

    def _code(self,run_id,path,kwargs,limit,offset,unit=None):
        """`code` with a function name (or address): that function's code when
        it is one function, else the matching functions as rows.

        The same name is in several processes (RS01 12-02: main.main in
        stratum_pool, stratum_miner, peirates, api_gateway), and `show code
        main.main` picks one of them silently, so rr-agent lists the
        candidates and the question (or #n) chooses. A word that is no
        function but a process name (irc_bioset) lists that process's functions."""
        query=kwargs.get("query") or ""
        scope={k:kwargs[k] for k in ("pod","pid","node") if kwargs.get(k) is not None}
        selector={**kwargs,"limit":limit,"offset":offset,**({"unit":unit} if unit else {})}
        exact,note,rows=[],None,[]
        if unit:
            unit={"unit_id":unit,"host_pid":kwargs.get("pid")}
        elif query.lower().startswith("0x"):
            unit={"unit_id":query,"host_pid":kwargs.get("pid")}
        else:
            listed=self.cli.show(path,"code",limit=1,offset=0,all=True,query=query,kind=kwargs.get("kind"),**scope)
            rows=[r for r in listed if isinstance(r,dict)] if isinstance(listed,list) else []
            low=query.lower()
            exact=[r for r in rows if str(r.get("name") or "").lower()==low or r.get("unit_id")==query]
            if not rows:
                every=self.cli.show(path,"code",limit=1,offset=0,all=True,kind=kwargs.get("kind"),**scope)
                rows=[r for r in every if isinstance(r,dict) and low in
                      (str(r.get("comm") or "").lower(),Path(str(r.get("module_path") or "")).name.lower())] \
                     if isinstance(every,list) else []
                note="process" if rows else None
            chosen=exact or rows
            if len(chosen)==1 and note is None:
                unit=chosen[0]
        if unit is None:
            if note!="process" and len(exact)>1:
                rows=exact  # counted and listed: the candidates, not every match of the word
            table={**summarize("code",rows,selector),"query":query}
            if note=="process":
                table["process_functions"]=True
            elif len(exact)>1:
                table["same_name"]=len(exact)
            evidence=shape(run_id,"code",page("code",rows,offset,limit),self.config.limits.result_bytes,self.roots,
                           selector=selector,summary=table,raw=rows)
            self.audit.save_evidence(evidence)
            return {"status":"ok","evidence":evidence}
        pid=unit.get("host_pid") if type(unit.get("host_pid")) is int else None
        detail=self.cli.code_unit(path,str(unit["unit_id"]),view="pseudocode",
                                  pid=pid,pod=None if pid else scope.get("pod"),node=scope.get("node"))
        compact=self.code_detail(detail)
        evidence=shape(run_id,"code",compact,self.config.limits.result_bytes,self.roots,selector=selector,
                       summary=summarize("code",compact,selector),raw=detail)
        self.audit.save_evidence(evidence)
        return {"status":"ok","evidence":evidence}

    @classmethod
    def code_detail(cls,detail) -> dict:
        """One function for the screen: who it is, its pseudocode (bounded),
        what it calls, its strings and who calls it. No disassembly."""
        detail=detail if isinstance(detail,dict) else {}
        unit=detail.get("unit") if isinstance(detail.get("unit"),dict) else {}
        flow=detail.get("flow") if isinstance(detail.get("flow"),dict) else {}
        lines,used=[],0
        text=flow.get("pseudocode_text") if isinstance(flow.get("pseudocode_text"),str) else ""
        every=text.splitlines()
        for line in every[:cls.CODE_LINES]:
            line=line if len(line)<=cls.CODE_LINE_CHARS else line[:cls.CODE_LINE_CHARS-1]+"…"
            used+=len(line.encode("utf-8"))+1
            if used>cls.CODE_BYTES:break
            lines.append(line)
        calls={}
        for call in flow.get("calls") or []:
            if isinstance(call,dict):
                name=call.get("target_name") or call.get("target")
                if isinstance(name,str) and name:calls[name]=calls.get(name,0)+1
        literals=[l.get("text") for l in flow.get("literals") or [] if isinstance(l,dict) and isinstance(l.get("text"),str) and l["text"].strip()]
        callers=[e.get("caller_name") for e in detail.get("incoming_edges") or [] if isinstance(e,dict) and isinstance(e.get("caller_name"),str)]
        keep=("unit_id","name","comm","host_pid","pod_name","pod_namespace","pod_uid","module_path","kind","dialect","start_addr","end_addr",
              "source_file","source_line","status")
        return {"unit":{k:unit.get(k) for k in keep if unit.get(k) is not None},
                "status":flow.get("status"),"mode":flow.get("pseudocode_mode"),"instruction_count":flow.get("instruction_count"),
                "pseudocode":lines,"pseudocode_lines":len(every),
                "calls":[{"name":n,"count":c} for n,c in sorted(calls.items(),key=lambda kv:-kv[1])[:15]],"call_count":len(calls),
                "literals":[l[:80] for l in literals[:12]],"literal_count":len(literals),
                "callers":list(dict.fromkeys(callers))[:8],"incoming":len(detail.get("incoming_edges") or []),
                "issues":[str(i)[:120] for i in (flow.get("issues") or [])[:4]]}

    # Lists inside dict-shaped results that find_rows searches.
    _DICT_LISTS={}

    @staticmethod
    def _field(row,dotted):
        for part in str(dotted).split("."):
            row=row.get(part) if isinstance(row,dict) else None
        return row

    @staticmethod
    def _matches(value,wanted):
        if isinstance(wanted,list):
            return any(Service._matches(value,w) for w in wanted)
        if isinstance(value,list):
            return any(Service._matches(v,wanted) for v in value)
        if isinstance(wanted,bool) or isinstance(value,bool):
            return value is wanted
        if isinstance(wanted,(int,float)) and isinstance(value,(int,float)):
            return value==wanted
        if value is None:
            return False
        return str(wanted).lower() in str(value).lower()

    def find_rows(self,run_id,view,where=None,fields=None,limit=20,**selectors):
        """Search EVERY row of one view on the server; return only the matches.

        get_result shows the first page of a view (10-30 rows inside 12 KB).
        CodeAct used to judge from that page ("수상한 프로세스와 이어지는
        변조 흔적" looked only at the first rows). Here code reads the whole
        rrudrok result, filters it by exact fields, and the model sees the
        matches and the counts, never the unread rest (12-01)."""
        if where is not None and (not isinstance(where,dict) or len(where)>6 or not all(isinstance(k,str) and 0<len(k)<=64 for k in where)):
            raise ValueError("where must map up to 6 field names to values")
        if fields is not None and (not isinstance(fields,list) or len(fields)>12 or not all(isinstance(f,str) and 0<len(f)<=64 for f in fields)):
            raise ValueError("fields must list up to 12 field names")
        if type(limit) is not int or not 1<=limit<=50:raise ValueError("Invalid row limit")
        option_arguments(view, selectors.get("option"))
        status=self.get_status(run_id)
        if status["status"]!="complete":return {"status":"not_ready","run_id":run_id,"job_status":status["status"]}
        self._check_view(view)
        path=self._run(run_id)
        full=self.cli.show(path,view,limit=1,offset=0,all=True,**selectors)
        if isinstance(full,list):
            rows=[(view,r) for r in order(view,full) if isinstance(r,dict)]
        elif isinstance(full,dict):
            section=selectors.get("section")
            keys=[k for s in str(section).split(",") for k in POD_LISTS.get(s,())] if view=="pod" and section else \
                 list(ALL_POD_LISTS) if view=="pod" else list(self._DICT_LISTS.get(view,()))
            rows=[]
            for key in keys:
                value=self._field(full,key)
                if isinstance(value,list):
                    rows.extend((key,r) for r in order(key,value) if isinstance(r,dict))
        else:
            rows=[]
        if view in {"buffers", "carved", "objects"}:
            # Apply the same metadata projection before search, so a where
            # predicate or selected field cannot disclose raw payload contents.
            rows = [(name, view_metadata(view, row, selectors)) for name, row in rows]
        where=where or {}
        matched=[(name,r) for name,r in rows if all(self._matches(self._field(r,k),v) for k,v in where.items())]
        def project(name,row):
            out={k:self._field(row,k) for k in fields} if fields else dict(row)
            if name!=view:out["_list"]=name
            return out
        shown=[project(n,r) for n,r in matched[:limit]]
        selector={**selectors,"where":where,"fields":fields or [],"limit":limit}
        table={"total":len(matched),"scanned":len(rows)}
        evidence=shape(run_id,view,shown,self.config.limits.result_bytes,self.roots,selector=selector,summary=table,raw=full)
        self.audit.save_evidence(evidence)
        return {"status":"ok","evidence":evidence,"matched":len(matched),"scanned":len(rows)}

    def list_pods(self,run_id):
        """Every pod of a run with its UID: names repeat (a dead pod and its
        replacement), so the agent selects pods by UID."""
        status=self.get_status(run_id)
        if status["status"]!="complete":return {"status":"not_ready","run_id":run_id,"job_status":status["status"]}
        rows=self.cli.show(self._run(run_id),"pods",limit=1,offset=0,all=True)
        pods=[]
        for row in order("pods",rows if isinstance(rows,list) else []):
            if not isinstance(row,dict) or not isinstance(row.get("pod_uid"),str):continue
            pods.append({"uid":row["pod_uid"],"label":pod_label(row),"state":row.get("state"),
                         "dumps":row.get("target_dump_count") if type(row.get("target_dump_count")) is int else 0,
                         "live":row.get("live_proc_count") if type(row.get("live_proc_count")) is int else 0,
                         "node":row.get("node_name")})
        pods,truncated=bounded(redact(pods,self.roots),max(self.config.limits.result_bytes,32000))
        return {"status":"ok","run_id":run_id,"pods":pods,"truncated":truncated}

    def get_evidence(self,run_id,evidence_id=None):
        self._run(run_id)
        rows=self.audit.evidence(run_id)
        if evidence_id:rows=[r for r in rows if r["id"]==evidence_id]
        rows,truncated=bounded(rows,self.config.limits.result_bytes)
        return {"status":"ok","run_id":run_id,"evidence":rows,"truncated":truncated}

    def get_audit(self,run_id=None,limit=100):
        if run_id:identifier(run_id)
        if type(limit) is not int or not 1<=limit<=100:raise ValueError("Invalid audit limit")
        rows,truncated=bounded(self.audit.list(run_id,limit),self.config.limits.result_bytes)
        return {"status":"ok","records":rows,"truncated":truncated}

    def _cleanup_plan(self,target):
        if target not in {"logs","reports"}:raise ValueError("Only agent logs or reports may be cleaned; runs and dumps are never cleanup targets")
        root=self.config.paths.state/"logs" if target=="logs" else self.config.paths.reports
        root.mkdir(exist_ok=True)
        active={r["run_id"]+".log" for r in self.list_runs()["runs"] if r["status"] in {"starting","running"}}
        files=[]
        for path in sorted(root.iterdir()):
            if path.name in active:continue
            checked=confined(root,path,must_exist=True)
            if checked.is_file():
                st=checked.stat();files.append({"name":checked.name,"size":st.st_size,"mtime_ns":st.st_mtime_ns,"sha256":hashlib.sha256(checked.read_bytes()).hexdigest()})
        return {"target":target,"files":files,"bytes":sum(f["size"] for f in files)}

    def cleanup(self,target,dry_run=True):
        if type(dry_run) is not bool:raise ValueError("dry_run must be boolean")
        plan=self._cleanup_plan(target)
        if dry_run:return {"status":"preview","plan":plan}
        return self._request("cleanup",plan,plan)

    def _cleanup(self,plan):
        if self._cleanup_plan(plan["target"])!=plan:raise ValueError("Cleanup targets changed; preview again")
        root=self.config.paths.state/"logs" if plan["target"]=="logs" else self.config.paths.reports
        # Reversible local quarantine; never recursive deletion.
        trash=self.config.paths.state/"trash"/secrets.token_hex(12)
        trash.mkdir(parents=True)
        for entry in plan["files"]:
            source=confined(root,root/entry["name"],must_exist=True)
            source.replace(trash/source.name)
        return {"status":"ok","quarantined":len(plan["files"]),"recovery_id":trash.name}

    # Views that carry endpoints, URIs and file hashes. Secrets are never scanned.
    # rrudrok 27204e2 keeps its own indicators (IP, domain, URL, SHA-256 of
    # dropped files); the whole drift list is not scanned: its 442 host config
    # files made 59 "public hashes" on RS01 (12-02). Drift rows on a screen
    # the analyst opened still count (stored evidence).
    IOC_VIEWS=("indicators","sessions","between")

    def extract_iocs(self,run_id):
        """Public indicators of the whole run, not only of screens already viewed.

        Before 12-01 this read only stored evidence, i.e. the shown pages
        (10 rows of each screen the analyst had opened). Now every IOC view
        is read whole here (rrudrok --all; never sent to the model), and the
        indicators are stored as one evidence record so a later lookup can
        only send values that were observed."""
        from .ioc import extract_iocs, private_ips
        path=self._run(run_id)
        found,scanned,failed,private=[],[],[],{}
        for view in self.IOC_VIEWS:
            try:
                raw=self.cli.show(path,view,limit=1,offset=0,all=True)
            except CLIError:
                failed.append(view)
                continue
            scanned.append(view)
            clean=redact(raw,self.roots)
            for item in extract_iocs([{"id":view,"data":clean}]):
                field={"ip":"ip","domain":"domain"}.get(item["type"],item["type"])
                found.append({"source_view":view,field:item["value"]})
            for ip in private_ips(clean):
                private[ip]=private.get(ip,0)+1
        if found:
            evidence=shape(run_id,"ioc_scan",found,self.config.limits.result_bytes*4,self.roots,selector={"views":scanned})
            self.audit.save_evidence(evidence)
        items=extract_iocs(self.audit.evidence(run_id))
        return {"status":"ok","run_id":run_id,"items":items,"scanned":scanned,"failed":failed,
                "private_ips":dict(sorted(private.items(),key=lambda kv:-kv[1])[:8]),"private_ip_count":len(private)}

    def lookup_iocs(self,run_id,items):
        from .ioc import extract_iocs
        self._run(run_id)
        allowed=extract_iocs(self.audit.evidence(run_id))
        if not isinstance(items,list) or not items or len(items)>100:raise ValueError("Choose 1..100 observed indicators")
        selected=[]
        for item in items:
            matches=[i for i in allowed if i["type"]==item.get("type") and i["value"]==item.get("value")]
            if not matches:raise ValueError("IOC must be an observed public indicator")
            if matches[0] not in selected:selected.append(matches[0])
        return self._request("lookup_iocs",{"run_id":run_id,"destination":"Configured VirusTotal / AbuseIPDB / MalwareBazaar APIs","items":selected},{"run_id":run_id,"items":selected})

    def _lookup(self,p):
        from .ioc import IOCClient
        result=IOCClient().lookup(p["items"])
        result=redact(result,self.roots)
        self.audit.save_iocs(p["run_id"],result)
        return {"status":"ok","results":result}

    def build_report(self,run_id,format="pdf",summary_text=""):
        from .report import ReportBuilder
        self._run(run_id)
        evidence=self.audit.evidence(run_id)
        if not evidence:raise ValueError("Query evidence before creating a report")
        builder=ReportBuilder(self.config.paths.reports)
        return {"status":"ok",**builder.build(run_id,evidence,summary_text,format,audit=self.audit.list(run_id),iocs=self.audit.iocs(run_id))}

    def list_reports(self,run_id):
        identifier(run_id)
        files=[]
        for p in sorted(self.config.paths.reports.glob(run_id+"-*")):
            if p.is_file():files.append({"filename":p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest(),"size":p.stat().st_size})
        return {"status":"ok","reports":files}

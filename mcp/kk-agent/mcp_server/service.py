from __future__ import annotations

from collections import Counter
import hashlib
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .audit import AuditStore
from .code_flow import project_code_flow
from .config import Config, confined, identifier
from .digest import (
    ALL_POD_LISTS, POD_LISTS, is_saved_reputation_view, native_pod_counts, order, page, pod_label,
    pod_part, shown_lists, summarize,
)
from .rrudrok_cli import CLIError, CLITimeout, GLOBAL_FILTERS, SHOW_FILTERS, RrudrokCLI, error_text, option_arguments, selector
from .shaping import bounded, canonical, digest, redact, shape, view_metadata


TOOL_ARGUMENTS = {
    "list_dumps": set(), "list_runs": set(), "server_status": set(),
    "check_case": {"case_id"}, "start_analysis": {"case_id","verify_hashes","fresh"},
    "get_status": {"run_id"}, "list_pods": {"run_id"},
    "get_result": {"run_id","view","pod","kind","query","section","option","limit","offset","budget","pid","node","detail","unit",
                   "process_comm",*SHOW_FILTERS},
    "find_rows": {"run_id","view","where","fields","limit","offset","budget","pod","kind","query","section","option","pid",
                  "node",*SHOW_FILTERS},
    "get_audit": {"run_id","limit"}, "cleanup": {"target","dry_run"},
    "extract_iocs": {"run_id"}, "lookup_iocs": {"run_id","items"},
    "get_evidence": {"run_id","evidence_id"},
    "build_report": {"run_id","format","summary_text"}, "list_reports": {"run_id"},
}
APP_READ_ARGUMENTS = {
    "process_session_fragments": {"run_id", "pid", "process_name", "node", "process_key", "pod", "preview"},
    "process_behavior": {"run_id", "owners"},
}

PAGE_ROWS = 128
# Rows one find_rows call may hand back (the size budget decides what is shown).
MAX_FIND_ROWS = 100000
# Bytes of rows one call may hand back when the caller asks for more than limits.result_bytes.
MAX_FIND_BYTES = 2 * 1024 * 1024
# The largest page rrudrok show hands back (rrudrok_cli: --limit 1..1000).
MAX_PAGE_ROWS = 1000

# Pod lists need rrudrok's enrichment profile, and pod dossiers and function
# details are item-shaped. Socket-filter rarity also uses the whole list.
PAGED_VIEWS = frozenset(GLOBAL_FILTERS) - {"summary", "pods", "pod", "flow"}
_NATIVE_DESTINATION_BUCKETS = 100
_SHOWN_DESTINATION_BUCKETS = 10


def _native_destination_counts(page):
    """Keep exact matching totals and a bounded set of native per-IP counts."""
    counts = page.get("destination_counts") or {}
    if not isinstance(counts, dict):
        return None
    total = page["total"]
    unique, buckets, complete = (counts.get(key) for key in ("unique_total", "buckets", "complete"))
    if (type(unique) is not int or not 0 <= unique <= total or not isinstance(buckets, list)
            or len(buckets) != min(unique, _NATIVE_DESTINATION_BUCKETS)
            or complete is not (len(buckets) == unique)):
        return None
    ips, checked = set(), []
    for bucket in buckets:
        if not isinstance(bucket, dict):
            return None
        address, count = bucket.get("destination_ip"), bucket.get("count")
        if not isinstance(address, str) or len(address) > 45 or "%" in address or type(count) is not int or count < 1:
            return None
        try:
            parsed = ip_address(address)
        except ValueError:
            return None
        if parsed in ips:
            return None
        ips.add(parsed)
        checked.append({"destination_ip": address, "count": count})
    matched = sum(bucket["count"] for bucket in checked)
    if (complete and matched != total) or (not complete and matched + unique - len(checked) > total):
        return None
    shown = checked[:_SHOWN_DESTINATION_BUCKETS]
    return {"unique_total": unique, "buckets": shown, "complete": len(shown) == unique}

NODE_FIELDS = frozenset({"node", "node_id", "node_name"})
POD_FIELDS = frozenset({"pod_uid", "pod_name", "pod_namespace"})
PROCESS_FIELDS = frozenset({"process_key", "host_pid", "comm"})
PROCESS_VIEWS = frozenset({"processes", "threads", "anomalies", "vmas", "open-files", "sockets", "buffers",
                           "host-accesses", "carved", "code", "goroutines", "objects", "bindings", "sessions", "drift", "indicators"})
POD_IDENTITY_VIEWS = PROCESS_VIEWS | {"pods", "secrets"}
ROW_FIELDS = {view: frozenset(names.split()) for view, names in {
    "nodes": "node_id node_name kernel_release capture_policy kernel_status runtime_status overall_status pod_count process_count capture_started_at capture_ended_at",
    "inputs": "input_id input_kind path sha256 byte_size size_bytes status source_kind",
    "coverage": "subsystem state status coverage_state detail reason source_kind input_id",
    "diagnostics": "severity code phase subsystem source_kind input_id",
    "pods": "namespace name state lifecycle pod_ip node_id target_dump_count live_proc_count workload_stem",
    "processes": "process.host_pid process.comm process.exe_path process.exec_layer process.exec_backing_path process_key pid host_ppid ppid exe_path exec_layer exec_backing_path spoofed_comm lifecycle parent_process_key parent_comm start_time_ns end_time_ns uid gid euid cap_effective",
    "threads": "thread_key tid tgid syscall_name syscall_number thread_state exe_path",
    "anomalies": "anomaly_kind kind severity address path",
    "vmas": "vma_id start_va end_va start_addr end_addr path perms flags file_offset inode_addr inode_number unlinked is_anonymous is_exec is_executable is_writable inode",
    "namespaces": "ns_kind ns_inum ns_addr ns_type kind is_host is_host_init host process_count owner_userns_inum affected_pod_uids",
    "open-files": "file_id fd file_kind kind path unlinked sock_addr inode inode_number mode flags",
    "files": "file_id path fs_type inode inode_number size_bytes cached_pages cached_page_count cached_bytes unlinked status",
    "pipes": "pipe_id pipe_addr inode inode_number fd size_bytes kind",
    "sockets": "sock_addr src_ip dst_ip src_port dst_port protocol family state fd file_addr inode_number netns_inum unix_path peer_sk_addr is_timewait attributed_pod_uid attribution_basis bytes_sent bytes_received has_ktls owners owners.host_pid owners.comm owners.pod_uid owners.pod_name owners.process_key owners.fd filter_index filter_kind insn_count content_sha256",
    "conntrack": "ct_addr netns_inum zone_id protocol orig_src_ip orig_src_port orig_dst_ip orig_dst_port reply_src_ip reply_src_port reply_dst_ip reply_dst_port status_bits translated",
    "neighbors": "neigh_addr netns_inum family ip ip_addr lladdr mac mac_addr state device dev_name iface interface",
    "buffers": "buffer_id buffer_kind direction temporal_state byte_length content_preview",
    "host-accesses": "access_id access_kind severity path target_path source_path fd",
    "log": "seq level facility timestamp timestamp_utc order_ns",
    "carved": "carve_id artifact_kind byte_length content_preview",
    "code": "unit_id target_id input_id name kind dialect module_path start_addr end_addr source_file source_line status detail_sha256 outgoing_edge_count incoming_edge_count",
    "goroutines": "goid state status status_label waitreason function top_function stack_top target_id",
    "objects": "object_id type_name object_kind category content_preview target_id",
    "bindings": "binding_id target_id runtime_family object_id object_key object_type handle_type binding_kind resource_kind resource_id resource_key relation_kind relation socket_addr sock_addr file_id file_path path fd match_basis confidence local_endpoint remote_endpoint",
    "secrets": "secret_id secret_kind origin_source key_sha256 key_label token_id jwt_service_account sighting_count cross_pod cross_node",
    "sessions": "session_id target_id source_kind protocol direction temporal_state fd sock_addr local_endpoint remote_endpoint remote_ip method host_header path_or_uri status_code tls_sni tls_cipher decrypted byte_length content_sha256",
    "between": "relation_id relation_kind tier flow_category src_node_id dst_node_id src_pod_uid dst_pod_uid src_pod_name dst_pod_name src_process_key dst_process_key src_pid dst_pid src_endpoint dst_endpoint service_vip protocol state confidence",
    "drift": "drift_id drift_kind backing_source file_id path fs_type size_bytes recovered_bytes unlinked sha256 content_sha256 decrypted_sha256 decrypted_status lifecycle",
    "diff": "diff_id diff_category category severity workload_stem baseline_pod_uid candidate_pod_uid",
    "indicators": "indicator_id indicator_kind indicator_value ip_scope occurrence_count source_tables kind value source_kind source_view source_id session_id content_sha256",
    "activities": "activity_id subject_kind subject_id subject_label subject_pod_uid verb object_kind object_id object_label object_pod_uid dst_node_id temporal_state certainty order_ns time_basis session_id content_sha256 data_bytes data_buffer_id",
    "timeline": "entry_kind temporal_state order_ns time_basis timestamp_utc entity_kind entity_id verb subject_label object_label content_sha256",
    "find": "entity_kind entity_id rank source_kind",
}.items()}
POD_VIEW_ALIASES = {"peer_relations": "between", "drift_files": "drift", "host_accesses": "host-accesses",
                    "replica_differences": "diff", "tty_buffers": "buffers"}
IP_FIELDS = frozenset({"src_ip", "dst_ip", "orig_src_ip", "orig_dst_ip", "reply_src_ip", "reply_dst_ip", "remote_ip", "ip", "ip_addr"})
ADDRESS_FIELDS = frozenset({"sock_addr", "socket_addr", "peer_sk_addr", "ct_addr", "neigh_addr", "file_addr", "vma_addr", "pipe_addr", "ns_addr", "start_addr", "end_addr", "start_va", "end_va", "inode_addr"})
HIDDEN_SEARCH_FIELDS = frozenset({"content_preview"})
ROW_OPERATORS = {
    "eq": frozenset({"path", "object_label", "verb", "subject_pod_uid", "node_id", "process_key", "comm",
                     "owners.pod_uid", "owners.host_pid", "owners.process_key"}),
    "under": frozenset({"path", "object_label"}),
    "basename": frozenset({"path", "object_label"}),
    "ne": frozenset({"state"}),
    "endpoint_ip": frozenset({"object_label"}),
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
            allowed = TOOL_ARGUMENTS.get(name, APP_READ_ARGUMENTS.get(name))
            if allowed is None or not isinstance(arguments,dict):
                raise ValueError("Unknown tool")
            if set(arguments)-allowed:
                raise ValueError("Unsupported tool arguments")
            started=time.monotonic()
            result=getattr(self,name)(**arguments)
            audit_result = result
            if name == "process_session_fragments":
                audit_result = {key: value for key, value in result.items() if key != "analyst_previews"}
            self.audit.record(name,redact(arguments,self.roots),audit_result,status=result.get("status","ok") if isinstance(result,dict) else "ok",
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
        if (not isinstance(data, dict) or data.get("version") != 1
                or not isinstance(data.get("nodes"), list) or not data["nodes"]):
            raise ValueError("The selected JSON is not an rrudrok case file")
        # An explicit file can point to newly collected inputs at the same path.
        # A new selection must reach the ordinary input check and job approval.
        case_id = "local-" + secrets.token_hex(12)
        self.config.cases[case_id] = case
        if case not in self.roots:
            self.roots.append(case)
        self._remember_inputs(case)
        return {"status": "ok", "case_id": case_id}

    def select_run_dir(self, path):
        """Trust a local result folder (or analysis.db path) chosen in the terminal for this session."""
        target = Path(path).resolve(strict=True)
        if target.is_file() and target.name == "analysis.db":
            target = target.parent
        db = target / "analysis.db"
        if not target.is_dir() or not db.is_file():
            raise ValueError("Select a result directory containing analysis.db")
        for existing_id, existing_path in self.config.runs.items():
            try:
                if Path(existing_path).resolve() == target:
                    return {"status": "ok", "run_id": existing_id}
            except OSError:
                pass
        try:
            if target.parent == self.config.paths.runs.resolve():
                return {"status": "ok", "run_id": identifier(target.name)}
        except (OSError, ValueError):
            pass
        run_id = "local-" + secrets.token_hex(12)
        self.config.runs[run_id] = target
        if target not in self.roots:
            self.roots.append(target)
        return {"status": "ok", "run_id": run_id}

    @staticmethod
    def _fingerprint(case_file):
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
        try:
            path=confined(self.config.paths.runs,self.config.paths.runs/run_id,must_exist=True)
        except FileNotFoundError:
            raise ValueError(f"분석 결과 '{run_id}'을(를) 찾을 수 없습니다.") from None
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
            return {"run_id":run_id,"case_id":result.get("case_id"),"status":status,"exit_code":result.get("exit_code"),"log_tail":tail,"error":redact(result.get("error",""),self.roots),
                    **({"wait_message":result["wait_message"]} if status=="starting" and result.get("wait_message") else {})}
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

    def _matching_run(self, request):
        matches = []
        for path in self.jobs.glob("*.json"):
            job = json.loads(path.read_text(encoding="utf-8"))
            if job.get("case_file"):
                if Path(job["case_file"]) != Path(request["case_file"]):
                    continue
            elif job.get("case_id") != request["case_id"]:
                continue
            if job.get("fingerprint") and job["fingerprint"] != request["fingerprint"]:
                continue
            if request["verify_hashes"] and not job.get("verify_hashes"):
                continue
            status = self.get_status(path.stem)
            started = job.get("started_at", 0)
            if status["status"] in {"starting", "running"} or (
                    status["status"] == "complete" and started >= request["reuse_since"]):
                matches.append((started, path.stem, status))
        if matches:
            return {"status": "existing_run", "run": max(matches)[2]}

    def start_analysis(self,case_id,verify_hashes=False,fresh=False):
        if type(verify_hashes) is not bool:raise ValueError("verify_hashes must be boolean")
        if type(fresh) is not bool:raise ValueError("fresh must be boolean")
        reuse_since = time.time() if fresh else 0
        case=self._case(case_id)
        request = {"case_id": case_id, "case_file": str(case), "verify_hashes": verify_hashes,
                   "fingerprint": self._fingerprint(case), "reuse_since": reuse_since}
        existing = self._matching_run(request)
        if existing:
            return existing
        check=self.check_case(case_id)
        if not check.get("passed"):
            return check
        return self._request("start_analysis",{"case_id":case_id,"check":check,"verify_hashes":verify_hashes,"estimated_time":"case-dependent; no measured estimate available"},request)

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
            except (ValueError,OSError,RuntimeError,sqlite3.Error) as e:
                result={"status":"error","error":redact(str(e),self.roots)}
        self.audit.record("human_approval",{"action":item["action"],"approved":approved},result,status=result.get("status","ok"))
        return result

    def _start(self,p):
        if self._fingerprint(Path(p["case_file"]))!=p["fingerprint"]:raise ValueError("Inputs changed after preview; request approval again")
        # Serialize the short check-and-launch step across independent CLI sessions.
        with self.audit.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            existing = self._matching_run(p)
            return existing or self._launch(p)

    def _launch(self,p):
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

    def _native_page(self, path, view, offset, count, *, deadline=None, **selectors):
        # An injected/legacy CLI without this method retains its existing data contract.
        paged = view in PAGED_VIEWS or (view == "pods" and "group_namespace" in (selectors.get("option") or ()))
        if not paged or not callable(getattr(type(self.cli), "show_page", None)):
            return None
        if view == "sockets" and "filters" in (selectors.get("option") or ()):
            return None
        while True:
            try:
                response = self.cli.show_page(path, view, offset=offset, limit=count, **selectors,
                                              **self._scan_timeout(deadline))
            except CLIError as exc:
                if count == 1 or "raw result limit" not in str(exc):
                    raise
                count = max(1, count // 2)
            else:
                break
        if not isinstance(response, dict) or "items" not in response:
            return None
        items, total = response.get("items"), response.get("total")
        if (not isinstance(items, list) or type(total) is not int or total < 0
                or response.get("offset") != offset or type(response.get("has_more")) is not bool
                or len(items) > count or offset + len(items) > max(total, offset)
                or response["has_more"] != (offset + len(items) < total)
                or (response["has_more"] and not items)):
            raise CLIError("rrudrok returned inconsistent pagination metadata")
        return response

    def _scan_timeout(self, deadline):
        if deadline is None or not isinstance(self.cli, RrudrokCLI):
            return {}
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise CLITimeout("rrudrok query timed out")
        return {"_timeout_s": seconds}

    def _scan_list(self, path, view, **selectors):
        """Read every page (12-08: a 4-second, 2048-row bound left most searches partial).

        Each rrudrok call keeps its own timeout (limits.query_timeout_s); a call
        that times out leaves the scan partial, and completeness stays explicit.
        The pages end: rrudrok's total is fixed and every page with more to
        come has rows (checked in _native_page)."""
        try:
            first = self._native_page(path, view, 0, PAGE_ROWS, **selectors)
            if first is None:
                # Older wrappers carry no paging metadata. Other legacy failures
                # still surface as errors.
                return self.cli.show(path, view, limit=1, offset=0, all=True, **selectors), True
        except CLITimeout:
            return [], False
        rows = list(first["items"])
        response = first
        while response["has_more"]:
            try:
                response = self._native_page(path, view, len(rows), PAGE_ROWS, **selectors)
            except CLITimeout:
                return rows, False
            if response is None or response["total"] != first["total"]:
                raise CLIError("rrudrok list changed while querying")
            rows.extend(response["items"])
        return rows, not response["has_more"]

    def get_result(self,run_id,view="summary",limit=50,offset=0,process_comm=None,budget=None,**kwargs):
        """One page of a screen. budget (bytes) lets a caller that reads the rows
        itself (the answer model, 12-08) take a rrudrok page of up to 1000 rows
        instead of limits.max_rows rows in limits.result_bytes."""
        if budget is not None and (type(budget) is not int or not 1024 <= budget <= MAX_FIND_BYTES):
            raise ValueError("Invalid result budget")
        most = MAX_PAGE_ROWS if budget is not None else self.config.limits.max_rows
        if type(limit) is not int or not 1<=limit<=most:raise ValueError("Invalid row limit")
        if type(offset) is not int or not 0<=offset<=1000000:raise ValueError("Invalid offset")
        options = kwargs.get("option")
        option_arguments(view, options, **{key: kwargs[key] for key in SHOW_FILTERS if key in kwargs})
        if kwargs.get("value_match") is not None and not kwargs.get("query"):
            raise ValueError("value_match requires an indicator query")
        socket_filters = view == "sockets" and "filters" in (options or ())
        status=self.get_status(run_id)
        if status["status"]!="complete":return {"status":"not_ready","run_id":run_id,"job_status":status["status"]}
        self._check_view(view)
        requested={**kwargs,"limit":limit,"offset":offset}
        path=self._run(run_id)
        unit=kwargs.pop("unit",None)
        if unit is not None and view!="code":raise ValueError("unit is only for the code view")
        if process_comm is not None:
            if view != "code":
                raise ValueError("process_comm is only for the code view")
            selector(process_comm, "process_comm")
        if view=="code" and (kwargs.get("query") or unit or process_comm):
            return self._code(run_id,path,kwargs,limit,offset,unit=unit,process_comm=process_comm)
        if view == "pods" and "group_namespace" in (options or ()):
            return self._pod_namespaces(run_id, path, requested, kwargs, budget)
        wants_destinations = view == "conntrack" and kwargs.get("destination_counts") is True
        native = self._native_page(path, view, 0, max(limit, PAGE_ROWS), **kwargs)
        if native is not None:
            full = native["items"]
            table = {**summarize(view, full, requested), "total": native["total"]}
            if view == "pods":
                if counts := native_pod_counts(native):
                    table["pod_counts"] = counts
                elif native["has_more"]:
                    table.pop("pod_counts", None)
            if native["has_more"]:
                table.update(partial=True, known_total=True, digest_rows=len(full))
                if offset + limit > len(full):
                    page_filters = {key: value for key, value in kwargs.items() if key != "destination_counts"}
                    current = self._native_page(path, view, offset, limit, **page_filters)
                    if current is None or current["total"] != native["total"]:
                        raise CLIError("rrudrok list changed while querying")
                    full = current["items"]
                    shown = page(view, full, 0, limit, options=options)
                else:
                    shown = page(view, full[offset:offset + limit], 0, limit, options=options)
            else:
                shown = page(view, full, offset, limit, options=options)
        else:
            try:
                full=self.cli.show(path,view,limit=limit,offset=0,all=True,**kwargs)
                table=summarize(view,full,requested)
                shown = page(view, pod_part(full, kwargs.get("section")) if view == "pod" else full,
                             offset, limit, options=options)
            except CLIError as exc:
                if "raw result limit" not in str(exc):raise
                full=self.cli.show(path,view,limit=limit,offset=offset,**kwargs)
                shown = page(view, pod_part(full, kwargs.get("section")) if view == "pod" else full,
                             0, limit, options=options)
                table={**summarize(view,full,requested),"partial":True}
                if view == "pods":
                    table.pop("pod_counts", None)
        if view=="find":
            shown=self._find_values(shown)
        raw = full
        if wants_destinations:
            if native is not None and (counts := _native_destination_counts(native)) is not None:
                table["destination_counts"] = counts
                raw = {"rows": full, "destination_counts": counts}
            else:
                table["destination_counts_unavailable"] = True
        if view == "pods" and (counts := table.get("pod_counts")) is not None:
            raw = {"rows": full, "pod_counts": counts}
        if socket_filters and not table.get("partial") and not (kwargs.get("pod") or kwargs.get("pid")):
            shown, resolved = self._filter_owners(path, full, shown)
            if resolved:
                raw = {"rows": full, "socket_entities": resolved}
        if view == "namespaces" and "host" in (options or ()) and kwargs.get("kind") == "net":
            shown, pod_rows = self._host_network_pods(path, shown, kwargs.get("node"))
            if pod_rows is not None:
                raw = {"rows": full, "pod_netns_observations": pod_rows}
        filtered = kwargs.get("kind") or kwargs.get("query")
        legacy_list = native is None and isinstance(full,list) and not table.get("partial")
        if (filtered and view != "find" and not socket_filters and not wants_destinations
                and not is_saved_reputation_view(view, options)
                and (legacy_list or table.get("total") == 0)):
            # Native pages already have an exact total; probe only a definitive zero.
            # Legacy views retain the comparison when the bounded probe fits.
            base_selectors = {k:v for k,v in kwargs.items() if k not in ("kind", "query", "value_match")}
            try:
                if legacy_list:
                    base = self.cli.show(path,view,limit=PAGE_ROWS,offset=0,**base_selectors)
                    if isinstance(base,list) and len(base)<PAGE_ROWS:
                        table["unfiltered_total"] = len(base)
                elif native is not None and (base := self._native_page(path,view,0,1,**base_selectors)) is not None:
                    table["unfiltered_total"] = base["total"]
            except (CLIError,ValueError):
                pass
        evidence=shape(run_id,view,shown,budget or self.config.limits.result_bytes,self.roots,selector=requested,summary=table,raw=raw,
                       protect=shown_lists(view,requested))
        self.audit.save_evidence(evidence)
        return {"status":"ok","evidence":evidence}

    def _pod_namespaces(self, run_id, path, requested, selectors, budget):
        native = self._native_page(path, "pods", requested["offset"], requested["limit"], **selectors)
        if native is None or native.get("schema") != "pod_namespaces/v1":
            raise CLIError("kkrow did not return Kubernetes namespaces grouped from Pod observations")
        rows = native["items"]
        if any(not isinstance(row, dict) or not isinstance(row.get("namespace"), str)
               or not row["namespace"].strip() or type(row.get("observations")) is not int
               or row["observations"] < 1 for row in rows):
            raise CLIError("kkrow returned invalid Kubernetes namespace groups")
        evidence = shape(run_id, "pods", rows, budget or self.config.limits.result_bytes, self.roots,
                         selector=requested, summary={"total": native["total"], "known_total": True}, raw=native)
        self.audit.save_evidence(evidence)
        return {"status": "ok", "evidence": evidence}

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

    def _code(self,run_id,path,kwargs,limit,offset,unit=None,process_comm=None):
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
        if process_comm is not None:
            selector["process_comm"] = process_comm
        exact,note,rows=[],None,[]
        complete = True
        if unit:
            unit={"unit_id":unit,"host_pid":kwargs.get("pid")}
        elif query.lower().startswith("0x") and process_comm is None:
            unit={"unit_id":query,"host_pid":kwargs.get("pid")}
        else:
            by_address = query.lower().startswith("0x")
            listed, complete = self._scan_list(path, "code", query=None if by_address else query or None,
                                               kind=kwargs.get("kind"), **scope)
            rows=[r for r in listed if isinstance(r,dict)] if isinstance(listed,list) else []
            if process_comm is not None:
                rows = [r for r in rows if r.get("comm") == process_comm]
            if by_address:
                rows = [r for r in rows if self._matches_field("start_addr", r.get("start_addr"), query)]
            if not query:
                note = "process"
            low=query.lower()
            exact=rows if by_address else [r for r in rows if str(r.get("name") or "").lower()==low or r.get("unit_id")==query]
            if not rows and complete and query and process_comm is None:
                every, complete = self._scan_list(path, "code", kind=kwargs.get("kind"), **scope)
                rows=[r for r in every if isinstance(r,dict) and low in
                      (str(r.get("comm") or "").lower(),Path(str(r.get("module_path") or "")).name.lower())] \
                     if isinstance(every,list) else []
                note="process" if rows else None
            chosen=exact or rows
            if complete and len(chosen)==1 and note is None:
                unit=chosen[0]
        if unit is None:
            if note!="process" and len(exact)>1:
                rows=exact  # counted and listed: the candidates, not every match of the word
            table={**summarize("code",rows,selector),"query":query}
            if note=="process":
                table["process_functions"]=True
            elif len(exact)>1:
                table["same_name"]=len(exact)
            if not complete:
                table["partial"] = True
            evidence=shape(run_id,"code",page("code",rows,offset,limit),self.config.limits.result_bytes,self.roots,
                           selector=selector,summary=table,raw=rows)
            self.audit.save_evidence(evidence)
            return {"status":"ok","evidence":evidence}
        pid=unit.get("host_pid") if type(unit.get("host_pid")) is int else None
        detail=self.cli.code_unit(path,str(unit["unit_id"]),view="pseudocode",
                                  pid=pid,pod=None if pid else scope.get("pod"),node=scope.get("node") or unit.get("node_id"))
        if process_comm is not None and (not isinstance(detail, dict) or not isinstance(detail.get("unit"), dict)
                                         or detail["unit"].get("comm") != process_comm):
            raise CLIError("Selected code unit does not match the requested process")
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
        keep=("unit_id","name","comm","node_id","host_pid","pod_name","pod_namespace","pod_uid","module_path","kind","dialect","start_addr","end_addr",
              "source_file","source_line","status")
        compact = {"unit":{k:unit.get(k) for k in keep if unit.get(k) is not None},
                "status":flow.get("status"),"mode":flow.get("pseudocode_mode"),"instruction_count":flow.get("instruction_count"),
                "pseudocode":lines,"pseudocode_lines":len(every),
                "code_sites":cls._code_sites(flow, lines),
                "calls":[{"name":n,"count":c} for n,c in sorted(calls.items(),key=lambda kv:-kv[1])[:15]],"call_count":len(calls),
                "literals":[l[:80] for l in literals[:12]],"literal_count":len(literals),
                "callers":list(dict.fromkeys(callers))[:8],"incoming":len(detail.get("incoming_edges") or []),
                "issues":[str(i)[:120] for i in (flow.get("issues") or [])[:4]]}
        if code_flow := project_code_flow(flow, every, visible=len(lines)):
            compact["code_flow"] = code_flow
        return compact

    @staticmethod
    def _code_sites(flow, lines):
        """Project call sites and conditional block anchors without arguments or literals."""
        def address(value):
            if isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,16}", value):
                return int(value, 16)

        def records(key):
            rows = flow.get(key)
            return (row for row in rows if isinstance(row, dict)) if isinstance(rows, list) else ()

        calls = {}
        for row in records("calls"):
            pc, name = address(row.get("pc")), row.get("target_name")
            status = row.get("target_status")
            if status == "resolved_address" and (target := address(row.get("target"))) is not None:
                name = f"fn_{target:x}"
            elif status not in {"resolved_name", "resolved_slot_name"}:
                continue
            if pc is not None and isinstance(name, str) and 0 < len(name) <= 100:
                calls.setdefault(pc, set()).add(name)
        resolved = {address(row.get("source")) for row in records("edges")
                    if row.get("kind") in {"branch_true", "branch_false"} and row.get("status") == "resolved"
                    and address(row.get("target")) is not None}
        branch_pcs = {pc for row in records("blocks") if row.get("terminator") == "conditional_jump"
                      and address(row.get("start")) in resolved and address(row.get("start")) is not None
                      for field in ("start", "terminator_pc") if (pc := address(row.get(field))) is not None}

        by_line = {}
        for row in records("pseudocode_line_map"):
            number = row.get("line")
            if type(number) is not int or not 1 <= number <= len(lines):
                continue
            pcs = row.get("pcs")
            pcs = pcs if isinstance(pcs, list) else [row.get("pc")]
            by_line.setdefault(number, set()).update(pc for value in pcs if (pc := address(value)) is not None)

        sites = []
        used = 2
        for number, pcs in sorted(by_line.items()):
            line = lines[number - 1].strip()
            if not line or line.startswith(("//", "/*", "func ", "fn ")) or line.endswith((":", "…")):
                continue
            names = {name for pc in pcs for name in calls.get(pc, ())}
            site = {"line": number}
            if len(names) == 1:
                site["callee"] = names.pop()
            if pcs & branch_pcs:
                site["conditional"] = True
            if len(site) == 1:
                continue
            used += len(json.dumps(site, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
            if used > 1800:
                break
            sites.append(site)
        return sites

    # Lists inside dict-shaped results that find_rows searches.
    _DICT_LISTS={}

    @staticmethod
    def _field(row,dotted):
        if isinstance(row,list):
            return [Service._field(item,dotted) for item in row]
        if not isinstance(row,dict):
            return None
        key, separator, rest = dotted.partition(".")
        value = row.get(key)
        return Service._field(value,rest) if separator else value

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

    @staticmethod
    def _row_fields(view):
        fields = NODE_FIELDS | ROW_FIELDS.get(view,frozenset())
        if view in POD_IDENTITY_VIEWS:
            fields |= POD_FIELDS
        if view in PROCESS_VIEWS:
            fields |= PROCESS_FIELDS
        return fields

    @staticmethod
    def _endpoint_ip(value):
        if not isinstance(value, str):
            return None
        try:
            return ip_address(value)
        except ValueError:
            host, _, port = value.rpartition(":")
            if not port.isascii() or not port.isdigit() or len(port)>5 or int(port)>65535 or not host:
                return None
            if host.startswith("[") and host.endswith("]"):
                host = host[1:-1]
            elif ":" in host:
                return None  # ambiguous unbracketed IPv6 with port
            try:
                return ip_address(host)
            except ValueError:
                return None

    @staticmethod
    def _search_value(key, value):
        vals = value if isinstance(value,list) else [value]
        if not 1 <= len(vals) <= 10:
            raise ValueError(f"Invalid search values for {key}")
        for item in vals:
            operator = None
            if isinstance(item, dict):
                operator = item.get("op")
                if (set(item) != {"op", "value"} or not isinstance(operator, str)
                        or key not in ROW_OPERATORS.get(operator, ())):
                    raise ValueError(f"Unsupported search operator for {key}")
                item = item["value"]
            if type(item) not in (str, int, bool, float) or (isinstance(item,str) and
                    (not item or len(item)>512 or any(ord(c)<32 for c in item))):
                raise ValueError(f"Invalid search value for {key}")
            if operator in {"under", "basename", "ne", "endpoint_ip"} and not isinstance(item, str):
                raise ValueError(f"Expected text for {key}")
            if operator == "under" and not item.startswith("/"):
                raise ValueError(f"Expected an absolute directory for {key}")
            if operator == "basename" and ("/" in item or item in {".", ".."}):
                raise ValueError(f"Expected a file name for {key}")
            if key in IP_FIELDS or operator == "endpoint_ip":
                try:
                    if not isinstance(item,str) or "%" in item:
                        raise ValueError
                    ip_address(item)
                except ValueError:
                    raise ValueError(f"Expected an IP address for {key}") from None
            if key in ADDRESS_FIELDS and (not isinstance(item, str) or not re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", item)):
                raise ValueError(f"Expected a hexadecimal address for {key}")
            if key.endswith("_port") and (type(item) is not int or not 0<=item<=65535):
                raise ValueError(f"Expected a port number for {key}")

    @classmethod
    def _matches_field(cls, key, value, wanted):
        if isinstance(wanted,list):
            return any(cls._matches_field(key,value,item) for item in wanted)
        if isinstance(value,list):
            return any(cls._matches_field(key,item,wanted) for item in value)
        if isinstance(wanted, dict):
            operand, operator = wanted["value"], wanted["op"]
            if operator == "eq":
                return type(value) is type(operand) and value == operand
            if not isinstance(value, str):
                return False
            if operator == "ne":
                return value.casefold() != operand.casefold()
            if operator == "under":
                directory = operand.rstrip("/") or "/"
                return value == directory or value.startswith(directory.rstrip("/") + "/")
            if operator == "basename":
                return value.rsplit("/", 1)[-1] == operand
            if operator == "endpoint_ip":
                endpoint = value.removeprefix("tcp:").removeprefix("udp:")
                return cls._endpoint_ip(endpoint) == ip_address(operand)
            return False
        if key in IP_FIELDS:
            return cls._endpoint_ip(value) == ip_address(wanted)
        if key in ADDRESS_FIELDS:
            return (isinstance(value,str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,16}", value) is not None
                    and int(value,16) == int(wanted,16))
        if key == "path_or_uri" and isinstance(wanted,str) and wanted.startswith("/") and "?" not in wanted:
            if not isinstance(value,str):
                return False
            try:
                return urlsplit(value).path == wanted
            except ValueError:
                return False
        if key == "path_or_uri":
            return value == wanted
        if key == "direction":
            return isinstance(value,str) and isinstance(wanted,str) and value.casefold() == wanted.casefold()
        return cls._matches(value,wanted)

    @classmethod
    def _push_search(cls,view,where,selectors):
        """Narrow native queries only when the CLI predicate covers every local match."""
        selectors = dict(selectors)
        pid = where.get("host_pid")
        if type(pid) is int and pid > 0 and view in {"processes", "drift", "code", "sessions", "vmas", "open-files"}:
            selectors.setdefault("pid",pid)
        if selectors.get("query") or (view == "sockets" and "filters" in (selectors.get("option") or ())):
            return selectors
        search_keys = {
            "sockets": ("dst_ip","src_ip"), "conntrack": ("orig_dst_ip","orig_src_ip","reply_dst_ip","reply_src_ip"),
            "sessions": ("path_or_uri","remote_ip"), "processes": ("comm",),
            "activities": ("object_label","object_id"), "drift": ("path",), "files": ("path",),
        }
        for key in search_keys.get(view,()):
            value = where.get(key)
            # rrudrok's text predicates do not normalize IPv6 spellings.
            operator = value.get("op") if isinstance(value, dict) else None
            if operator in {"eq", "under", "basename", "endpoint_ip"}:
                value = value["value"]
                if operator == "under":
                    value = value.rstrip("/") or "/"
            if (isinstance(value, str) and value.isascii() and not value.startswith("-")
                    and (":" not in value or (key not in IP_FIELDS and operator != "endpoint_ip"))):
                selectors["query"] = value
                break
        return selectors

    def process_session_fragments(self, run_id, *, pid=None, process_name=None, node=None, process_key=None,
                                  pod=None, preview=False):
        from .session_fragments import read_fragments

        if self.get_status(run_id).get("status") != "complete":
            return {"status": "not_ready"}
        result_dir = self._run(run_id)
        path = result_dir if result_dir.is_file() else result_dir / "analysis.db"
        try:
            result = read_fragments(path, pid=pid, process_name=process_name, node=node, process_key=process_key,
                                    pod=pod, preview=preview, timeout_s=self.config.limits.query_timeout_s)
        except sqlite3.Error:
            return {"status": "error", "error_code": "session_fragments_read_failed",
                    "error": "복원 조각의 저장 근거를 조회할 수 없습니다."}
        if result.get("status") != "ok":
            return result
        scope = {key: value for key, value in (("pid", pid), ("process_name", process_name), ("node", node),
                                                ("process_key", process_key), ("pod", pod)) if value is not None}
        metadata = {key: value for key, value in result.items() if key not in {"status", "analyst_previews"}}
        evidence = shape(run_id, "sessions", metadata, self.config.limits.result_bytes, self.roots,
                         selector=scope, summary={"total": result["fragments"]})
        self.audit.save_evidence(evidence)
        return {"status": "ok", **redact(metadata, self.roots), "evidence": evidence,
                "analyst_previews": redact(result["analyst_previews"], self.roots)}

    def process_behavior(self, run_id, *, owners):
        from .process_behavior import read_process_behavior

        if self.get_status(run_id).get("status") != "complete":
            return {"status": "not_ready"}
        result_dir = self._run(run_id)
        path = result_dir if result_dir.is_file() else result_dir / "analysis.db"
        try:
            result = read_process_behavior(path, owners=owners, timeout_s=self.config.limits.query_timeout_s)
        except sqlite3.Error:
            return {"status": "error", "error_code": "process_behavior_read_failed",
                    "error": "프로세스에 연결된 역할 근거를 조회할 수 없습니다."}
        if result.get("status") != "ok":
            return result
        evidence = shape(run_id, "process_behavior", result["data"], self.config.limits.result_bytes, self.roots,
                         selector={"owners": owners}, summary={"total": result["data"]["owners"]})
        self.audit.save_evidence(evidence)
        return {"status": "ok", "evidence": evidence}

    def find_rows(self,run_id,view,where=None,fields=None,limit=20,offset=0,budget=None,**selectors):
        """Search every page using validated fields and expose incomplete scans.

        offset skips matches; budget (bytes) lets a caller that reads the rows
        itself, such as the answer model (12-08), take more than limits.result_bytes."""
        if type(offset) is not int or not 0 <= offset <= MAX_FIND_ROWS:
            raise ValueError("Invalid row offset")
        if budget is not None and (type(budget) is not int or not 1024 <= budget <= MAX_FIND_BYTES):
            raise ValueError("Invalid result budget")
        if where is not None and (not isinstance(where,dict) or len(where)>6 or not all(isinstance(k,str) and 0<len(k)<=64 for k in where)):
            raise ValueError("where must map up to 6 field names to values")
        if fields is not None and (not isinstance(fields,list) or len(fields)>12 or not all(isinstance(f,str) and 0<len(f)<=64 for f in fields)):
            raise ValueError("fields must list up to 12 field names")
        if type(limit) is not int or not 1<=limit<=MAX_FIND_ROWS:raise ValueError("Invalid row limit")
        if view != "pod" and view not in ROW_FIELDS:
            raise ValueError("Search requires a row view")
        options = selectors.get("option")
        option_arguments(view, options, **{key: selectors[key] for key in SHOW_FILTERS if key in selectors})
        if view == "pods" and "group_namespace" in (options or ()):
            raise ValueError("Kubernetes namespace groups must be read with get_result")
        if selectors.get("value_match") is not None and not selectors.get("query"):
            raise ValueError("value_match requires an indicator query")
        section=selectors.get("section")
        keys = ([k for s in str(section).split(",") for k in POD_LISTS.get(s,())]
                if view=="pod" and section else list(ALL_POD_LISTS) if view=="pod" else list(self._DICT_LISTS.get(view,())))
        allowed = self._row_fields(view)
        if view == "pod":
            allowed = allowed.union(*(self._row_fields(POD_VIEW_ALIASES.get(key,key)) for key in keys))
        where=where or {}
        unknown = (set(where) | set(fields or ())) - allowed
        if unknown:
            usable = ", ".join(sorted(allowed - HIDDEN_SEARCH_FIELDS))[:600]
            raise ValueError(f"Unsupported search field for show {view}: {sorted(unknown)[0]} (fields: {usable})")
        for key,value in where.items():
            self._search_value(key,value)
        status=self.get_status(run_id)
        if status["status"]!="complete":return {"status":"not_ready","run_id":run_id,"job_status":status["status"]}
        self._check_view(view)
        path=self._run(run_id)
        native_selectors = self._push_search(view,where,selectors)
        full, complete = self._scan_list(path,view,**native_selectors)
        if isinstance(full,list):
            rows = [(view, row) for row in order(view, full, options=options) if isinstance(row, dict)]
        elif isinstance(full,dict):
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
        def value(name,row,key):
            if key == "remote_ip" and name == "sessions":
                address = self._endpoint_ip(row.get("remote_endpoint"))
                return str(address) if address is not None else None
            if name == "sockets" and key in {"comm", "host_pid", "fd"} and key not in row:
                return self._field(row,"owners."+key)
            return self._field(row,key)

        owner_filters = {key: wanted for key, wanted in where.items() if key.startswith("owners.")}
        regular_filters = {key: wanted for key, wanted in where.items() if key not in owner_filters}

        def matches(name, row):
            if not all(self._matches_field(key, value(name, row, key), wanted)
                       for key, wanted in regular_filters.items()):
                return False
            # All owner conditions have to describe the same owner. Picking a
            # PID from one row and a process key from another creates a false link.
            owners = row.get("owners")
            return not owner_filters or (isinstance(owners, list) and any(
                all(self._matches_field(key, self._field(owner, key.removeprefix("owners.")), wanted)
                    for key, wanted in owner_filters.items()) for owner in owners))

        matched = [(name, row) for name, row in rows if matches(name, row)]
        def project(name,row):
            visible = self._row_fields(POD_VIEW_ALIASES.get(name,name)) - HIDDEN_SEARCH_FIELDS
            out=({k:value(name,row,k) for k in fields if k in visible}
                 if fields else {k:v for k,v in row.items() if k in visible})
            if name!=view:out["_list"]=name
            return out
        shown=[project(n,r) for n,r in matched[offset:offset+limit]]
        selector={**selectors,"where":where,"fields":fields or [],"limit":limit}
        if offset:
            selector["offset"] = offset
        table={**summarize(view,[r for _,r in matched],selector), "total":len(matched),"scanned":len(rows)}
        if not complete:
            table["partial"] = True
        evidence=shape(run_id,view,shown,budget or self.config.limits.result_bytes,self.roots,selector=selector,summary=table,raw=full)
        self.audit.save_evidence(evidence)
        result = {"status":"ok" if complete else "limited", "complete":complete, "evidence":evidence,
                  "matched":len(matched), "scanned":len(rows)}
        if not complete:
            result["message"] = "rrudrok 조회 시간이 초과돼 끝까지 읽지 못했습니다. 표시된 건수는 읽은 범위에 한하며 전체 건수는 확인하지 못했습니다."
        return result

    def list_pods(self,run_id):
        """Every pod of a run with its UID: names repeat (a dead pod and its
        replacement), so the agent selects pods by UID."""
        status=self.get_status(run_id)
        if status["status"]!="complete":return {"status":"not_ready","run_id":run_id,"job_status":status["status"]}
        rows=self.cli.show(self._run(run_id),"pods",limit=1,offset=0,all=True)
        pods=[]
        for row in order("pods",rows if isinstance(rows,list) else []):
            if not isinstance(row,dict) or not isinstance(row.get("pod_uid"),str):continue
            entry = {"uid":row["pod_uid"],"label":pod_label(row),"state":row.get("state"),
                     "dumps":row.get("target_dump_count") if type(row.get("target_dump_count")) is int else 0,
                     "live":row.get("live_proc_count") if type(row.get("live_proc_count")) is int else 0,
                     "node":row.get("node_name") or row.get("node_id")}
            if isinstance(row.get("pod_ip"), str) and row["pod_ip"]:
                entry["pod_ip"] = row["pod_ip"]
            pods.append(entry)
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
        """Collect public indicators from the whole run and previously viewed evidence."""
        from .ioc import extract_iocs, indicator_pages, private_ips
        path=self._run(run_id)
        found,scanned,failed,private=[],[],[],Counter()
        for view in self.IOC_VIEWS:
            keys = set()
            view_private = Counter()
            try:
                if view == "indicators" and callable(getattr(self.cli, "show_page", None)):
                    pages = indicator_pages(self.cli, path)
                else:
                    pages = [self.cli.show(path, view, limit=1, offset=0, all=True)]
                for page in pages:
                    clean = redact(page, self.roots)
                    keys.update((i["type"], i["value"]) for i in extract_iocs([{"id": view, "data": clean}]))
                    view_private.update(private_ips(clean))
            except CLIError:
                failed.append(view)
                continue
            scanned.append(view)
            found.extend({"source_view": view, kind: value} for kind, value in sorted(keys))
            private.update(view_private)
        if found:
            # Keep later pages available for approval even when a single evidence record would truncate.
            budget = self.config.limits.result_bytes * 4
            row_bytes = max(len(canonical(row)) for row in found) + 1
            batch_size = max(1, (budget - 1) // row_bytes)
            for start in range(0, len(found), batch_size):
                evidence = shape(run_id, "ioc_scan", found[start:start + batch_size], budget,
                                 self.roots, selector={"views": scanned})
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
        return self._request("lookup_iocs",{"run_id":run_id,"destination":"kkrow show indicators","items":selected},{"run_id":run_id,"items":selected})

    def _lookup(self,p):
        from .ioc import IOCClient
        result=IOCClient(self.cli, self._run(p["run_id"])).lookup(p["items"])
        result=redact(result,self.roots)
        # Check the existing record in the same write so concurrent sessions preserve a successful lookup.
        with self.audit.connect() as db:
            db.execute("""
                INSERT INTO iocs(run_id, record) VALUES(?, ?)
                ON CONFLICT(run_id) DO UPDATE SET record = excluded.record
                WHERE ? OR NOT EXISTS (
                    SELECT 1 FROM json_each(iocs.record) WHERE json_extract(value, '$.status') = 'ok'
                )
            """, (p["run_id"], canonical(result).decode(), any(row["status"] == "ok" for row in result)))
        return {"status":"ok","results":result}

    def build_report(self,run_id,format="pdf",summary_text=""):
        from .report import ReportBuilder
        self._run(run_id)
        evidence=self.audit.evidence(run_id)
        if not evidence:raise ValueError("Query evidence before creating a report")
        builder=ReportBuilder(self.config.paths.reports)
        overview=None
        try:
            # The run's own summary heads the report (status, scale, analyzer version).
            summary=self.cli.show(self._run(run_id),"summary")
            overview=summary if isinstance(summary,dict) else None
        except (CLIError,ValueError,OSError):
            pass
        return {"status":"ok",**builder.build(run_id,evidence,summary_text,format,audit=self.audit.list(run_id),iocs=self.audit.iocs(run_id),
                                              turns=self.audit.turns(run_id),overview=overview)}

    def list_reports(self,run_id):
        identifier(run_id)
        files=[]
        for p in sorted(self.config.paths.reports.glob(run_id+"-*")):
            if p.is_file():files.append({"filename":p.name,"sha256":hashlib.sha256(p.read_bytes()).hexdigest(),"size":p.stat().st_size})
        return {"status":"ok","reports":files}

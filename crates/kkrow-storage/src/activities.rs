//! Materialized KAIROS 9-Verb Provenance Activity Engine (`activities` + `activity_evidence`).
//!
//! Strictly implements the 9 system provenance relationships defined in KAIROS
//! (Cheng et al., IEEE S&P 2024, Table 1) without arbitrary custom verbs:
//!   - Process -> Process : `start`, `close`, `clone`
//!   - Process -> File    : `open`, `exec`, `read`, `write`
//!   - Process -> Socket  : `send`, `receive`
//!
//! Runs exclusively during `kkrow analyze` over Schema v13 tables, recording only
//! tool-independent, low-level Kernel and Language-Runtime (Native / Rust / Go) structural
//! ground truth into `activities` and `activity_evidence`.
//!
//! Mere existence / open-state listings (`processes`, `open_files` with `f_pos == 0`, idle
//! bare `sockets`) and speculative heuristics (unattributed `core_rw_buffer` scans, raw carved
//! page residuals, host `/etc` dcache listings, path-filtered bind mounts) are deliberately
//! excluded from `activities` and remain queryable in their primary raw tables.

use anyhow::Result;
use rusqlite::{params, Connection};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};

use crate::blob_store::{addr_to_blob, blob_to_addr, blob_to_hex, parse_hex_addr, read_blob_bytes};
use crate::net::{is_loopback_or_unspecified, is_pseudo_fs_path, normalize_ip, normalize_pod_uid};

#[derive(Clone, Debug)]
struct ProcMeta {
    node_id: String,
    process_key: String,
    lifecycle: String,
    target_id: Option<String>,
    host_pid: i64,
    ppid: Option<i64>,
    parent_process_key: Option<String>,
    comm: String,
    exe_path: Option<String>,
    exe_inode_addr_be: Option<Vec<u8>>,
    exe_unlinked: bool,
    spoofed_comm: bool,
    mm_addr_be: Option<Vec<u8>>,
    starttime_ticks: Option<i64>,
    start_boottime_ns: Option<i64>,
    task_addr_be: Option<Vec<u8>>,
    pod_uid: Option<String>,
    pod_name: Option<String>,
    container_id: Option<String>,
    pidns_inum: Option<i64>,
    is_shim_exec_child: bool,
    delta_ticks_after_sandbox: Option<i64>,
    exit_status: Option<i64>,
    term_signal: Option<i64>,
    argv_json: String,
}

impl ProcMeta {
    fn label(&self) -> String {
        match &self.pod_name {
            Some(pn) if !pn.is_empty() => {
                format!("{} (pid={}, pod={pn})", self.comm, self.host_pid)
            }
            _ => format!("{} (pid={})", self.comm, self.host_pid),
        }
    }

    fn order_time(&self) -> (Option<i64>, Option<&'static str>) {
        if let Some(ns) = self.start_boottime_ns.filter(|&v| v > 0) {
            (Some(ns), Some("start_boottime_ns"))
        } else if let Some(ticks) = self.starttime_ticks.filter(|&v| v > 0) {
            (ticks.checked_mul(10_000_000), Some("starttime_ticks"))
        } else {
            (None, None)
        }
    }

    fn is_containerized(&self) -> bool {
        self.pod_uid.is_some() || self.container_id.is_some()
    }

    fn is_userspace_task(&self) -> bool {
        self.mm_addr_be.is_some()
            || self.exe_path.as_deref().is_some_and(|p| !p.is_empty())
            || self.is_containerized()
            || self.target_id.is_some()
    }
}

#[derive(Clone, Debug)]
struct SockMeta {
    node_id: String,
    sock_addr: u64,
    sock_be: Vec<u8>,
    protocol: String,
    state: String,
    netns_inum: Option<i64>,
    src_ip: Option<String>,
    src_port: Option<i64>,
    dst_ip: Option<String>,
    dst_port: Option<i64>,
    unix_path: Option<String>,
    peer_sk_addr: Option<u64>,
    bytes_sent: Option<i64>,
    bytes_received: Option<i64>,
    is_timewait: bool,
    attributed_pod: Option<(String, Option<String>)>,
    owners: Vec<(String, i64, Option<String>)>, // (process_key, fd, pod_uid)
}

fn format_proto_endpoint(protocol: &str, ip: &str, port: Option<i64>) -> String {
    let proto = protocol.to_ascii_lowercase();
    match port {
        Some(p) if p > 0 => {
            if ip.contains(':') && !ip.starts_with('[') {
                format!("{proto}:[{ip}]:{p}")
            } else {
                format!("{proto}:{ip}:{p}")
            }
        }
        _ => format!("{proto}:{ip}"),
    }
}

fn is_valid_session_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn is_valid_session_host(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 255 || s.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return false;
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            return false;
        };
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return tail.is_empty() || tail.strip_prefix(':').is_some_and(is_valid_session_port);
    }
    let host = if let Some((h, p)) = s.split_once(':') {
        if p.contains(':') || !is_valid_session_port(p) {
            return false;
        }
        h
    } else {
        s
    };
    if host.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) && host.bytes().any(|b| b.is_ascii_alphabetic())
}

impl SockMeta {
    fn remote_label(&self) -> String {
        if let Some(ref up) = self.unix_path {
            if !up.is_empty() {
                return format!("unix:{up}");
            }
        }
        let ip = self.dst_ip.as_deref().unwrap_or("0.0.0.0");
        format_proto_endpoint(&self.protocol, ip, self.dst_port)
    }
}

#[derive(Clone, Debug)]
struct OpenFileMeta {
    process_key: String,
    fd: i64,
    file_addr_be: Option<Vec<u8>>,
    #[allow(dead_code)]
    kind: String,
    path: String,
    inode_addr_be: Option<Vec<u8>>,
    sk_addr: Option<u64>,
    pipe_addr: Option<u64>,
    f_pos: Option<i64>,
    f_mode: Option<i64>,
    unlinked: bool,
}

#[derive(Clone, Debug)]
struct FileBlobMeta {
    #[allow(dead_code)]
    file_id: String,
    inode_addr_be: Option<Vec<u8>>,
    content_sha256: Option<Vec<u8>>,
    source_file_offset: Option<i64>,
    phys_addr_be: Option<Vec<u8>>,
    byte_length: i64,
    preview_text: Option<String>,
    source_table: &'static str,
    source_key: String,
}

#[derive(Clone, Debug)]
struct EvidenceItem {
    source_table: &'static str,
    source_key: String,
    node_id: String,
    input_id: Option<String>,
    address_be: Option<Vec<u8>>,
    file_offset: Option<i64>,
    byte_length: Option<i64>,
}

struct ActivitySpec {
    node_id: String,
    dst_node_id: Option<String>,
    subject_kind: &'static str,
    subject_id: String,
    subject_label: String,
    subject_pod_uid: Option<String>,
    verb: &'static str,
    object_kind: &'static str,
    object_id: String,
    object_label: String,
    object_pod_uid: Option<String>,
    temporal_state: &'static str,
    certainty: &'static str,
    basis: String,
    order_ns: Option<i64>,
    time_basis: Option<&'static str>,
    data_buffer_id: Option<i64>,
    session_id: Option<String>,
    content_sha256: Option<Vec<u8>>,
    data_bytes: Option<i64>,
    data_preview: Option<String>,
    detail_json: String,
    evidence: Vec<EvidenceItem>,
}

// =============================================================================
// Multi-Runtime (Native / Rust / Go) Objective Evidence Chain Index
// =============================================================================

#[derive(Clone, Debug)]
struct BindingEntry {
    binding_id: i64,
    target_id: String,
    process_key: String,
    runtime_family: String,
    object_id: String,
    handle_type: String,
    binding_kind: String,
    fd: Option<i64>,
    resource_kind: String,
    sock_addr: Option<u64>,
    sock_be: Option<Vec<u8>>,
    file_path: Option<String>,
    remote_endpoint: Option<String>,
    basis: String,
}

#[derive(Clone, Debug)]
struct RuntimeObjEntry {
    object_id: String,
    addr: Option<u64>,
    addr_be: Option<Vec<u8>>,
    type_name: String,
    object_kind: String,
    summary_text: Option<String>,
}

#[derive(Clone, Debug)]
struct RuntimeLinkEntry {
    link_id: String,
    source_id: String,
    dst_id: String,
    relationship: String,
    member_name: Option<String>,
    basis: String,
}

#[derive(Clone, Debug)]
struct RuntimeRootEntry {
    root_id: String,
    kind: String,
    root_name: String,
    goroutine_addr: Option<u64>,
    #[allow(dead_code)]
    goroutine_addr_be: Option<Vec<u8>>,
    frame_index: Option<i64>,
    slot_addr_be: Option<Vec<u8>>,
    func_name: Option<String>,
    raw_pc: Option<u64>,
    raw_pc_be: Option<Vec<u8>>,
    target_object_id: String,
    basis: String,
}

#[derive(Clone, Debug)]
struct GoroutineEntry {
    #[allow(dead_code)]
    target_id: String,
    goid: i64,
    g_addr: u64,
    g_addr_be: Vec<u8>,
    #[allow(dead_code)]
    tid: Option<i64>,
    status_label: String,
    waitreason: Option<String>,
    top_func_name: Option<String>,
    top_pc: Option<u64>,
}

#[derive(Clone, Debug)]
struct ElfThreadEntry {
    node_id: String,
    input_id: String,
    target_id: String,
    thread_index: i64,
    tid: i64,
    orig_rax: Option<i64>,
    rip: Option<u64>,
    rip_be: Option<Vec<u8>>,
    regs: Option<Value>,
}

#[derive(Clone, Debug)]
struct UnwoundFrameEntry {
    object_id: String,
    index: i64,
    pc: u64,
    pc_be: Vec<u8>,
    function: String,
    code_unit_id: Option<String>,
    image: Option<String>,
    method: Option<String>,
}

#[derive(Clone, Debug)]
struct CodeUnitEntry {
    unit_id: String,
    name: String,
    dialect: String,
    start_addr: u64,
    end_addr: u64,
    start_addr_be: Vec<u8>,
    source_file: Option<String>,
    source_line: Option<i64>,
}

#[derive(Clone, Debug)]
struct CodeEdgeEntry {
    caller_unit_id: String,
    call_index: i64,
    pc: u64,
    pc_be: Vec<u8>,
    callee_name: Option<String>,
    callee_addr_be: Option<Vec<u8>>,
    edge_kind: String,
}

#[derive(Default)]
struct ChainQuery<'a> {
    node_id: &'a str,
    process_key: &'a str,
    target_id: Option<&'a str>,
    fd: Option<i64>,
    sock_addr: Option<u64>,
    file_path: Option<&'a str>,
    seed_object_ids: Vec<String>,
    seed_object_addrs: Vec<u64>,
    tid: Option<i64>,
    seed_pcs: Vec<u64>,
    tls_sni_hint: Option<&'a str>,
}

#[derive(Default)]
struct ResolvedChainSummary {
    resolved_sock_addr: Option<u64>,
    resolved_sock_be: Option<Vec<u8>>,
    resolved_fd: Option<i64>,
    has_active_runtime_stack: bool,
    has_typed_handle: bool,
}

struct RuntimeChainIndex {
    bindings: Vec<BindingEntry>,
    bindings_by_proc_fd: HashMap<(String, String, i64), Vec<usize>>,
    bindings_by_sock: HashMap<(String, u64), Vec<usize>>,
    bindings_by_proc_path: HashMap<(String, String, String), Vec<usize>>,
    tls_bindings_by_proc: HashMap<(String, String), Vec<usize>>,

    objects: HashMap<(String, String, String), RuntimeObjEntry>,
    objects_by_addr: HashMap<(String, String, u64), Vec<String>>,

    links: Vec<RuntimeLinkEntry>,
    links_by_node: HashMap<(String, String, String), Vec<usize>>,

    roots: Vec<RuntimeRootEntry>,
    roots_by_obj: HashMap<(String, String, String), Vec<usize>>,

    goroutines: Vec<GoroutineEntry>,
    goroutine_by_addr: HashMap<(String, String, u64), usize>,

    elf_threads: Vec<ElfThreadEntry>,
    elf_threads_by_target: HashMap<(String, String), Vec<usize>>,
    elf_thread_by_tid: HashMap<(String, String, i64), usize>,

    unwound_frames_by_target: HashMap<(String, String), Vec<UnwoundFrameEntry>>,

    code_units_sorted: HashMap<(String, String), Vec<CodeUnitEntry>>,
    code_unit_by_id: HashMap<(String, String, String), usize>,
    code_edges_by_caller: HashMap<(String, String, String), Vec<CodeEdgeEntry>>,
}

impl RuntimeChainIndex {
    fn load(db: &Connection) -> Result<Self> {
        // Map input_id -> target_id for elf_threads
        let mut target_by_input: HashMap<(String, String), String> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT node_id, input_id, target_id FROM inputs WHERE target_id IS NOT NULL",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                target_by_input.insert((r.get(0)?, r.get(1)?), r.get(2)?);
            }
        }

        // 1. resource_bindings
        let mut bindings = Vec::new();
        let mut bindings_by_proc_fd: HashMap<(String, String, i64), Vec<usize>> = HashMap::new();
        let mut bindings_by_sock: HashMap<(String, u64), Vec<usize>> = HashMap::new();
        let mut bindings_by_proc_path: HashMap<(String, String, String), Vec<usize>> =
            HashMap::new();
        let mut tls_bindings_by_proc: HashMap<(String, String), Vec<usize>> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT binding_id, node_id, target_id, process_key, runtime_family, object_id,
                        handle_type, binding_kind, fd, resource_kind, sock_addr_be, file_path,
                        remote_endpoint, basis
                 FROM resource_bindings",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(1)?;
                let pk: String = r.get(3)?;
                let htype: String = r.get(6)?;
                let bkind: String = r.get(7)?;
                let fd: Option<i64> = r.get(8)?;
                let sock_be: Option<Vec<u8>> = r.get(10)?;
                let sock_addr = sock_be.as_deref().and_then(blob_to_addr);
                let fpath: Option<String> = r.get(11)?;
                let idx = bindings.len();
                if let Some(f) = fd {
                    bindings_by_proc_fd
                        .entry((nid.clone(), pk.clone(), f))
                        .or_default()
                        .push(idx);
                }
                if let Some(sa) = sock_addr {
                    bindings_by_sock
                        .entry((nid.clone(), sa))
                        .or_default()
                        .push(idx);
                }
                if let Some(ref p) = fpath {
                    if !p.is_empty() && !p.starts_with('[') {
                        bindings_by_proc_path
                            .entry((nid.clone(), pk.clone(), p.clone()))
                            .or_default()
                            .push(idx);
                    }
                }
                if htype.contains("tls.Conn")
                    || htype.contains("http.persistConn")
                    || htype.contains("net/http.Client")
                    || bkind == "go_http_client_socket"
                {
                    tls_bindings_by_proc
                        .entry((nid.clone(), pk.clone()))
                        .or_default()
                        .push(idx);
                }
                bindings.push(BindingEntry {
                    binding_id: r.get(0)?,
                    target_id: r.get(2)?,
                    process_key: pk,
                    runtime_family: r.get(4)?,
                    object_id: r.get(5)?,
                    handle_type: htype,
                    binding_kind: bkind,
                    fd,
                    resource_kind: r.get(9)?,
                    sock_addr,
                    sock_be,
                    file_path: fpath,
                    remote_endpoint: r.get(12)?,
                    basis: r.get(13)?,
                });
            }
        }

        // 2. runtime_objects (relevant non-boilerplate objects + Native/Rust unwound `frames`)
        let mut objects: HashMap<(String, String, String), RuntimeObjEntry> = HashMap::new();
        let mut objects_by_addr: HashMap<(String, String, u64), Vec<String>> = HashMap::new();
        let mut unwound_frames_by_target: HashMap<(String, String), Vec<UnwoundFrameEntry>> =
            HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT node_id, target_id, object_id, addr_be, type_name, object_kind,
                        summary_text, fields_json
                 FROM runtime_objects
                 WHERE object_kind NOT IN (
                     'types', 'go_function', 'native_function', 'rust_function',
                     'rust_function_deferred', 'go_function_catalog', 'rust_function_inventory',
                     'memory', 'identity', 'input_validation'
                 )",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let oid: String = r.get(2)?;
                let addr_be: Option<Vec<u8>> = r.get(3)?;
                let addr = addr_be.as_deref().and_then(blob_to_addr);
                let tname: String = r.get(4)?;
                let okind: String = r.get(5)?;
                let summary: Option<String> = r.get(6)?;
                let fjson: Option<String> = r.get(7)?;

                if okind == "frames" {
                    if let Some(val) = fjson
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<Value>(s).ok())
                    {
                        if let Some(arr) = val.get("frames").and_then(Value::as_array) {
                            let target_frames = unwound_frames_by_target
                                .entry((nid.clone(), tid.clone()))
                                .or_default();
                            for fr in arr {
                                let Some(pc) = fr
                                    .get("pc")
                                    .and_then(Value::as_str)
                                    .and_then(parse_hex_addr)
                                else {
                                    continue;
                                };
                                let func = fr
                                    .get("function")
                                    .or_else(|| fr.get("symbol"))
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_string();
                                if func.is_empty() {
                                    continue;
                                }
                                target_frames.push(UnwoundFrameEntry {
                                    object_id: oid.clone(),
                                    index: fr.get("index").and_then(Value::as_i64).unwrap_or(0),
                                    pc,
                                    pc_be: addr_to_blob(pc).to_vec(),
                                    function: func,
                                    code_unit_id: fr
                                        .get("code_unit")
                                        .and_then(Value::as_str)
                                        .map(str::to_string),
                                    image: fr
                                        .get("image")
                                        .and_then(Value::as_str)
                                        .map(str::to_string),
                                    method: fr
                                        .get("method")
                                        .and_then(Value::as_str)
                                        .map(str::to_string),
                                });
                            }
                        }
                    }
                    continue;
                }

                if let Some(a) = addr {
                    if a != 0 {
                        objects_by_addr
                            .entry((nid.clone(), tid.clone(), a))
                            .or_default()
                            .push(oid.clone());
                    }
                }
                objects.insert(
                    (nid, tid, oid.clone()),
                    RuntimeObjEntry {
                        object_id: oid,
                        addr,
                        addr_be,
                        type_name: tname,
                        object_kind: okind,
                        summary_text: summary,
                    },
                );
            }
        }

        // 3. runtime_links (bidirectional adjacency)
        let mut links = Vec::new();
        let mut links_by_node: HashMap<(String, String, String), Vec<usize>> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT node_id, target_id, link_id, source_id, dst_id, relationship,
                        member_name, basis
                 FROM runtime_links WHERE status IN ('observed', 'confirmed')",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let src: String = r.get(3)?;
                let dst: String = r.get(4)?;
                let idx = links.len();
                links_by_node
                    .entry((nid.clone(), tid.clone(), src.clone()))
                    .or_default()
                    .push(idx);
                links_by_node
                    .entry((nid, tid, dst.clone()))
                    .or_default()
                    .push(idx);
                links.push(RuntimeLinkEntry {
                    link_id: r.get(2)?,
                    source_id: src,
                    dst_id: dst,
                    relationship: r.get(5)?,
                    member_name: r.get(6)?,
                    basis: r.get(7)?,
                });
            }
        }

        // 4. runtime_roots
        let mut roots = Vec::new();
        let mut roots_by_obj: HashMap<(String, String, String), Vec<usize>> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT node_id, target_id, root_id, kind, root_name, goroutine_addr_be,
                        frame_index, slot_addr_be, func_name, raw_pc_be, target_object_id, basis
                 FROM runtime_roots
                 WHERE target_object_id IS NOT NULL AND status IN ('observed', 'confirmed')",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let g_be: Option<Vec<u8>> = r.get(5)?;
                let g_addr = g_be.as_deref().and_then(blob_to_addr);
                let rpc_be: Option<Vec<u8>> = r.get(9)?;
                let rpc = rpc_be.as_deref().and_then(blob_to_addr);
                let target_oid: String = r.get(10)?;
                let idx = roots.len();
                roots_by_obj
                    .entry((nid, tid, target_oid.clone()))
                    .or_default()
                    .push(idx);
                roots.push(RuntimeRootEntry {
                    root_id: r.get(2)?,
                    kind: r.get(3)?,
                    root_name: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                    goroutine_addr: g_addr,
                    goroutine_addr_be: g_be,
                    frame_index: r.get(6)?,
                    slot_addr_be: r.get(7)?,
                    func_name: r.get(8)?,
                    raw_pc: rpc,
                    raw_pc_be: rpc_be,
                    target_object_id: target_oid,
                    basis: r.get(11)?,
                });
            }
        }

        // 5. goroutines
        let mut goroutines = Vec::new();
        let mut goroutine_by_addr: HashMap<(String, String, u64), usize> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT node_id, target_id, goid, g_addr_be, tid, status_label, waitreason,
                        top_func_name, top_pc_be
                 FROM goroutines",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let Some(g_be): Option<Vec<u8>> = r.get(3)? else {
                    continue;
                };
                let Some(g_addr) = blob_to_addr(&g_be) else {
                    continue;
                };
                let tpc_be: Option<Vec<u8>> = r.get(8)?;
                let tpc = tpc_be.as_deref().and_then(blob_to_addr);
                let idx = goroutines.len();
                goroutine_by_addr.insert((nid, tid.clone(), g_addr), idx);
                goroutines.push(GoroutineEntry {
                    target_id: tid,
                    goid: r.get(2)?,
                    g_addr,
                    g_addr_be: g_be,
                    tid: r.get(4)?,
                    status_label: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    waitreason: r.get(6)?,
                    top_func_name: r.get(7)?,
                    top_pc: tpc,
                });
            }
        }

        // 6. elf_threads (Native / Rust / Go core threads)
        let mut elf_threads = Vec::new();
        let mut elf_threads_by_target: HashMap<(String, String), Vec<usize>> = HashMap::new();
        let mut elf_thread_by_tid: HashMap<(String, String, i64), usize> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT node_id, input_id, thread_index, tid, orig_rax, rip_be, regs_json
                 FROM elf_threads",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let iid: String = r.get(1)?;
                let target_id = target_by_input
                    .get(&(nid.clone(), iid.clone()))
                    .cloned()
                    .or_else(|| iid.strip_prefix("core:").map(str::to_string))
                    .unwrap_or_else(|| iid.clone());
                let tid: i64 = r.get(3)?;
                let rip_be: Option<Vec<u8>> = r.get(5)?;
                let rip = rip_be.as_deref().and_then(blob_to_addr);
                let regs_s: Option<String> = r.get(6)?;
                let regs = regs_s
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<Value>(s).ok());
                let idx = elf_threads.len();
                elf_threads_by_target
                    .entry((nid.clone(), target_id.clone()))
                    .or_default()
                    .push(idx);
                elf_thread_by_tid.insert((nid.clone(), target_id.clone(), tid), idx);
                elf_threads.push(ElfThreadEntry {
                    node_id: nid,
                    input_id: iid,
                    target_id,
                    thread_index: r.get(2)?,
                    tid,
                    orig_rax: r.get(4)?,
                    rip,
                    rip_be,
                    regs,
                });
            }
        }

        // 7. code_units & code_edges
        let mut code_units_sorted: HashMap<(String, String), Vec<CodeUnitEntry>> = HashMap::new();
        let mut code_unit_by_id: HashMap<(String, String, String), usize> = HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT node_id, target_id, unit_id, name, dialect, start_addr_be, end_addr_be,
                        source_file, source_line
                 FROM code_units",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let s_be: Vec<u8> = r.get(5)?;
                let e_be: Vec<u8> = r.get(6)?;
                let (Some(sa), Some(ea)) = (blob_to_addr(&s_be), blob_to_addr(&e_be)) else {
                    continue;
                };
                code_units_sorted
                    .entry((nid, tid))
                    .or_default()
                    .push(CodeUnitEntry {
                        unit_id: r.get(2)?,
                        name: r.get(3)?,
                        dialect: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                        start_addr: sa,
                        end_addr: ea,
                        start_addr_be: s_be,
                        source_file: r.get(7)?,
                        source_line: r.get(8)?,
                    });
            }
        }
        for ((nid, tid), vec) in &mut code_units_sorted {
            vec.sort_by_key(|u| u.start_addr);
            for (idx, u) in vec.iter().enumerate() {
                code_unit_by_id.insert((nid.clone(), tid.clone(), u.unit_id.clone()), idx);
            }
        }

        let mut code_edges_by_caller: HashMap<(String, String, String), Vec<CodeEdgeEntry>> =
            HashMap::new();
        {
            let mut s = db.prepare(
                "SELECT node_id, target_id, caller_unit_id, call_index, pc_be,
                        callee_name, callee_addr_be, edge_kind
                 FROM code_edges",
            )?;
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                let nid: String = r.get(0)?;
                let tid: String = r.get(1)?;
                let caller: String = r.get(2)?;
                let pc_be: Vec<u8> = r.get(4)?;
                let Some(pc) = blob_to_addr(&pc_be) else {
                    continue;
                };
                code_edges_by_caller
                    .entry((nid, tid, caller.clone()))
                    .or_default()
                    .push(CodeEdgeEntry {
                        caller_unit_id: caller,
                        call_index: r.get(3)?,
                        pc,
                        pc_be,
                        callee_name: r.get(5)?,
                        callee_addr_be: r.get(6)?,
                        edge_kind: r.get(7)?,
                    });
            }
        }
        for edges in code_edges_by_caller.values_mut() {
            edges.sort_by_key(|e| e.pc);
        }

        let idx = Self {
            bindings,
            bindings_by_proc_fd,
            bindings_by_sock,
            bindings_by_proc_path,
            tls_bindings_by_proc,
            objects,
            objects_by_addr,
            links,
            links_by_node,
            roots,
            roots_by_obj,
            goroutines,
            goroutine_by_addr,
            elf_threads,
            elf_threads_by_target,
            elf_thread_by_tid,
            unwound_frames_by_target,
            code_units_sorted,
            code_unit_by_id,
            code_edges_by_caller,
        };

        Ok(idx)
    }

    fn find_code_unit(&self, node_id: &str, target_id: &str, pc: u64) -> Option<&CodeUnitEntry> {
        let vec = self
            .code_units_sorted
            .get(&(node_id.to_string(), target_id.to_string()))?;
        let pos = vec.partition_point(|u| u.start_addr <= pc);
        if pos == 0 {
            return None;
        }
        let cand = &vec[pos - 1];
        (cand.start_addr <= pc && pc < cand.end_addr).then_some(cand)
    }

    fn find_code_unit_by_id(
        &self,
        node_id: &str,
        target_id: &str,
        unit_id: &str,
    ) -> Option<&CodeUnitEntry> {
        let &i = self.code_unit_by_id.get(&(
            node_id.to_string(),
            target_id.to_string(),
            unit_id.to_string(),
        ))?;
        self.code_units_sorted
            .get(&(node_id.to_string(), target_id.to_string()))?
            .get(i)
    }

    fn find_callsite_edge(
        &self,
        node_id: &str,
        target_id: &str,
        caller_unit_id: &str,
        pc: u64,
    ) -> Option<&CodeEdgeEntry> {
        let edges = self.code_edges_by_caller.get(&(
            node_id.to_string(),
            target_id.to_string(),
            caller_unit_id.to_string(),
        ))?;
        let pos = edges.partition_point(|e| e.pc <= pc);
        if pos == 0 {
            return None;
        }
        let cand = &edges[pos - 1];
        (pc.saturating_sub(cand.pc) <= 16).then_some(cand)
    }

    /// Bidirectional BFS across `runtime_links` (up to depth 4, bounded) to collect
    /// wrapper/inner runtime objects (e.g., `http.persistConn <-> tls.Conn <-> net.TCPConn`).
    fn walk_linked_objects(
        &self,
        node_id: &str,
        target_id: &str,
        seeds: &[String],
    ) -> (Vec<String>, Vec<usize>) {
        let mut visited: HashSet<String> = HashSet::new();
        let mut ordered_objs: Vec<String> = Vec::new();
        let mut collected_links: Vec<usize> = Vec::new();
        let mut seen_links: HashSet<usize> = HashSet::new();
        let mut q: VecDeque<(String, usize)> = VecDeque::new();

        for s in seeds {
            if visited.insert(s.clone()) {
                ordered_objs.push(s.clone());
                q.push_back((s.clone(), 0));
            }
        }

        while let Some((cur, depth)) = q.pop_front() {
            if depth >= 4 || ordered_objs.len() >= 12 {
                continue;
            }
            let Some(l_indices) =
                self.links_by_node
                    .get(&(node_id.to_string(), target_id.to_string(), cur.clone()))
            else {
                continue;
            };
            for &li in l_indices {
                let link = &self.links[li];
                // Skip raw global-root noise edges during object-to-object handle traversal
                if link.source_id.starts_with("root:global:") {
                    continue;
                }
                if seen_links.insert(li) && collected_links.len() < 12 {
                    collected_links.push(li);
                }
                let next = if link.source_id == cur {
                    &link.dst_id
                } else {
                    &link.source_id
                };
                if next.starts_with("root:global:") {
                    continue;
                }
                if visited.insert(next.clone()) && ordered_objs.len() < 12 {
                    ordered_objs.push(next.clone());
                    q.push_back((next.clone(), depth + 1));
                }
            }
        }
        (ordered_objs, collected_links)
    }

    fn enrich_activity(
        &self,
        q: &ChainQuery<'_>,
        ev: &mut Vec<EvidenceItem>,
        detail_obj: &mut Map<String, Value>,
    ) -> ResolvedChainSummary {
        let mut summary = ResolvedChainSummary::default();
        let mut seen_ev: HashSet<(&'static str, String)> = ev
            .iter()
            .map(|e| (e.source_table, e.source_key.clone()))
            .collect();
        let mut push_ev = |item: EvidenceItem| {
            if seen_ev.insert((item.source_table, item.source_key.clone())) {
                ev.push(item);
            }
        };

        let mut matched_bindings: Vec<usize> = Vec::new();
        let mut seen_bind: HashSet<usize> = HashSet::new();

        if let Some(sa) = q.sock_addr {
            if let Some(list) = self.bindings_by_sock.get(&(q.node_id.to_string(), sa)) {
                for &bi in list {
                    if self.bindings[bi].process_key == q.process_key && seen_bind.insert(bi) {
                        matched_bindings.push(bi);
                    }
                }
            }
        }
        if let Some(fd) = q.fd {
            if let Some(list) = self.bindings_by_proc_fd.get(&(
                q.node_id.to_string(),
                q.process_key.to_string(),
                fd,
            )) {
                for &bi in list {
                    if seen_bind.insert(bi) {
                        matched_bindings.push(bi);
                    }
                }
            }
        }
        if matched_bindings.is_empty() {
            if let Some(fp) = q.file_path {
                if let Some(list) = self.bindings_by_proc_path.get(&(
                    q.node_id.to_string(),
                    q.process_key.to_string(),
                    fp.to_string(),
                )) {
                    for &bi in list {
                        if seen_bind.insert(bi) {
                            matched_bindings.push(bi);
                        }
                    }
                }
            }
        }
        // For decrypted TLS sessions whose session row has no sock_addr_be/fd:
        // link strictly if SNI/host matches remote_endpoint OR process has a unique TLS socket binding.
        if matched_bindings.is_empty() && q.sock_addr.is_none() && q.fd.is_none() {
            if let Some(tls_list) = self
                .tls_bindings_by_proc
                .get(&(q.node_id.to_string(), q.process_key.to_string()))
            {
                let mut distinct_socks: HashSet<u64> = HashSet::new();
                let mut host_matched: Vec<usize> = Vec::new();
                let hint_host = q.tls_sni_hint.and_then(|h| {
                    let s = h.trim();
                    let bare = s.split(':').next().unwrap_or(s);
                    (!bare.is_empty()).then_some(bare)
                });
                for &bi in tls_list {
                    let b = &self.bindings[bi];
                    if let Some(sa) = b.sock_addr {
                        distinct_socks.insert(sa);
                    }
                    if let (Some(hh), Some(rem)) = (hint_host, b.remote_endpoint.as_deref()) {
                        if rem.contains(hh) {
                            host_matched.push(bi);
                        }
                    }
                }
                let chosen: &[usize] = if !host_matched.is_empty() {
                    &host_matched
                } else if distinct_socks.len() == 1 {
                    tls_list.as_slice()
                } else {
                    &[]
                };
                for &bi in chosen {
                    if seen_bind.insert(bi) {
                        matched_bindings.push(bi);
                    }
                    if let Some(sa) = self.bindings[bi].sock_addr {
                        if let Some(list) = self.bindings_by_sock.get(&(q.node_id.to_string(), sa))
                        {
                            for &bi2 in list {
                                if self.bindings[bi2].process_key == q.process_key
                                    && seen_bind.insert(bi2)
                                {
                                    matched_bindings.push(bi2);
                                }
                            }
                        }
                    }
                }
            }
        }

        // Prioritize typed runtime handles over generic `kernel_fd`
        matched_bindings.sort_by_key(|&bi| {
            let b = &self.bindings[bi];
            (
                i32::from(b.handle_type == "kernel_fd"),
                i32::from(!b.handle_type.contains("tls.Conn")),
                b.binding_id,
            )
        });
        matched_bindings.truncate(8);

        let effective_tid: Option<String> = q.target_id.map(str::to_string).or_else(|| {
            matched_bindings
                .first()
                .map(|&bi| self.bindings[bi].target_id.clone())
        });

        let mut bind_chain = Vec::new();
        let mut seed_objs: Vec<String> = q.seed_object_ids.clone();
        for &bi in &matched_bindings {
            let b = &self.bindings[bi];
            if b.handle_type != "kernel_fd" {
                summary.has_typed_handle = true;
            }
            if summary.resolved_sock_addr.is_none() && b.sock_addr.is_some() {
                summary.resolved_sock_addr = b.sock_addr;
                summary.resolved_sock_be = b.sock_be.clone();
            }
            if summary.resolved_fd.is_none() && b.fd.is_some() {
                summary.resolved_fd = b.fd;
            }
            if self.objects.contains_key(&(
                q.node_id.to_string(),
                b.target_id.clone(),
                b.object_id.clone(),
            )) {
                seed_objs.push(b.object_id.clone());
            }
            push_ev(EvidenceItem {
                source_table: "resource_bindings",
                source_key: b.binding_id.to_string(),
                node_id: q.node_id.to_string(),
                input_id: Some(format!("core:{}", b.target_id)),
                address_be: b.sock_be.clone(),
                file_offset: None,
                byte_length: None,
            });
            bind_chain.push(json!({
                "binding_id": b.binding_id,
                "runtime_family": b.runtime_family,
                "handle_type": b.handle_type,
                "binding_kind": b.binding_kind,
                "object_id": b.object_id,
                "fd": b.fd,
                "resource_kind": b.resource_kind,
                "sock_addr": b.sock_addr.map(|a| format!("{a:#x}")),
                "file_path": b.file_path,
                "remote_endpoint": b.remote_endpoint,
                "basis": b.basis,
            }));
        }

        let mut obj_chain = Vec::new();
        let mut link_chain = Vec::new();
        let mut root_chain = Vec::new();
        let mut g_chain = Vec::new();
        let mut elf_t_chain = Vec::new();
        let mut frame_chain = Vec::new();
        let mut cu_chain = Vec::new();
        let mut ce_chain = Vec::new();

        if let Some(ref tid_str) = effective_tid {
            for &addr in &q.seed_object_addrs {
                if let Some(oids) =
                    self.objects_by_addr
                        .get(&(q.node_id.to_string(), tid_str.clone(), addr))
                {
                    for oid in oids {
                        seed_objs.push(oid.clone());
                    }
                }
            }

            let (reached_objs, reached_links) =
                self.walk_linked_objects(q.node_id, tid_str, &seed_objs);

            let mut seen_pcs: HashSet<u64> = HashSet::new();
            let mut collected_pcs: Vec<u64> = Vec::new();
            let mut add_pc = |pc: u64| {
                if pc != 0 && seen_pcs.insert(pc) && collected_pcs.len() < 16 {
                    collected_pcs.push(pc);
                }
            };
            for &pc in &q.seed_pcs {
                add_pc(pc);
            }

            // Runtime objects
            for oid in &reached_objs {
                if let Some(obj) =
                    self.objects
                        .get(&(q.node_id.to_string(), tid_str.clone(), oid.clone()))
                {
                    push_ev(EvidenceItem {
                        source_table: "runtime_objects",
                        source_key: format!("{tid_str}:{}", obj.object_id),
                        node_id: q.node_id.to_string(),
                        input_id: Some(format!("core:{tid_str}")),
                        address_be: obj.addr_be.clone(),
                        file_offset: None,
                        byte_length: None,
                    });
                    obj_chain.push(json!({
                        "object_id": obj.object_id,
                        "type_name": obj.type_name,
                        "object_kind": obj.object_kind,
                        "addr": obj.addr.map(|a| format!("{a:#x}")),
                        "summary": obj.summary_text,
                    }));
                }
            }

            // Runtime links
            for li in reached_links {
                let link = &self.links[li];
                let dst_addr = self
                    .objects
                    .get(&(q.node_id.to_string(), tid_str.clone(), link.dst_id.clone()))
                    .and_then(|o| o.addr_be.clone());
                push_ev(EvidenceItem {
                    source_table: "runtime_links",
                    source_key: format!("{tid_str}:{}", link.link_id),
                    node_id: q.node_id.to_string(),
                    input_id: Some(format!("core:{tid_str}")),
                    address_be: dst_addr,
                    file_offset: None,
                    byte_length: None,
                });
                link_chain.push(json!({
                    "link_id": link.link_id,
                    "source_id": link.source_id,
                    "dst_id": link.dst_id,
                    "relationship": link.relationship,
                    "member_name": link.member_name,
                    "basis": link.basis,
                }));
            }

            // Runtime roots -> Goroutines (Go)
            let mut matched_roots: Vec<usize> = Vec::new();
            let mut seen_roots: HashSet<usize> = HashSet::new();
            for oid in &reached_objs {
                if let Some(r_indices) =
                    self.roots_by_obj
                        .get(&(q.node_id.to_string(), tid_str.clone(), oid.clone()))
                {
                    for &ri in r_indices {
                        if seen_roots.insert(ri) {
                            matched_roots.push(ri);
                        }
                    }
                }
            }
            matched_roots.sort_by_key(|&ri| {
                let r = &self.roots[ri];
                (
                    i32::from(r.goroutine_addr.is_none()),
                    i32::from(r.kind != "goroutine_frame"),
                    r.frame_index.unwrap_or(i64::MAX),
                )
            });
            matched_roots.truncate(10);

            let mut seen_g_addrs: HashSet<u64> = HashSet::new();
            for ri in matched_roots {
                let rt = &self.roots[ri];
                if rt.goroutine_addr.is_some() {
                    summary.has_active_runtime_stack = true;
                }
                push_ev(EvidenceItem {
                    source_table: "runtime_roots",
                    source_key: format!("{tid_str}:{}", rt.root_id),
                    node_id: q.node_id.to_string(),
                    input_id: Some(format!("core:{tid_str}")),
                    address_be: rt.slot_addr_be.clone().or_else(|| rt.raw_pc_be.clone()),
                    file_offset: None,
                    byte_length: None,
                });
                root_chain.push(json!({
                    "root_id": rt.root_id,
                    "kind": rt.kind,
                    "root_name": rt.root_name,
                    "goroutine_addr": rt.goroutine_addr.map(|a| format!("{a:#x}")),
                    "frame_index": rt.frame_index,
                    "func_name": rt.func_name,
                    "raw_pc": rt.raw_pc.map(|p| format!("{p:#x}")),
                    "target_object_id": rt.target_object_id,
                    "basis": rt.basis,
                }));
                if let Some(rpc) = rt.raw_pc {
                    add_pc(rpc);
                }
                if let Some(ga) = rt.goroutine_addr {
                    if seen_g_addrs.insert(ga) && g_chain.len() < 6 {
                        if let Some(&gi) = self.goroutine_by_addr.get(&(
                            q.node_id.to_string(),
                            tid_str.clone(),
                            ga,
                        )) {
                            let g = &self.goroutines[gi];
                            push_ev(EvidenceItem {
                                source_table: "goroutines",
                                source_key: format!("{tid_str}:{}@{:#x}", g.goid, g.g_addr),
                                node_id: q.node_id.to_string(),
                                input_id: Some(format!("core:{tid_str}")),
                                address_be: Some(g.g_addr_be.clone()),
                                file_offset: None,
                                byte_length: None,
                            });
                            g_chain.push(json!({
                                "goid": g.goid,
                                "g_addr": format!("{:#x}", g.g_addr),
                                "status": g.status_label,
                                "waitreason": g.waitreason,
                                "top_func": g.top_func_name,
                                "top_pc": g.top_pc.map(|p| format!("{p:#x}")),
                            }));
                            if let Some(tpc) = g.top_pc {
                                add_pc(tpc);
                            }
                        }
                    }
                }
            }

            // Native & Rust `elf_threads` + unwound `frames`
            let mut matched_elf_threads: Vec<usize> = Vec::new();
            if let Some(tid_num) = q.tid {
                if let Some(&ei) =
                    self.elf_thread_by_tid
                        .get(&(q.node_id.to_string(), tid_str.clone(), tid_num))
                {
                    matched_elf_threads.push(ei);
                }
            } else if g_chain.is_empty() {
                if let Some(list) = self
                    .elf_threads_by_target
                    .get(&(q.node_id.to_string(), tid_str.clone()))
                {
                    for &ei in list.iter().take(2) {
                        matched_elf_threads.push(ei);
                    }
                }
            }
            for ei in matched_elf_threads {
                let et = &self.elf_threads[ei];
                push_ev(EvidenceItem {
                    source_table: "elf_threads",
                    source_key: format!("{}:{}", et.input_id, et.thread_index),
                    node_id: q.node_id.to_string(),
                    input_id: Some(et.input_id.clone()),
                    address_be: et.rip_be.clone(),
                    file_offset: None,
                    byte_length: None,
                });
                elf_t_chain.push(json!({
                    "input_id": et.input_id,
                    "thread_index": et.thread_index,
                    "tid": et.tid,
                    "orig_rax": et.orig_rax,
                    "syscall": et.orig_rax.and_then(x86_64_syscall_name),
                    "rip": et.rip.map(|p| format!("{p:#x}")),
                }));
                if let Some(rip) = et.rip {
                    add_pc(rip);
                }
            }

            // Attach unwound Native/Rust frames when relevant (`elf_threads` present or no Go stack)
            if !elf_t_chain.is_empty() && g_chain.is_empty() {
                if let Some(frames) = self
                    .unwound_frames_by_target
                    .get(&(q.node_id.to_string(), tid_str.clone()))
                {
                    for fr in frames.iter().take(6) {
                        add_pc(fr.pc);
                        frame_chain.push(json!({
                            "object_id": fr.object_id,
                            "index": fr.index,
                            "function": fr.function,
                            "pc": format!("{:#x}", fr.pc),
                            "code_unit_id": fr.code_unit_id,
                            "image": fr.image,
                            "method": fr.method,
                        }));
                    }
                }
            }

            // Resolve `code_units` + exact callsite `code_edges` for every collected PC
            let mut seen_cu: HashSet<String> = HashSet::new();
            let mut seen_ce: HashSet<(String, i64)> = HashSet::new();
            for pc in collected_pcs {
                let Some(cu) = self.find_code_unit(q.node_id, tid_str, pc) else {
                    continue;
                };
                if seen_cu.insert(cu.unit_id.clone()) && cu_chain.len() < 10 {
                    push_ev(EvidenceItem {
                        source_table: "code_units",
                        source_key: format!("{tid_str}:{}", cu.unit_id),
                        node_id: q.node_id.to_string(),
                        input_id: Some(format!("core:{tid_str}")),
                        address_be: Some(cu.start_addr_be.clone()),
                        file_offset: None,
                        byte_length: Some(cu.end_addr.saturating_sub(cu.start_addr) as i64),
                    });
                    cu_chain.push(json!({
                        "unit_id": cu.unit_id,
                        "name": cu.name,
                        "dialect": cu.dialect,
                        "start_addr": format!("{:#x}", cu.start_addr),
                        "end_addr": format!("{:#x}", cu.end_addr),
                        "source_file": cu.source_file,
                        "source_line": cu.source_line,
                    }));
                }
                if let Some(ce) = self.find_callsite_edge(q.node_id, tid_str, &cu.unit_id, pc) {
                    if seen_ce.insert((ce.caller_unit_id.clone(), ce.call_index))
                        && ce_chain.len() < 10
                    {
                        push_ev(EvidenceItem {
                            source_table: "code_edges",
                            source_key: format!(
                                "{tid_str}:{}:{}",
                                ce.caller_unit_id, ce.call_index
                            ),
                            node_id: q.node_id.to_string(),
                            input_id: Some(format!("core:{tid_str}")),
                            address_be: Some(ce.pc_be.clone()),
                            file_offset: None,
                            byte_length: None,
                        });
                        ce_chain.push(json!({
                            "caller_unit_id": ce.caller_unit_id,
                            "call_index": ce.call_index,
                            "pc": format!("{:#x}", ce.pc),
                            "callee_name": ce.callee_name,
                            "callee_addr": ce.callee_addr_be.as_deref().and_then(blob_to_hex),
                            "edge_kind": ce.edge_kind,
                        }));
                    }
                }
            }
        }

        let mut chain_obj = Map::new();
        if !g_chain.is_empty() {
            chain_obj.insert("goroutines".into(), Value::Array(g_chain));
        }
        if !elf_t_chain.is_empty() {
            chain_obj.insert("elf_threads".into(), Value::Array(elf_t_chain));
        }
        if !frame_chain.is_empty() {
            chain_obj.insert("stack_frames".into(), Value::Array(frame_chain));
        }
        if !root_chain.is_empty() {
            chain_obj.insert("runtime_roots".into(), Value::Array(root_chain));
        }
        if !cu_chain.is_empty() {
            chain_obj.insert("code_units".into(), Value::Array(cu_chain));
        }
        if !ce_chain.is_empty() {
            chain_obj.insert("code_edges".into(), Value::Array(ce_chain));
        }
        if !obj_chain.is_empty() {
            chain_obj.insert("runtime_objects".into(), Value::Array(obj_chain));
        }
        if !link_chain.is_empty() {
            chain_obj.insert("runtime_links".into(), Value::Array(link_chain));
        }
        if !bind_chain.is_empty() {
            chain_obj.insert("resource_bindings".into(), Value::Array(bind_chain));
        }
        if !chain_obj.is_empty() {
            detail_obj.insert("evidence_chain".into(), Value::Object(chain_obj));
        }

        summary
    }
}

// =============================================================================
// Objective Low-Level Helpers (Linux x86-64 Syscall ABI & Runtime Call Classifiers)
// =============================================================================

fn x86_64_syscall_name(nr: i64) -> Option<&'static str> {
    match nr {
        0 => Some("read"),
        1 => Some("write"),
        2 => Some("open"),
        17 => Some("pread64"),
        18 => Some("pwrite64"),
        19 => Some("readv"),
        20 => Some("writev"),
        44 => Some("sendto"),
        45 => Some("recvfrom"),
        46 => Some("sendmsg"),
        47 => Some("recvmsg"),
        56 => Some("clone"),
        57 => Some("fork"),
        58 => Some("vfork"),
        59 => Some("execve"),
        60 => Some("exit"),
        85 => Some("creat"),
        231 => Some("exit_group"),
        257 => Some("openat"),
        295 => Some("preadv"),
        296 => Some("pwritev"),
        299 => Some("recvmmsg"),
        307 => Some("sendmmsg"),
        322 => Some("execveat"),
        327 => Some("preadv2"),
        328 => Some("pwritev2"),
        435 => Some("clone3"),
        437 => Some("openat2"),
        _ => None,
    }
}

fn parse_reg_i64(regs: Option<&Value>, key: &str) -> Option<i64> {
    let v = regs?.get(key)?;
    if let Some(n) = v.as_i64() {
        return Some(n);
    }
    if let Some(u) = v.as_u64() {
        return Some(u as i64);
    }
    v.as_str().and_then(parse_hex_addr).map(|u| u as i64)
}

/// Classify a low-level function currently executing on a live thread/goroutine call stack
/// strictly into its KAIROS 9-verb canonical relationship (exact libc/syscall/Rust-std/Go-std primitives).
fn classify_live_stack_call(name: &str) -> Option<&'static str> {
    if matches!(
        name,
        "execve" | "execveat" | "execv" | "execvp" | "execvpe" | "syscall.Exec"
    ) {
        return Some("exec");
    }
    if name.contains("os/exec.(*Cmd).Start") || name.contains("std::process::Command::spawn") {
        return Some("start");
    }
    if matches!(
        name,
        "open" | "open64" | "__open64" | "openat" | "openat64" | "__openat_2" | "syscall.openat"
    ) || name.contains("os.OpenFile")
        || name.contains("std::fs::File::open")
        || name.contains("std::fs::OpenOptions::open")
    {
        return Some("open");
    }
    None
}

fn format_blob_preview(bytes: &[u8], max_chars: usize) -> Option<String> {
    let trimmed = bytes
        .iter()
        .rposition(|&b| b != 0)
        .map(|end| &bytes[..=end])
        .unwrap_or(&[]);
    if trimmed.is_empty() {
        return None;
    }
    let sample = &trimmed[..trimmed.len().min(512)];
    let is_elf = sample.starts_with(b"\x7fELF");
    if !is_elf {
        let printable = sample
            .iter()
            .filter(|&&b| (0x20..=0x7e).contains(&b) || matches!(b, b'\n' | b'\r' | b'\t'))
            .count();
        if printable * 100 >= sample.len() * 65 {
            let lossy = String::from_utf8_lossy(&trimmed[..trimmed.len().min(2048)]);
            let mut out = String::with_capacity(max_chars.min(lossy.len()));
            let mut prev_space = false;
            for ch in lossy.chars() {
                if out.chars().count() >= max_chars {
                    break;
                }
                if ch == '\r' || ch == '\n' || ch == '\t' || ch == ' ' {
                    if !prev_space && !out.is_empty() {
                        out.push(' ');
                    }
                    prev_space = true;
                } else if ch.is_control() {
                    out.push('.');
                    prev_space = false;
                } else {
                    out.push(ch);
                    prev_space = false;
                }
            }
            let s = out.trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    let hex_n = trimmed.len().min(24);
    let hex_part = trimmed[..hex_n]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let prefix = if is_elf { "[ELF] " } else { "[binary] " };
    let suffix = if trimmed.len() > hex_n { " ..." } else { "" };
    Some(format!("{prefix}{hex_part}{suffix}"))
}

fn is_tty_path(path: &str) -> bool {
    path.starts_with("/dev/pts/") || path.starts_with("/dev/tty") || path == "/dev/console"
}

fn deleted_label(path: &str) -> String {
    if path.ends_with(" (deleted)") {
        path.to_string()
    } else {
        format!("{path} (deleted)")
    }
}

fn is_noise_open_path(path: &str) -> bool {
    if path.is_empty()
        || path == "/dev/null"
        || path == "/dev/zero"
        || path == "/dev/urandom"
        || path == "/dev/random"
        || path.starts_with("anon_inode:")
        || path.starts_with("socket:")
        || path.starts_with("pipe:")
        || path.starts_with("/proc/")
        || path.starts_with("/sys/")
    {
        return true;
    }
    is_pseudo_fs_path(path) && !path.contains("memfd:")
}

fn is_residual_tcp_state(state: &str, is_timewait: bool) -> bool {
    is_timewait
        || matches!(
            state,
            "TIME_WAIT"
                | "CLOSE"
                | "CLOSE_WAIT"
                | "FIN_WAIT1"
                | "FIN_WAIT2"
                | "LAST_ACK"
                | "CLOSING"
        )
}

fn parse_endpoint_ip_port(ep: &str) -> (Option<String>, Option<i64>) {
    let trimmed = ep.trim();
    let body = trimmed
        .strip_prefix("tcp:")
        .or_else(|| trimmed.strip_prefix("udp:"))
        .unwrap_or(trimmed);
    if let Some(rest) = body.strip_prefix('[') {
        if let Some((ip, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<i64>().ok());
            return (normalize_ip(Some(ip)), port);
        }
    }
    if let Some((h, p)) = body.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<i64>() {
                return (normalize_ip(Some(h)), Some(port));
            }
        }
    }
    (normalize_ip(Some(body)), None)
}

fn extract_hex_addr_field(v: &Value, ptr: &str) -> Option<u64> {
    let f = v.pointer(ptr)?;
    if let Some(s) = f.as_str() {
        return parse_hex_addr(s);
    }
    f.as_u64()
}

/// Materialize all 9 KAIROS provenance verbs (`start`, `close`, `clone`, `open`, `exec`, `read`,
/// `write`, `send`, `receive`) into `activities` and `activity_evidence` across all nodes in the
/// unified Schema v13 database using strictly objective kernel & runtime evidence.
pub(crate) fn materialize_activities_v13(db: &Connection) -> Result<usize> {
    db.execute("DELETE FROM activity_evidence", [])?;
    db.execute("DELETE FROM activities", [])?;

    // -------------------------------------------------------------------------
    // Load cross-node reference indices & multi-runtime evidence chain index
    // -------------------------------------------------------------------------
    let rt_chain = RuntimeChainIndex::load(db)?;

    let mut node_capture_ns: HashMap<String, Option<i64>> = HashMap::new();
    {
        let mut s = db.prepare("SELECT node_id, capture_started_ns FROM capture_nodes")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            node_capture_ns.insert(r.get(0)?, r.get(1)?);
        }
    }

    let mut pod_by_ip: HashMap<String, (String, String, Option<String>)> = HashMap::new();
    let mut pod_ip_counts: HashMap<String, usize> = HashMap::new();
    let mut raw_pods: Vec<(String, String, Option<String>, Option<String>)> = Vec::new();
    {
        let mut s = db.prepare("SELECT node_id, pod_uid, pod_name, pod_ip FROM pods")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let uid: String = r.get(1)?;
            let pname: Option<String> = r.get(2)?;
            let pip = normalize_ip(r.get::<_, Option<String>>(3)?.as_deref());
            if let Some(ref ip) = pip {
                if !is_loopback_or_unspecified(Some(ip)) {
                    *pod_ip_counts.entry(ip.clone()).or_default() += 1;
                }
            }
            raw_pods.push((nid, uid, pname, pip));
        }
    }
    for (nid, uid, pname, pip) in raw_pods {
        if let Some(ip) = pip {
            if pod_ip_counts.get(&ip) == Some(&1) {
                pod_by_ip.insert(ip, (nid, uid, pname));
            }
        }
    }

    // Load recovered initial-stack command-line `argv` vectors from Core `runtime_objects`
    #[derive(Clone)]
    struct ProcArgvVec {
        object_id: String,
        argv: Vec<String>,
        stack_va_be: Option<Vec<u8>>,
    }
    let mut proc_argv_by_target: HashMap<(String, String), ProcArgvVec> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT node_id, target_id, object_id, fields_json
             FROM runtime_objects
             WHERE object_kind = 'native_process_vector' AND fields_json IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let tid: String = r.get(1)?;
            let oid: String = r.get(2)?;
            let fjson: String = r.get(3)?;
            let Ok(val) = serde_json::from_str::<Value>(&fjson) else {
                continue;
            };
            let argv: Vec<String> = val
                .get("argv")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if argv.is_empty() {
                continue;
            }
            let stack_va_be = val
                .get("stack_vaddr")
                .and_then(Value::as_str)
                .and_then(parse_hex_addr)
                .map(|a| addr_to_blob(a).to_vec());
            proc_argv_by_target
                .entry((nid, tid))
                .or_insert(ProcArgvVec {
                    object_id: oid,
                    argv,
                    stack_va_be,
                });
        }
    }

    let mut procs: Vec<ProcMeta> = Vec::new();
    let mut proc_by_key: HashMap<(String, String), usize> = HashMap::new();
    let mut proc_by_target: HashMap<(String, String), usize> = HashMap::new();
    let mut procs_by_pid: HashMap<(String, i64), Vec<usize>> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT node_id, process_key, lifecycle, target_id, host_pid, ppid, parent_process_key,
                    comm, exe_path, exe_inode_addr_be, exe_unlinked, spoofed_comm,
                    mm_addr_be, starttime_ticks, start_boottime_ns, task_addr_be,
                    pod_uid, pod_name, container_id, pidns_inum, is_shim_exec_child,
                    delta_ticks_after_sandbox, exit_status, term_signal, argv_json
             FROM processes
             ORDER BY node_id, host_pid, process_key",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let idx = procs.len();
            let nid: String = r.get(0)?;
            let pkey: String = r.get(1)?;
            let tid: Option<String> = r.get(3)?;
            let pid: i64 = r.get(4)?;
            let pm = ProcMeta {
                node_id: nid.clone(),
                process_key: pkey.clone(),
                lifecycle: r.get(2)?,
                target_id: tid.clone(),
                host_pid: pid,
                ppid: r.get(5)?,
                parent_process_key: r.get(6)?,
                comm: r.get(7)?,
                exe_path: r.get(8)?,
                exe_inode_addr_be: r.get(9)?,
                exe_unlinked: r.get::<_, i64>(10)? != 0,
                spoofed_comm: r.get::<_, i64>(11)? != 0,
                mm_addr_be: r.get(12)?,
                starttime_ticks: r.get(13)?,
                start_boottime_ns: r.get(14)?,
                task_addr_be: r.get(15)?,
                pod_uid: normalize_pod_uid(r.get::<_, Option<String>>(16)?.as_deref()),
                pod_name: r.get(17)?,
                container_id: r.get(18)?,
                pidns_inum: r.get(19)?,
                is_shim_exec_child: r.get::<_, i64>(20)? != 0,
                delta_ticks_after_sandbox: r.get(21)?,
                exit_status: r.get(22)?,
                term_signal: r.get(23)?,
                argv_json: r.get(24)?,
            };
            proc_by_key.insert((nid.clone(), pkey), idx);
            if let Some(t) = tid {
                proc_by_target.insert((nid.clone(), t), idx);
            }
            procs_by_pid.entry((nid, pid)).or_default().push(idx);
            procs.push(pm);
        }
    }

    let resolve_pid = |node_id: &str, pid: i64| -> Option<&ProcMeta> {
        let list = procs_by_pid.get(&(node_id.to_string(), pid))?;
        list.iter()
            .map(|&i| &procs[i])
            .find(|p| p.lifecycle == "live")
            .or_else(|| list.first().map(|&i| &procs[i]))
    };

    // File inode & content lookup (indexed by BOTH `(node_id, inode_addr_be)` and `(node_id, path)`
    // so mount-relative `files.path` still matches full VFS `open_files.path` via exact kernel inode!)
    let mut file_inode_by_id: HashMap<(String, String), Vec<u8>> = HashMap::new();
    let mut file_blob_by_inode: HashMap<(String, Vec<u8>), FileBlobMeta> = HashMap::new();
    let mut file_blob_by_path: HashMap<(String, String), FileBlobMeta> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT f.node_id, f.file_id, f.path, f.inode_addr_be, f.cached_bytes,
                    fe.content_sha256, fe.source_file_offset, fe.phys_addr_be, fe.byte_length
             FROM files f
             LEFT JOIN file_extents fe
               ON fe.node_id = f.node_id AND fe.file_id = f.file_id AND fe.file_offset = 0",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let fid: String = r.get(1)?;
            let path: String = r.get(2)?;
            let ino_be: Option<Vec<u8>> = r.get(3)?;
            let cached_b: i64 = r.get(4)?;
            let sha: Option<Vec<u8>> = r.get(5)?;
            let soff: Option<i64> = r.get(6)?;
            let paddr: Option<Vec<u8>> = r.get(7)?;
            let blen: Option<i64> = r.get(8)?;
            if let Some(ref ino) = ino_be {
                file_inode_by_id.insert((nid.clone(), fid.clone()), ino.clone());
            }
            if sha.is_some() || ino_be.is_some() {
                let meta = FileBlobMeta {
                    file_id: fid.clone(),
                    inode_addr_be: ino_be.clone(),
                    content_sha256: sha,
                    source_file_offset: soff,
                    phys_addr_be: paddr,
                    byte_length: cached_b.max(blen.unwrap_or(0)),
                    preview_text: None,
                    source_table: if blen.is_some() {
                        "file_extents"
                    } else {
                        "files"
                    },
                    source_key: if blen.is_some() {
                        format!("{fid}:0")
                    } else {
                        fid
                    },
                };
                if let Some(ref ino) = ino_be {
                    file_blob_by_inode
                        .entry((nid.clone(), ino.clone()))
                        .and_modify(|existing| {
                            if existing.content_sha256.is_none() && meta.content_sha256.is_some() {
                                *existing = meta.clone();
                            }
                        })
                        .or_insert_with(|| meta.clone());
                }
                file_blob_by_path
                    .entry((nid, path))
                    .and_modify(|existing| {
                        if existing.content_sha256.is_none() && meta.content_sha256.is_some() {
                            *existing = meta.clone();
                        }
                    })
                    .or_insert(meta);
            }
        }
    }
    // Prefer decrypted / recovered drift_files blobs when backed by an actual file_id
    {
        let mut s = db.prepare(
            "SELECT node_id, drift_id, file_id, path, recovered_bytes,
                    COALESCE(decrypted_sha256, content_sha256), preview_text
             FROM drift_files
             WHERE COALESCE(decrypted_sha256, content_sha256) IS NOT NULL
               AND file_id IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let did: String = r.get(1)?;
            let fid: String = r.get(2)?;
            let path: String = r.get(3)?;
            let rec_b: i64 = r.get(4)?;
            let sha: Option<Vec<u8>> = r.get(5)?;
            let prev: Option<String> = r.get(6)?;
            let ino = file_inode_by_id.get(&(nid.clone(), fid)).cloned();
            let meta = FileBlobMeta {
                file_id: did.clone(),
                inode_addr_be: ino.clone(),
                content_sha256: sha,
                source_file_offset: None,
                phys_addr_be: ino.clone(),
                byte_length: rec_b,
                preview_text: prev,
                source_table: "drift_files",
                source_key: did,
            };
            if let Some(ref ino_b) = ino {
                file_blob_by_inode.insert((nid.clone(), ino_b.clone()), meta.clone());
            }
            file_blob_by_path.insert((nid, path), meta);
        }
    }

    let lookup_file_blob =
        |nid: &str, inode_be: Option<&[u8]>, path: &str| -> Option<&FileBlobMeta> {
            inode_be
                .and_then(|ino| file_blob_by_inode.get(&(nid.to_string(), ino.to_vec())))
                .or_else(|| file_blob_by_path.get(&(nid.to_string(), path.to_string())))
        };

    // Open files index
    let mut open_files: Vec<(String, OpenFileMeta)> = Vec::new();
    let mut open_file_by_key_fd: HashMap<(String, String, i64), usize> = HashMap::new();
    let mut pipe_readers: HashMap<(String, u64), Vec<(String, i64)>> = HashMap::new();
    let mut pipe_writers: HashMap<(String, u64), Vec<(String, i64)>> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT node_id, process_key, fd, file_addr_be, kind, path, inode_addr_be,
                    sk_addr_be, pipe_inode_addr_be, f_pos, f_mode, unlinked
             FROM open_files",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let pk: String = r.get(1)?;
            let fd: i64 = r.get(2)?;
            let sk_blob: Option<Vec<u8>> = r.get(7)?;
            let pipe_blob: Option<Vec<u8>> = r.get(8)?;
            let sk_addr = sk_blob.as_deref().and_then(blob_to_addr);
            let pipe_addr = pipe_blob.as_deref().and_then(blob_to_addr);
            let f_mode: Option<i64> = r.get(10)?;
            if let Some(pa) = pipe_addr {
                let mode = f_mode.unwrap_or(0);
                if (mode & 0x1) != 0 {
                    pipe_readers
                        .entry((nid.clone(), pa))
                        .or_default()
                        .push((pk.clone(), fd));
                }
                if (mode & 0x2) != 0 {
                    pipe_writers
                        .entry((nid.clone(), pa))
                        .or_default()
                        .push((pk.clone(), fd));
                }
            }
            let idx = open_files.len();
            open_file_by_key_fd.insert((nid.clone(), pk.clone(), fd), idx);
            open_files.push((
                nid,
                OpenFileMeta {
                    process_key: pk,
                    fd,
                    file_addr_be: r.get(3)?,
                    kind: r.get(4)?,
                    path: r.get(5)?,
                    inode_addr_be: r.get(6)?,
                    sk_addr,
                    pipe_addr,
                    f_pos: r.get(9)?,
                    f_mode,
                    unlinked: r.get::<_, Option<i64>>(11)?.unwrap_or(0) != 0,
                },
            ));
        }
    }

    // Sockets & socket owners index (across all nodes)
    type SockOwnerEntry = (String, i64, Option<String>);
    let mut sock_owners_map: HashMap<(String, u64), Vec<SockOwnerEntry>> = HashMap::new();
    {
        let mut s = db
            .prepare("SELECT node_id, sock_addr_be, process_key, fd, pod_uid FROM socket_owners")?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let sb: Vec<u8> = r.get(1)?;
            let Some(sa) = blob_to_addr(&sb) else {
                continue;
            };
            sock_owners_map.entry((nid, sa)).or_default().push((
                r.get(2)?,
                r.get(3)?,
                normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref()),
            ));
        }
    }

    let mut sockets: Vec<SockMeta> = Vec::new();
    let mut sock_by_node_addr: HashMap<(String, u64), usize> = HashMap::new();
    let mut sock_by_5tuple: HashMap<(String, String, i64, String, i64), Vec<usize>> =
        HashMap::new();
    {
        crate::timewait::register_pod_ip(db)?;
        let mut s = db.prepare(&format!(
            "SELECT s.node_id, s.sock_addr_be, protocol, s.state, s.netns_inum, src_ip, src_port,
                    dst_ip, dst_port, unix_path, peer_sk_addr_be, bytes_sent, bytes_received, is_timewait,
                    a.pod_uid, p.pod_name
             FROM sockets s LEFT JOIN ({}) a USING (node_id, sock_addr_be)
             LEFT JOIN pods p ON p.node_id = a.node_id AND p.pod_uid = a.pod_uid",
             crate::timewait::ATTRIBUTED_SOCKETS
        ))?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let sb: Vec<u8> = r.get(1)?;
            let Some(sa) = blob_to_addr(&sb) else {
                continue;
            };
            let proto: String = r.get(2)?;
            let state: String = r.get(3)?;
            let netns: Option<i64> = r.get(4)?;
            let sip = normalize_ip(r.get::<_, Option<String>>(5)?.as_deref());
            let sp: Option<i64> = r.get(6)?;
            let dip = normalize_ip(r.get::<_, Option<String>>(7)?.as_deref());
            let dp: Option<i64> = r.get(8)?;
            let peer_blob: Option<Vec<u8>> = r.get(10)?;
            let peer_sk_addr = peer_blob.as_deref().and_then(blob_to_addr);
            let owners = sock_owners_map
                .remove(&(nid.clone(), sa))
                .unwrap_or_default();
            let idx = sockets.len();
            sock_by_node_addr.insert((nid.clone(), sa), idx);
            if let (Some(ref si), Some(p1), Some(ref di), Some(p2)) = (&sip, sp, &dip, dp) {
                if p1 > 0 && p2 > 0 {
                    sock_by_5tuple
                        .entry((proto.to_ascii_lowercase(), si.clone(), p1, di.clone(), p2))
                        .or_default()
                        .push(idx);
                }
            }
            let pod_name = r.get(15)?;
            sockets.push(SockMeta {
                node_id: nid,
                sock_addr: sa,
                sock_be: sb,
                protocol: proto,
                state,
                netns_inum: netns,
                src_ip: sip,
                src_port: sp,
                dst_ip: dip,
                dst_port: dp,
                unix_path: r.get(9)?,
                peer_sk_addr,
                bytes_sent: r.get(11)?,
                bytes_received: r.get(12)?,
                is_timewait: r.get::<_, i64>(13)? != 0,
                attributed_pod: r.get::<_, Option<String>>(14)?.map(|uid| (uid, pod_name)),
                owners,
            });
        }
    }

    let resolve_sock_peer =
        |sk: &SockMeta| -> (&'static str, String, String, Option<String>, Option<String>) {
            if let Some(peer_va) = sk.peer_sk_addr {
                if let Some(&pidx) = sock_by_node_addr.get(&(sk.node_id.clone(), peer_va)) {
                    let peer_sk = &sockets[pidx];
                    if let Some((ppk, _, ppod)) = peer_sk.owners.first() {
                        if let Some(&proc_idx) =
                            proc_by_key.get(&(peer_sk.node_id.clone(), ppk.clone()))
                        {
                            let pm = &procs[proc_idx];
                            return (
                                "process",
                                pm.process_key.clone(),
                                pm.label(),
                                pm.pod_uid.clone().or_else(|| ppod.clone()),
                                Some(pm.node_id.clone()),
                            );
                        }
                    }
                    if let Some(ref up) = peer_sk.unix_path {
                        return (
                            "endpoint",
                            format!("unix:{up}"),
                            format!("unix:{up}"),
                            None,
                            None,
                        );
                    }
                }
            }
            if let (Some(ref si), Some(sp), Some(ref di), Some(dp)) =
                (&sk.src_ip, sk.src_port, &sk.dst_ip, sk.dst_port)
            {
                if sp > 0 && dp > 0 {
                    if let Some(rev_list) = sock_by_5tuple.get(&(
                        sk.protocol.to_ascii_lowercase(),
                        di.clone(),
                        dp,
                        si.clone(),
                        sp,
                    )) {
                        let is_lo = is_loopback_or_unspecified(Some(di));
                        if let Some(peer_sk) = rev_list.iter().map(|&i| &sockets[i]).find(|cand| {
                            cand.sock_addr != sk.sock_addr
                                && (!is_lo
                                    || (cand.node_id == sk.node_id
                                        && cand.netns_inum == sk.netns_inum))
                        }) {
                            if let Some((ppk, _, ppod)) = peer_sk.owners.first() {
                                if let Some(&proc_idx) =
                                    proc_by_key.get(&(peer_sk.node_id.clone(), ppk.clone()))
                                {
                                    let pm = &procs[proc_idx];
                                    return (
                                        "process",
                                        pm.process_key.clone(),
                                        pm.label(),
                                        pm.pod_uid.clone().or_else(|| ppod.clone()),
                                        Some(pm.node_id.clone()),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            if let Some(ref di) = sk.dst_ip {
                if let Some((pnid, puid, pname)) = pod_by_ip.get(di) {
                    let lbl = pname
                        .as_deref()
                        .map(|n| format!("pod:{n} ({})", sk.remote_label()))
                        .unwrap_or_else(|| format!("pod:{puid} ({})", sk.remote_label()));
                    return (
                        "pod",
                        puid.clone(),
                        lbl,
                        Some(puid.clone()),
                        Some(pnid.clone()),
                    );
                }
            }
            let ep = sk.remote_label();
            ("endpoint", ep.clone(), ep, None, None)
        };

    // Syscall buffers by (node_id, process_key, tid)
    #[derive(Clone)]
    struct SysBufInfo {
        buffer_id: i64,
        #[allow(dead_code)]
        direction: String,
        fd: Option<i64>,
        byte_length: i64,
        content_sha256: Option<Vec<u8>>,
        preview_text: Option<String>,
        buffer_va_be: Option<Vec<u8>>,
    }
    let mut sysbuf_by_thread: HashMap<(String, String, i64), Vec<SysBufInfo>> = HashMap::new();
    {
        let mut s = db.prepare(
            "SELECT buffer_id, node_id, process_key, tid, direction, fd, byte_length,
                    content_sha256, preview_text, buffer_va_be
             FROM data_buffers
             WHERE buffer_kind = 'syscall_buf' AND process_key IS NOT NULL AND tid IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(1)?;
            let pk: String = r.get(2)?;
            let tid: i64 = r.get(3)?;
            sysbuf_by_thread
                .entry((nid, pk, tid))
                .or_default()
                .push(SysBufInfo {
                    buffer_id: r.get(0)?,
                    direction: r.get(4)?,
                    fd: r.get(5)?,
                    byte_length: r.get(6)?,
                    content_sha256: r.get(7)?,
                    preview_text: r.get(8)?,
                    buffer_va_be: r.get(9)?,
                });
        }
    }

    let mut emitted: Vec<ActivitySpec> = Vec::new();
    let mut send_covered_socks: HashSet<(String, String, u64)> = HashSet::new();
    let mut recv_covered_socks: HashSet<(String, String, u64)> = HashSet::new();
    let mut skb_payload_dedup: HashSet<(String, u64, Vec<u8>)> = HashSet::new();
    let mut kernel_syscall_tids: HashSet<(String, String, i64)> = HashSet::new();

    // =========================================================================
    // 1. PROCESS-LEVEL KAIROS FACTS: START, CLONE, CLOSE, EXEC
    //    (Strictly grounded in kernel `task_struct`/`mm->exe_file` invariants and
    //     typed runtime subprocess structs; NO mere-existence rows!)
    // =========================================================================
    type ArgvRtObjRef = (String, Option<Vec<u8>>);
    let resolve_proc_argv = |pm: &ProcMeta| -> (Option<String>, Option<ArgvRtObjRef>) {
        if let Ok(v) = serde_json::from_str::<Vec<String>>(&pm.argv_json) {
            if !v.is_empty() {
                return (Some(v.join(" ")), None);
            }
        }
        if let Some(ref tid) = pm.target_id {
            if let Some(vec_info) = proc_argv_by_target.get(&(pm.node_id.clone(), tid.clone())) {
                return (
                    Some(vec_info.argv.join(" ")),
                    Some((vec_info.object_id.clone(), vec_info.stack_va_be.clone())),
                );
            }
        }
        (None, None)
    };

    for pm in &procs {
        let (ord_ns, tbasis) = pm.order_time();
        let proc_state = match pm.lifecycle.as_str() {
            "live" | "core_only" => "retained",
            _ => "residual",
        };
        let (argv_preview, argv_rtobj) = resolve_proc_argv(pm);

        // 1a. START / CLONE (user-space parent -> child via direct `task_struct.real_parent` or
        //     monotonic `starttime_ticks`-verified `ppid`)
        let mut resolved_direct_parent: Option<&ProcMeta> = None;
        if pm.host_pid > 1 && pm.is_userspace_task() {
            let direct_parent = pm
                .parent_process_key
                .as_deref()
                .and_then(|pk| proc_by_key.get(&(pm.node_id.clone(), pk.to_string())))
                .map(|&i| &procs[i])
                .filter(|parent| {
                    parent.process_key != pm.process_key && parent.is_userspace_task()
                });
            resolved_direct_parent = direct_parent;

            let ppid_parent = if direct_parent.is_none() {
                pm.ppid
                    .filter(|&pp| pp > 1 && pp != pm.host_pid)
                    .and_then(|pp| resolve_pid(&pm.node_id, pp))
                    .filter(|parent| {
                        parent.process_key != pm.process_key
                            && parent.is_userspace_task()
                            && match (parent.starttime_ticks, pm.starttime_ticks) {
                                (Some(pt), Some(ct)) => pt <= ct,
                                _ => true,
                            }
                    })
            } else {
                None
            };

            if let Some((parent, cert, raw_basis)) = direct_parent
                .map(|p| (p, "observed", "task_real_parent"))
                .or_else(|| ppid_parent.map(|p| (p, "derived", "process_ppid")))
            {
                let cross_pidns = parent
                    .pidns_inum
                    .zip(pm.pidns_inum)
                    .is_some_and(|(pp, cp)| pp != cp);
                let is_container_start = cross_pidns || pm.is_shim_exec_child;
                let (verb, basis_name) = if is_container_start {
                    (
                        "start",
                        if pm.is_shim_exec_child {
                            "shim_exec_start"
                        } else {
                            "container_namespace_start"
                        },
                    )
                } else {
                    ("clone", raw_basis)
                };

                let mut ev = vec![
                    EvidenceItem {
                        source_table: "processes",
                        source_key: pm.process_key.clone(),
                        node_id: pm.node_id.clone(),
                        input_id: Some("lime:primary".to_string()),
                        address_be: pm.task_addr_be.clone(),
                        file_offset: None,
                        byte_length: None,
                    },
                    EvidenceItem {
                        source_table: "processes",
                        source_key: parent.process_key.clone(),
                        node_id: parent.node_id.clone(),
                        input_id: Some("lime:primary".to_string()),
                        address_be: parent.task_addr_be.clone(),
                        file_offset: None,
                        byte_length: None,
                    },
                ];
                if let (Some(ref tid), Some((ref oid, ref sva))) = (&pm.target_id, &argv_rtobj) {
                    ev.push(EvidenceItem {
                        source_table: "runtime_objects",
                        source_key: format!("{tid}:{oid}"),
                        node_id: pm.node_id.clone(),
                        input_id: Some(format!("core:{tid}")),
                        address_be: sva.clone(),
                        file_offset: None,
                        byte_length: None,
                    });
                }
                let mut d = Map::new();
                d.insert("child_lifecycle".into(), json!(pm.lifecycle));
                d.insert("child_exe_path".into(), json!(pm.exe_path));
                d.insert("is_shim_exec_child".into(), json!(pm.is_shim_exec_child));
                d.insert("cross_pidns".into(), json!(cross_pidns));
                d.insert(
                    "delta_ticks_after_sandbox".into(),
                    json!(pm.delta_ticks_after_sandbox),
                );
                d.insert("exit_status".into(), json!(pm.exit_status));
                d.insert("term_signal".into(), json!(pm.term_signal));
                if let Some(ref cmdline) = argv_preview {
                    d.insert("argv".into(), json!(cmdline));
                }
                emitted.push(ActivitySpec {
                    node_id: pm.node_id.clone(),
                    dst_node_id: None,
                    subject_kind: "process",
                    subject_id: parent.process_key.clone(),
                    subject_label: parent.label(),
                    subject_pod_uid: parent.pod_uid.clone(),
                    verb,
                    object_kind: "process",
                    object_id: pm.process_key.clone(),
                    object_label: pm.label(),
                    object_pod_uid: pm.pod_uid.clone(),
                    temporal_state: proc_state,
                    certainty: cert,
                    basis: basis_name.to_string(),
                    order_ns: ord_ns,
                    time_basis: tbasis,
                    data_buffer_id: None,
                    session_id: None,
                    content_sha256: None,
                    data_bytes: argv_preview.as_ref().map(|s| s.len() as i64),
                    data_preview: argv_preview.clone().or_else(|| pm.exe_path.clone()),
                    detail_json: Value::Object(d).to_string(),
                    evidence: ev,
                });
            }
        }

        // 1b. EXEC (Process -> File): objective Linux kernel `mm->exe_file` replacement invariant.
        //     Only emitted when `exe_path` is present AND either `mm_addr_be` confirms userland `mm`
        //     with `direct_parent`'s `exe_path` differing (proving `execve` replaced the binary image
        //     after `clone`), `is_shim_exec_child` is set, or `exe_unlinked` (`i_nlink == 0`) is observed.
        if pm.mm_addr_be.is_some() || pm.exe_unlinked || pm.is_shim_exec_child {
            if let Some(ref exe) = pm.exe_path {
                let differs_from_parent = pm.mm_addr_be.is_some()
                    && resolved_direct_parent
                        .is_some_and(|parent| parent.exe_path.as_deref() != Some(exe.as_str()));
                if !exe.is_empty()
                    && (differs_from_parent || pm.exe_unlinked || pm.is_shim_exec_child)
                {
                    let fb = lookup_file_blob(&pm.node_id, pm.exe_inode_addr_be.as_deref(), exe);
                    let mut ev = vec![EvidenceItem {
                        source_table: "processes",
                        source_key: pm.process_key.clone(),
                        node_id: pm.node_id.clone(),
                        input_id: Some("lime:primary".to_string()),
                        address_be: pm
                            .exe_inode_addr_be
                            .clone()
                            .or_else(|| pm.mm_addr_be.clone())
                            .or_else(|| pm.task_addr_be.clone()),
                        file_offset: None,
                        byte_length: None,
                    }];
                    if let (Some(ref tid), Some((ref oid, ref sva))) = (&pm.target_id, &argv_rtobj)
                    {
                        ev.push(EvidenceItem {
                            source_table: "runtime_objects",
                            source_key: format!("{tid}:{oid}"),
                            node_id: pm.node_id.clone(),
                            input_id: Some(format!("core:{tid}")),
                            address_be: sva.clone(),
                            file_offset: None,
                            byte_length: None,
                        });
                    }
                    if let Some(f) = fb {
                        ev.push(EvidenceItem {
                            source_table: f.source_table,
                            source_key: f.source_key.clone(),
                            node_id: pm.node_id.clone(),
                            input_id: Some("lime:primary".to_string()),
                            address_be: f.phys_addr_be.clone().or_else(|| f.inode_addr_be.clone()),
                            file_offset: f.source_file_offset,
                            byte_length: Some(f.byte_length),
                        });
                    }
                    let mut d = Map::new();
                    d.insert("exe_path".into(), json!(exe));
                    d.insert("exe_unlinked".into(), json!(pm.exe_unlinked));
                    d.insert("spoofed_comm".into(), json!(pm.spoofed_comm));
                    d.insert("comm".into(), json!(pm.comm));
                    d.insert(
                        "exe_inode_addr".into(),
                        json!(pm.exe_inode_addr_be.as_deref().and_then(blob_to_hex)),
                    );
                    if let Some(parent) = resolved_direct_parent {
                        d.insert("parent_process_key".into(), json!(parent.process_key));
                        d.insert("parent_exe_path".into(), json!(parent.exe_path));
                    }
                    if let Some(ref cmdline) = argv_preview {
                        d.insert("argv".into(), json!(cmdline));
                    }
                    rt_chain.enrich_activity(
                        &ChainQuery {
                            node_id: &pm.node_id,
                            process_key: &pm.process_key,
                            target_id: pm.target_id.as_deref(),
                            file_path: Some(exe.as_str()),
                            ..Default::default()
                        },
                        &mut ev,
                        &mut d,
                    );
                    let exec_label = if pm.exe_unlinked {
                        deleted_label(exe)
                    } else {
                        exe.clone()
                    };
                    let exec_basis = if pm.exe_unlinked {
                        "unlinked_exe_image"
                    } else if pm.is_shim_exec_child {
                        "shim_exec_image"
                    } else {
                        "mm_exe_differs_from_parent"
                    };
                    let exec_preview = argv_preview.clone().or_else(|| {
                        if pm.spoofed_comm {
                            Some(format!("{} (comm='{}' != exe)", exec_label, pm.comm))
                        } else {
                            Some(exec_label.clone())
                        }
                    });
                    emitted.push(ActivitySpec {
                        node_id: pm.node_id.clone(),
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "exec",
                        object_kind: "file",
                        object_id: exe.clone(),
                        object_label: exec_label,
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: if pm.exe_unlinked {
                            "residual"
                        } else {
                            proc_state
                        },
                        certainty: "observed",
                        basis: exec_basis.to_string(),
                        order_ns: ord_ns,
                        time_basis: tbasis,
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: fb.and_then(|f| f.content_sha256.clone()),
                        data_bytes: fb
                            .map(|f| f.byte_length)
                            .or_else(|| exec_preview.as_ref().map(|s| s.len() as i64)),
                        data_preview: exec_preview,
                        detail_json: Value::Object(d).to_string(),
                        evidence: ev,
                    });
                }
            }
        }

        // 1c. CLOSE (Process -> Process): terminated process recovered from kernel `task_struct`
        //     slab (`lifecycle == 'exited_slab'`) or carrying a kernel `exit_status` / `term_signal`.
        if pm.lifecycle == "exited_slab" || pm.exit_status.is_some() || pm.term_signal.is_some() {
            let mut status_parts = Vec::new();
            if let Some(es) = pm.exit_status {
                status_parts.push(format!("exit_status={es}"));
            }
            if let Some(sig) = pm.term_signal {
                status_parts.push(format!("term_signal={sig}"));
            }
            if let Some(ref exe) = pm.exe_path {
                status_parts.push(format!("exe={exe}"));
            }
            if let Some(ref cmdline) = argv_preview {
                status_parts.push(format!("argv={cmdline}"));
            }
            let close_preview = if status_parts.is_empty() {
                format!("exited task {} (pid={})", pm.comm, pm.host_pid)
            } else {
                format!("{} ({})", status_parts.join(" "), pm.comm)
            };
            let mut d = Map::new();
            d.insert("lifecycle".into(), json!(pm.lifecycle));
            d.insert("comm".into(), json!(pm.comm));
            d.insert("host_pid".into(), json!(pm.host_pid));
            d.insert("exit_status".into(), json!(pm.exit_status));
            d.insert("term_signal".into(), json!(pm.term_signal));
            d.insert("parent_process_key".into(), json!(pm.parent_process_key));
            if let Some(ref exe) = pm.exe_path {
                d.insert("exe_path".into(), json!(exe));
            }
            emitted.push(ActivitySpec {
                node_id: pm.node_id.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone(),
                verb: "close",
                object_kind: "process",
                object_id: pm.process_key.clone(),
                object_label: pm.label(),
                object_pod_uid: pm.pod_uid.clone(),
                temporal_state: "residual",
                certainty: "observed",
                basis: "exited_task_slab".to_string(),
                order_ns: ord_ns,
                time_basis: tbasis,
                data_buffer_id: None,
                session_id: None,
                content_sha256: None,
                data_bytes: Some(close_preview.len() as i64),
                data_preview: Some(close_preview),
                detail_json: Value::Object(d).to_string(),
                evidence: vec![EvidenceItem {
                    source_table: "processes",
                    source_key: pm.process_key.clone(),
                    node_id: pm.node_id.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: pm.task_addr_be.clone(),
                    file_offset: None,
                    byte_length: None,
                }],
            });
        }
    }

    // 1d. START (+ EXEC) from typed runtime subprocess structs (`go_exec_cmd` / `exec.Cmd` / `rust_process_child`)
    {
        let mut s = db.prepare(
            "SELECT node_id, target_id, object_id, addr_be, type_name, fields_json
             FROM runtime_objects
             WHERE object_kind IN ('go_exec_cmd', 'rust_process_child')
                OR type_name LIKE '%exec.Cmd%'
                OR type_name LIKE '%process::Child%'",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let tid: String = r.get(1)?;
            let oid: String = r.get(2)?;
            let addr_be: Option<Vec<u8>> = r.get(3)?;
            let tname: String = r.get(4)?;
            let fjson: Option<String> = r.get(5)?;
            let Some(&pidx) = proc_by_target.get(&(nid.clone(), tid.clone())) else {
                continue;
            };
            let parent = &procs[pidx];
            let Some(val) = fjson
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok())
            else {
                continue;
            };
            let cpid = val
                .get("child_pid")
                .or_else(|| val.get("pid"))
                .or_else(|| val.pointer("/fields/Process/fields/Pid"))
                .or_else(|| val.pointer("/fields/id"))
                .and_then(Value::as_i64)
                .filter(|&p| p > 0);
            let cpath = val
                .get("path")
                .or_else(|| val.get("program"))
                .or_else(|| val.pointer("/fields/Path"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            if cpid.is_none() && cpath.is_none() {
                continue;
            }
            let matched_child = cpid.and_then(|pid| {
                resolve_pid(&nid, pid).filter(|child| {
                    let same_pidns =
                        parent.pidns_inum.is_some() && child.pidns_inum == parent.pidns_inum;
                    let same_pod = parent.pod_uid.is_some() && child.pod_uid == parent.pod_uid;
                    let direct_parent = child.ppid == Some(parent.host_pid);
                    direct_parent || (same_pidns && (!parent.is_containerized() || same_pod))
                })
            });
            let (obj_id, obj_lbl, obj_pod, state) = if let Some(child) = matched_child {
                (
                    child.process_key.clone(),
                    child.label(),
                    child.pod_uid.clone(),
                    if child.lifecycle == "live" {
                        "retained"
                    } else {
                        "residual"
                    },
                )
            } else if let Some(pid) = cpid {
                (
                    format!("pid:{pid}"),
                    format!("{} (ns_pid={pid}, exited)", cpath.unwrap_or("child")),
                    parent.pod_uid.clone(),
                    "residual",
                )
            } else {
                let p = cpath.unwrap_or("child");
                (
                    format!("exec:{oid}"),
                    p.to_string(),
                    parent.pod_uid.clone(),
                    "residual",
                )
            };
            let args_preview = val
                .get("args")
                .or_else(|| val.pointer("/fields/Args"))
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .filter(|s| !s.is_empty())
                .or_else(|| cpath.map(str::to_string));

            let mut ev = vec![EvidenceItem {
                source_table: "runtime_objects",
                source_key: format!("{tid}:{oid}"),
                node_id: nid.clone(),
                input_id: Some(format!("core:{tid}")),
                address_be: addr_be.clone(),
                file_offset: None,
                byte_length: None,
            }];
            if let Some(child) = matched_child {
                ev.push(EvidenceItem {
                    source_table: "processes",
                    source_key: child.process_key.clone(),
                    node_id: child.node_id.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: child.task_addr_be.clone(),
                    file_offset: None,
                    byte_length: None,
                });
            }
            let mut detail_map = val.as_object().cloned().unwrap_or_default();
            detail_map.insert("runtime_object_id".into(), json!(oid));
            rt_chain.enrich_activity(
                &ChainQuery {
                    node_id: &nid,
                    process_key: &parent.process_key,
                    target_id: Some(&tid),
                    seed_object_ids: vec![oid.clone()],
                    seed_object_addrs: addr_be
                        .as_deref()
                        .and_then(blob_to_addr)
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
                &mut ev,
                &mut detail_map,
            );
            let detail_str = Value::Object(detail_map).to_string();
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: parent.process_key.clone(),
                subject_label: parent.label(),
                subject_pod_uid: parent.pod_uid.clone(),
                verb: "start",
                object_kind: "process",
                object_id: obj_id,
                object_label: obj_lbl,
                object_pod_uid: obj_pod,
                temporal_state: state,
                certainty: "observed",
                basis: format!("runtime_subprocess:{tname}"),
                order_ns: node_capture_ns.get(&nid).copied().flatten(),
                time_basis: Some("capture_started_ns"),
                data_buffer_id: None,
                session_id: None,
                content_sha256: None,
                data_bytes: args_preview.as_ref().map(|s| s.len() as i64),
                data_preview: args_preview.clone(),
                detail_json: detail_str.clone(),
                evidence: ev.clone(),
            });
            if let Some(bin_path) = cpath {
                emitted.push(ActivitySpec {
                    node_id: nid.clone(),
                    dst_node_id: None,
                    subject_kind: "process",
                    subject_id: parent.process_key.clone(),
                    subject_label: parent.label(),
                    subject_pod_uid: parent.pod_uid.clone(),
                    verb: "exec",
                    object_kind: "file",
                    object_id: bin_path.to_string(),
                    object_label: bin_path.to_string(),
                    object_pod_uid: parent.pod_uid.clone(),
                    temporal_state: state,
                    certainty: "observed",
                    basis: format!("runtime_subprocess_exec:{tname}"),
                    order_ns: node_capture_ns.get(&nid).copied().flatten(),
                    time_basis: Some("capture_started_ns"),
                    data_buffer_id: None,
                    session_id: None,
                    content_sha256: None,
                    data_bytes: args_preview.as_ref().map(|s| s.len() as i64),
                    data_preview: args_preview,
                    detail_json: detail_str,
                    evidence: ev,
                });
            }
        }
    }

    // =========================================================================
    // 2. ACTIVE IN-PROGRESS SYSCALLS (Kernel `threads` + Core `elf_threads` + `data_buffers`)
    // =========================================================================
    #[allow(clippy::too_many_arguments)]
    let mut emit_syscall_activity =
        |nid: &str,
         pm: &ProcMeta,
         tid: i64,
         sys: &str,
         arg0: Option<i64>,
         arg2: Option<i64>,
         rip: Option<u64>,
         path_arg: Option<String>,
         argv_json: Option<String>,
         basis_prefix: &str,
         mut base_ev: Vec<EvidenceItem>| {
            let cap_ns = node_capture_ns.get(nid).copied().flatten();
            let sbuf = sysbuf_by_thread
                .get(&(nid.to_string(), pm.process_key.clone(), tid))
                .and_then(|v| v.first());
            if let Some(sb) = sbuf {
                base_ev.push(EvidenceItem {
                    source_table: "data_buffers",
                    source_key: sb.buffer_id.to_string(),
                    node_id: nid.to_string(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: sb.buffer_va_be.clone(),
                    file_offset: None,
                    byte_length: Some(sb.byte_length),
                });
            }

            type FdTargetResolved = (
                &'static str,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<u64>,
                Option<String>,
            );
            let resolve_fd_target = |fd: i64, ev_out: &mut Vec<EvidenceItem>| -> FdTargetResolved {
                if let Some(&of_idx) =
                    open_file_by_key_fd.get(&(nid.to_string(), pm.process_key.clone(), fd))
                {
                    let of = &open_files[of_idx].1;
                    ev_out.push(EvidenceItem {
                        source_table: "open_files",
                        source_key: format!("{}:{}", of.process_key, of.fd),
                        node_id: nid.to_string(),
                        input_id: Some("lime:primary".to_string()),
                        address_be: of.file_addr_be.clone().or_else(|| of.inode_addr_be.clone()),
                        file_offset: None,
                        byte_length: None,
                    });
                    if let Some(sa) = of.sk_addr {
                        if let Some(&sidx) = sock_by_node_addr.get(&(nid.to_string(), sa)) {
                            let sk = &sockets[sidx];
                            ev_out.push(EvidenceItem {
                                source_table: "sockets",
                                source_key: format!("{sa:#x}"),
                                node_id: nid.to_string(),
                                input_id: Some("lime:primary".to_string()),
                                address_be: Some(sk.sock_be.clone()),
                                file_offset: None,
                                byte_length: None,
                            });
                            let (k, id, lbl, pod, dnid) = resolve_sock_peer(sk);
                            return (k, id, lbl, pod, dnid, Some(sa), None);
                        }
                        return (
                            "socket",
                            format!("sock:{sa:#x}"),
                            format!("sock:{sa:#x}"),
                            None,
                            None,
                            Some(sa),
                            None,
                        );
                    }
                    if let Some(pa) = of.pipe_addr {
                        return (
                            "pipe",
                            format!("pipe:{pa:#x}"),
                            format!("pipe:{pa:#x}"),
                            None,
                            None,
                            None,
                            None,
                        );
                    }
                    if is_tty_path(&of.path) {
                        return (
                            "tty",
                            of.path.clone(),
                            of.path.clone(),
                            pm.pod_uid.clone(),
                            None,
                            None,
                            Some(of.path.clone()),
                        );
                    }
                    if of.path.starts_with("pipe:") {
                        return (
                            "pipe",
                            of.path.clone(),
                            of.path.clone(),
                            pm.pod_uid.clone(),
                            None,
                            None,
                            Some(of.path.clone()),
                        );
                    }
                    return (
                        "file",
                        of.path.clone(),
                        of.path.clone(),
                        pm.pod_uid.clone(),
                        None,
                        None,
                        Some(of.path.clone()),
                    );
                }
                (
                    "file",
                    format!("fd:{fd}"),
                    format!("fd:{fd}"),
                    pm.pod_uid.clone(),
                    None,
                    None,
                    None,
                )
            };

            let mut finish_and_push =
                |verb: &'static str,
                 okind: &'static str,
                 oid: String,
                 olbl: String,
                 opod: Option<String>,
                 dnid: Option<String>,
                 basis: String,
                 data_buffer_id: Option<i64>,
                 content_sha256: Option<Vec<u8>>,
                 data_bytes: Option<i64>,
                 data_preview: Option<String>,
                 fd_opt: Option<i64>,
                 sock_opt: Option<u64>,
                 fpath_opt: Option<String>,
                 mut detail_map: Map<String, Value>,
                 mut ev_vec: Vec<EvidenceItem>| {
                    rt_chain.enrich_activity(
                        &ChainQuery {
                            node_id: nid,
                            process_key: &pm.process_key,
                            target_id: pm.target_id.as_deref(),
                            fd: fd_opt,
                            sock_addr: sock_opt,
                            file_path: fpath_opt.as_deref(),
                            tid: Some(tid),
                            seed_pcs: rip.into_iter().collect(),
                            ..Default::default()
                        },
                        &mut ev_vec,
                        &mut detail_map,
                    );
                    emitted.push(ActivitySpec {
                        node_id: nid.to_string(),
                        dst_node_id: dnid,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb,
                        object_kind: okind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: opod,
                        temporal_state: "in_progress",
                        certainty: "observed",
                        basis,
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id,
                        session_id: None,
                        content_sha256,
                        data_bytes,
                        data_preview,
                        detail_json: Value::Object(detail_map).to_string(),
                        evidence: ev_vec,
                    });
                };

            match sys {
                "clone" | "clone3" | "fork" | "vfork" => {
                    let mut d = Map::new();
                    d.insert("tid".into(), json!(tid));
                    d.insert("syscall".into(), json!(sys));
                    finish_and_push(
                        "clone",
                        "process",
                        format!("pending_child:{}:{tid}", pm.process_key),
                        format!("child ({sys})"),
                        pm.pod_uid.clone(),
                        None,
                        format!("{basis_prefix}:{sys}"),
                        None,
                        None,
                        None,
                        Some(format!("tid={tid} {sys}")),
                        None,
                        None,
                        None,
                        d,
                        base_ev,
                    );
                }
                "exit" | "exit_group" => {
                    let mut d = Map::new();
                    d.insert("tid".into(), json!(tid));
                    d.insert("syscall".into(), json!(sys));
                    d.insert("exit_code".into(), json!(arg0));
                    finish_and_push(
                        "close",
                        "process",
                        pm.process_key.clone(),
                        pm.label(),
                        pm.pod_uid.clone(),
                        None,
                        format!("{basis_prefix}:{sys}"),
                        None,
                        None,
                        None,
                        Some(format!("{sys}(code={arg0:?})")),
                        None,
                        None,
                        None,
                        d,
                        base_ev,
                    );
                }
                "execve" | "execveat" => {
                    let target_path = path_arg.unwrap_or_else(|| "unknown".to_string());
                    let prev = argv_json
                        .as_deref()
                        .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
                        .filter(|v| !v.is_empty())
                        .map(|v| v.join(" "))
                        .or_else(|| Some(target_path.clone()));
                    let mut d = Map::new();
                    d.insert("tid".into(), json!(tid));
                    d.insert("syscall".into(), json!(sys));
                    d.insert("path".into(), json!(target_path));
                    finish_and_push(
                        "exec",
                        "file",
                        target_path.clone(),
                        target_path.clone(),
                        pm.pod_uid.clone(),
                        None,
                        format!("{basis_prefix}:{sys}"),
                        None,
                        None,
                        prev.as_ref().map(|s| s.len() as i64),
                        prev,
                        None,
                        None,
                        Some(target_path),
                        d,
                        base_ev,
                    );
                }
                "open" | "openat" | "openat2" | "creat" => {
                    if let Some(p) = path_arg.filter(|p| !is_noise_open_path(p)) {
                        let mut d = Map::new();
                        d.insert("tid".into(), json!(tid));
                        d.insert("syscall".into(), json!(sys));
                        d.insert("path".into(), json!(p));
                        finish_and_push(
                            "open",
                            "file",
                            p.clone(),
                            p.clone(),
                            pm.pod_uid.clone(),
                            None,
                            format!("{basis_prefix}:{sys}"),
                            None,
                            None,
                            None,
                            None,
                            None,
                            None,
                            Some(p),
                            d,
                            base_ev,
                        );
                    }
                }
                "read" | "pread64" | "readv" | "preadv" | "preadv2" => {
                    let fd = arg0.or_else(|| sbuf.and_then(|b| b.fd)).unwrap_or(-1);
                    let (okind, oid, olbl, opod, dnid, sock_a, fp) =
                        resolve_fd_target(fd, &mut base_ev);
                    let is_sock = matches!(okind, "socket" | "endpoint" | "pod" | "process");
                    let verb = if is_sock { "receive" } else { "read" };
                    let basis = if is_sock {
                        format!("{basis_prefix}:{sys}_on_socket")
                    } else {
                        format!("{basis_prefix}:{sys}")
                    };
                    if is_sock {
                        if let Some(sa) = sock_a {
                            recv_covered_socks.insert((
                                nid.to_string(),
                                pm.process_key.clone(),
                                sa,
                            ));
                        }
                    }
                    let mut d = Map::new();
                    d.insert("tid".into(), json!(tid));
                    d.insert("syscall".into(), json!(sys));
                    d.insert("fd".into(), json!(fd));
                    finish_and_push(
                        verb,
                        okind,
                        oid,
                        olbl,
                        opod,
                        dnid,
                        basis,
                        sbuf.map(|b| b.buffer_id),
                        sbuf.and_then(|b| b.content_sha256.clone()),
                        sbuf.map(|b| b.byte_length).or(arg2),
                        sbuf.and_then(|b| b.preview_text.clone()),
                        (fd >= 0).then_some(fd),
                        sock_a,
                        fp,
                        d,
                        base_ev,
                    );
                }
                "write" | "pwrite64" | "writev" | "pwritev" | "pwritev2" => {
                    let fd = arg0.or_else(|| sbuf.and_then(|b| b.fd)).unwrap_or(-1);
                    let (okind, oid, olbl, opod, dnid, sock_a, fp) =
                        resolve_fd_target(fd, &mut base_ev);
                    let is_sock = matches!(okind, "socket" | "endpoint" | "pod" | "process");
                    let verb = if is_sock { "send" } else { "write" };
                    let basis = if is_sock {
                        format!("{basis_prefix}:{sys}_on_socket")
                    } else {
                        format!("{basis_prefix}:{sys}")
                    };
                    if is_sock {
                        if let Some(sa) = sock_a {
                            send_covered_socks.insert((
                                nid.to_string(),
                                pm.process_key.clone(),
                                sa,
                            ));
                        }
                    }
                    let mut d = Map::new();
                    d.insert("tid".into(), json!(tid));
                    d.insert("syscall".into(), json!(sys));
                    d.insert("fd".into(), json!(fd));
                    finish_and_push(
                        verb,
                        okind,
                        oid,
                        olbl,
                        opod,
                        dnid,
                        basis,
                        sbuf.map(|b| b.buffer_id),
                        sbuf.and_then(|b| b.content_sha256.clone()),
                        sbuf.map(|b| b.byte_length).or(arg2),
                        sbuf.and_then(|b| b.preview_text.clone()),
                        (fd >= 0).then_some(fd),
                        sock_a,
                        fp,
                        d,
                        base_ev,
                    );
                }
                "sendto" | "sendmsg" | "sendmmsg" => {
                    let fd = arg0.unwrap_or(-1);
                    let (okind, oid, olbl, opod, dnid, sock_a, fp) =
                        resolve_fd_target(fd, &mut base_ev);
                    if let Some(sa) = sock_a {
                        send_covered_socks.insert((nid.to_string(), pm.process_key.clone(), sa));
                    }
                    let mut d = Map::new();
                    d.insert("tid".into(), json!(tid));
                    d.insert("syscall".into(), json!(sys));
                    d.insert("fd".into(), json!(fd));
                    finish_and_push(
                        "send",
                        okind,
                        oid,
                        olbl,
                        opod,
                        dnid,
                        format!("{basis_prefix}:{sys}"),
                        sbuf.map(|b| b.buffer_id),
                        sbuf.and_then(|b| b.content_sha256.clone()),
                        sbuf.map(|b| b.byte_length).or(arg2),
                        sbuf.and_then(|b| b.preview_text.clone()),
                        (fd >= 0).then_some(fd),
                        sock_a,
                        fp,
                        d,
                        base_ev,
                    );
                }
                "recvfrom" | "recvmsg" | "recvmmsg" => {
                    let fd = arg0.unwrap_or(-1);
                    let (okind, oid, olbl, opod, dnid, sock_a, fp) =
                        resolve_fd_target(fd, &mut base_ev);
                    if let Some(sa) = sock_a {
                        recv_covered_socks.insert((nid.to_string(), pm.process_key.clone(), sa));
                    }
                    let mut d = Map::new();
                    d.insert("tid".into(), json!(tid));
                    d.insert("syscall".into(), json!(sys));
                    d.insert("fd".into(), json!(fd));
                    finish_and_push(
                        "receive",
                        okind,
                        oid,
                        olbl,
                        opod,
                        dnid,
                        format!("{basis_prefix}:{sys}"),
                        sbuf.map(|b| b.buffer_id),
                        sbuf.and_then(|b| b.content_sha256.clone()),
                        sbuf.map(|b| b.byte_length).or(arg2),
                        sbuf.and_then(|b| b.preview_text.clone()),
                        (fd >= 0).then_some(fd),
                        sock_a,
                        fp,
                        d,
                        base_ev,
                    );
                }
                _ => {}
            }
        };

    // 2a. Kernel `threads` halted syscalls
    {
        let mut s = db.prepare(
            "SELECT node_id, process_key, tid, task_addr_be, syscall_name,
                    arg0, arg2, rip_be, path_arg, argv_args_json
             FROM threads
             WHERE syscall_name IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let pk: String = r.get(1)?;
            let tid: i64 = r.get(2)?;
            let taddr: Option<Vec<u8>> = r.get(3)?;
            let sys: String = r.get(4)?;
            let arg0: Option<i64> = r.get(5)?;
            let arg2: Option<i64> = r.get(6)?;
            let rip_be: Option<Vec<u8>> = r.get(7)?;
            let rip = rip_be.as_deref().and_then(blob_to_addr);
            let path_arg: Option<String> = r.get(8)?;
            let argv_json: Option<String> = r.get(9)?;
            let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            kernel_syscall_tids.insert((nid.clone(), pk.clone(), tid));
            let base_ev = vec![EvidenceItem {
                source_table: "threads",
                source_key: format!("{pk}:{tid}"),
                node_id: nid.clone(),
                input_id: Some("lime:primary".to_string()),
                address_be: taddr.or(rip_be),
                file_offset: None,
                byte_length: None,
            }];
            emit_syscall_activity(
                &nid,
                pm,
                tid,
                &sys,
                arg0,
                arg2,
                rip,
                path_arg,
                argv_json,
                "active_syscall",
                base_ev,
            );
        }
    }

    // 2b. Core `elf_threads` halted syscalls (Native / Rust / Go core dumps when not already
    //     emitted by kernel `threads` for the same TID)
    for et in &rt_chain.elf_threads {
        let Some(nr) = et.orig_rax else { continue };
        let Some(sys) = x86_64_syscall_name(nr) else {
            continue;
        };
        let Some(&pidx) = proc_by_target.get(&(et.node_id.clone(), et.target_id.clone())) else {
            continue;
        };
        let pm = &procs[pidx];
        if kernel_syscall_tids.contains(&(et.node_id.clone(), pm.process_key.clone(), et.tid)) {
            continue;
        }
        let arg0 = parse_reg_i64(et.regs.as_ref(), "rdi");
        let arg2 = parse_reg_i64(et.regs.as_ref(), "rdx");
        let base_ev = vec![EvidenceItem {
            source_table: "elf_threads",
            source_key: format!("{}:{}", et.input_id, et.thread_index),
            node_id: et.node_id.clone(),
            input_id: Some(et.input_id.clone()),
            address_be: et.rip_be.clone(),
            file_offset: None,
            byte_length: None,
        }];
        emit_syscall_activity(
            &et.node_id,
            pm,
            et.tid,
            sys,
            arg0,
            arg2,
            et.rip,
            None,
            None,
            "elf_thread_syscall",
            base_ev,
        );
    }

    // 2c. Live execution stack low-level calls (Native & Rust `elf_threads` + `frames`,
    //     Go `goroutines` + `runtime_roots`, resolved via `code_units` + `code_edges`)
    {
        let mut seen_stack_call: HashSet<(String, String, &'static str, String)> = HashSet::new();
        // Native & Rust unwound stack frames
        for ((nid, tid_str), frames) in &rt_chain.unwound_frames_by_target {
            let Some(&pidx) = proc_by_target.get(&(nid.clone(), tid_str.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            let cap_ns = node_capture_ns.get(nid).copied().flatten();
            for fr in frames {
                let cu_opt = fr
                    .code_unit_id
                    .as_deref()
                    .and_then(|uid| rt_chain.find_code_unit_by_id(nid, tid_str, uid))
                    .or_else(|| rt_chain.find_code_unit(nid, tid_str, fr.pc));
                let ce_opt = cu_opt
                    .and_then(|cu| rt_chain.find_callsite_edge(nid, tid_str, &cu.unit_id, fr.pc));

                let call_name = ce_opt
                    .and_then(|ce| ce.callee_name.as_deref())
                    .filter(|n| classify_live_stack_call(n).is_some())
                    .or_else(|| {
                        classify_live_stack_call(&fr.function).map(|_| fr.function.as_str())
                    });
                let Some(cname) = call_name else { continue };
                let Some(verb) = classify_live_stack_call(cname) else {
                    continue;
                };
                if !seen_stack_call.insert((
                    nid.clone(),
                    pm.process_key.clone(),
                    verb,
                    cname.to_string(),
                )) {
                    continue;
                }
                let mut ev = vec![EvidenceItem {
                    source_table: "runtime_objects",
                    source_key: format!("{tid_str}:{}", fr.object_id),
                    node_id: nid.clone(),
                    input_id: Some(format!("core:{tid_str}")),
                    address_be: Some(fr.pc_be.clone()),
                    file_offset: None,
                    byte_length: None,
                }];
                let mut d = Map::new();
                d.insert("frame_index".into(), json!(fr.index));
                d.insert("caller_function".into(), json!(fr.function));
                d.insert("callee_function".into(), json!(cname));
                d.insert("pc".into(), json!(format!("{:#x}", fr.pc)));
                d.insert("unwind_method".into(), json!(fr.method));
                rt_chain.enrich_activity(
                    &ChainQuery {
                        node_id: nid,
                        process_key: &pm.process_key,
                        target_id: Some(tid_str),
                        seed_pcs: vec![fr.pc],
                        ..Default::default()
                    },
                    &mut ev,
                    &mut d,
                );
                let okind = match verb {
                    "exec" | "open" => "file",
                    "start" | "clone" | "close" => "process",
                    _ => "socket",
                };
                emitted.push(ActivitySpec {
                    node_id: nid.clone(),
                    dst_node_id: None,
                    subject_kind: "process",
                    subject_id: pm.process_key.clone(),
                    subject_label: pm.label(),
                    subject_pod_uid: pm.pod_uid.clone(),
                    verb,
                    object_kind: okind,
                    object_id: format!("call:{cname}@{:#x}", fr.pc),
                    object_label: format!("{cname} ({})", fr.function),
                    object_pod_uid: pm.pod_uid.clone(),
                    temporal_state: "in_progress",
                    certainty: "observed",
                    basis: format!("runtime_stack_call:{cname}"),
                    order_ns: cap_ns,
                    time_basis: Some("capture_started_ns"),
                    data_buffer_id: None,
                    session_id: None,
                    content_sha256: None,
                    data_bytes: None,
                    data_preview: Some(format!("{} -> {cname} @ {:#x}", fr.function, fr.pc)),
                    detail_json: Value::Object(d).to_string(),
                    evidence: ev,
                });
            }
        }

        // Go live goroutine stack roots calling concrete low-level primitives
        for ((nid, tid_str, oid), r_indices) in &rt_chain.roots_by_obj {
            let Some(&pidx) = proc_by_target.get(&(nid.clone(), tid_str.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            let cap_ns = node_capture_ns.get(nid).copied().flatten();
            for &ri in r_indices {
                let rt = &rt_chain.roots[ri];
                if rt.goroutine_addr.is_none() {
                    continue;
                }
                let Some(rpc) = rt.raw_pc else { continue };
                let cu_opt = rt_chain.find_code_unit(nid, tid_str, rpc);
                let ce_opt = cu_opt
                    .and_then(|cu| rt_chain.find_callsite_edge(nid, tid_str, &cu.unit_id, rpc));
                let call_name = ce_opt
                    .and_then(|ce| ce.callee_name.as_deref())
                    .filter(|n| classify_live_stack_call(n).is_some())
                    .or_else(|| {
                        rt.func_name
                            .as_deref()
                            .filter(|n| classify_live_stack_call(n).is_some())
                    });
                let Some(cname) = call_name else { continue };
                let Some(verb) = classify_live_stack_call(cname) else {
                    continue;
                };
                if !seen_stack_call.insert((
                    nid.clone(),
                    pm.process_key.clone(),
                    verb,
                    cname.to_string(),
                )) {
                    continue;
                }
                let mut ev = vec![EvidenceItem {
                    source_table: "runtime_roots",
                    source_key: format!("{tid_str}:{}", rt.root_id),
                    node_id: nid.clone(),
                    input_id: Some(format!("core:{tid_str}")),
                    address_be: rt.raw_pc_be.clone().or_else(|| rt.slot_addr_be.clone()),
                    file_offset: None,
                    byte_length: None,
                }];
                let mut d = Map::new();
                d.insert("frame_index".into(), json!(rt.frame_index));
                d.insert("caller_function".into(), json!(rt.func_name));
                d.insert("callee_function".into(), json!(cname));
                d.insert("pc".into(), json!(format!("{rpc:#x}")));
                rt_chain.enrich_activity(
                    &ChainQuery {
                        node_id: nid,
                        process_key: &pm.process_key,
                        target_id: Some(tid_str),
                        seed_object_ids: vec![oid.clone()],
                        seed_pcs: vec![rpc],
                        ..Default::default()
                    },
                    &mut ev,
                    &mut d,
                );
                let okind = match verb {
                    "exec" | "open" => "file",
                    "start" | "clone" | "close" => "process",
                    _ => "socket",
                };
                emitted.push(ActivitySpec {
                    node_id: nid.clone(),
                    dst_node_id: None,
                    subject_kind: "process",
                    subject_id: pm.process_key.clone(),
                    subject_label: pm.label(),
                    subject_pod_uid: pm.pod_uid.clone(),
                    verb,
                    object_kind: okind,
                    object_id: format!("call:{cname}@{rpc:#x}"),
                    object_label: format!(
                        "{cname} ({})",
                        rt.func_name.as_deref().unwrap_or("goroutine")
                    ),
                    object_pod_uid: pm.pod_uid.clone(),
                    temporal_state: "in_progress",
                    certainty: "observed",
                    basis: format!("runtime_stack_call:{cname}"),
                    order_ns: cap_ns,
                    time_basis: Some("capture_started_ns"),
                    data_buffer_id: None,
                    session_id: None,
                    content_sha256: None,
                    data_bytes: None,
                    data_preview: Some(format!(
                        "{} -> {cname} @ {rpc:#x}",
                        rt.func_name.as_deref().unwrap_or("goroutine")
                    )),
                    detail_json: Value::Object(d).to_string(),
                    evidence: ev,
                });
            }
        }
    }

    // =========================================================================
    // 3. FILE & STREAM I/O: OPEN, READ, WRITE
    //    - NO bare `open_file_descriptor` (mere open state excluded!)
    //    - `open_files`: unidirectional FMODE_READ (`(f_mode & 3) == 1`) -> `read`,
    //      FMODE_WRITE (`(f_mode & 3) == 2`) -> `write` with `f_pos > 0`, and
    //      FMODE_RDWR (`(f_mode & 3) == 3`) with `f_pos > 0` + cached page blob -> `open`
    //      (file blobs matched by exact kernel `(node_id, inode_addr_be)` first, then path!)
    //    - Closed Go `os.File` (`Sysfd == -1`) -> residual `open`
    //    - Physical container drift and memfd creation (`drift_files`
    //      backed by `file_id` + `process_key` + `inode_addr_be`) -> `write`
    //    - Pipe / stdio / TTY `data_buffers` -> `read` / `write`
    // =========================================================================
    let mut written_drift_paths: HashSet<(String, String, String)> = HashSet::new();

    for (nid, of) in &open_files {
        let Some(&pidx) = proc_by_key.get(&(nid.clone(), of.process_key.clone())) else {
            continue;
        };
        let pm = &procs[pidx];
        let (ord_ns, tbasis) = pm.order_time();
        let fb = lookup_file_blob(nid, of.inode_addr_be.as_deref(), &of.path);

        if of.sk_addr.is_some() || of.pipe_addr.is_some() || is_noise_open_path(&of.path) {
            continue;
        }
        let obj_kind = if is_tty_path(&of.path) { "tty" } else { "file" };
        let rw_bits = of.f_mode.unwrap_or(0) & 0x3;
        let pos = of.f_pos.unwrap_or(0);
        let has_cached_blob = fb.and_then(|f| f.content_sha256.as_ref()).is_some();

        // Strictly unidirectional FMODE_READ (0x1) or FMODE_WRITE (0x2) with physical VFS f_pos > 0,
        // OR FMODE_RDWR (0x3) with f_pos > 0 backed by a recovered page-cache content blob (`open`).
        // Bare open FDs (`f_pos == 0`) and uncached ambiguous O_RDWR (`0x3`) are excluded.
        if pos <= 0 || (rw_bits != 0x1 && rw_bits != 0x2 && !(rw_bits == 0x3 && has_cached_blob)) {
            continue;
        }

        let mut ev = vec![EvidenceItem {
            source_table: "open_files",
            source_key: format!("{}:{}", of.process_key, of.fd),
            node_id: nid.clone(),
            input_id: Some("lime:primary".to_string()),
            address_be: of.file_addr_be.clone().or_else(|| of.inode_addr_be.clone()),
            file_offset: None,
            byte_length: Some(pos),
        }];
        if let Some(f) = fb {
            ev.push(EvidenceItem {
                source_table: f.source_table,
                source_key: f.source_key.clone(),
                node_id: nid.clone(),
                input_id: Some("lime:primary".to_string()),
                address_be: f.phys_addr_be.clone().or_else(|| f.inode_addr_be.clone()),
                file_offset: f.source_file_offset,
                byte_length: Some(f.byte_length),
            });
        }
        let mut d = Map::new();
        d.insert("fd".into(), json!(of.fd));
        d.insert("f_pos".into(), json!(pos));
        d.insert("f_mode".into(), json!(of.f_mode));
        d.insert("unlinked".into(), json!(of.unlinked));
        rt_chain.enrich_activity(
            &ChainQuery {
                node_id: nid,
                process_key: &pm.process_key,
                target_id: pm.target_id.as_deref(),
                fd: Some(of.fd),
                file_path: Some(&of.path),
                ..Default::default()
            },
            &mut ev,
            &mut d,
        );

        let (verb, basis) = if rw_bits == 0x2 {
            written_drift_paths.insert((nid.clone(), of.process_key.clone(), of.path.clone()));
            ("write", "open_file_wronly_fpos_gt_0")
        } else if rw_bits == 0x1 {
            ("read", "open_file_rdonly_fpos_gt_0")
        } else {
            ("open", "open_file_rdwr_cached_fpos_gt_0")
        };
        let label = if of.unlinked {
            deleted_label(&of.path)
        } else {
            of.path.clone()
        };
        emitted.push(ActivitySpec {
            node_id: nid.clone(),
            dst_node_id: None,
            subject_kind: "process",
            subject_id: pm.process_key.clone(),
            subject_label: pm.label(),
            subject_pod_uid: pm.pod_uid.clone(),
            verb,
            object_kind: obj_kind,
            object_id: of.path.clone(),
            object_label: label,
            object_pod_uid: pm.pod_uid.clone(),
            temporal_state: if of.unlinked { "residual" } else { "retained" },
            certainty: if has_cached_blob {
                "observed"
            } else {
                "derived"
            },
            basis: basis.to_string(),
            order_ns: ord_ns,
            time_basis: tbasis,
            data_buffer_id: None,
            session_id: None,
            content_sha256: fb.and_then(|f| f.content_sha256.clone()),
            data_bytes: Some(fb.map(|f| f.byte_length.max(pos)).unwrap_or(pos)),
            data_preview: fb.and_then(|f| f.preview_text.clone()),
            detail_json: Value::Object(d).to_string(),
            evidence: ev,
        });
    }

    // Closed Go `os.File` handles (pfd.Sysfd == -1, absent from kernel `open_files`) -> residual `open`
    {
        let mut s = db.prepare(
            "SELECT node_id, target_id, object_id, addr_be, fields_json
             FROM runtime_objects
             WHERE (type_name LIKE '%os.File%' OR type_name LIKE '%os.file%')
               AND fields_json IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let tid: String = r.get(1)?;
            let oid: String = r.get(2)?;
            let addr_be: Option<Vec<u8>> = r.get(3)?;
            let fjson: String = r.get(4)?;
            let Some(&pidx) = proc_by_target.get(&(nid.clone(), tid.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            let Ok(val) = serde_json::from_str::<Value>(&fjson) else {
                continue;
            };
            let sysfd = val
                .pointer("/fields/file/fields/pfd/fields/Sysfd")
                .or_else(|| val.pointer("/fields/pfd/fields/Sysfd"))
                .or_else(|| val.get("Sysfd"))
                .and_then(Value::as_i64);
            let name = val
                .pointer("/fields/file/fields/name")
                .or_else(|| val.pointer("/fields/name"))
                .or_else(|| val.get("name"))
                .and_then(Value::as_str)
                .filter(|p| !is_noise_open_path(p));
            if sysfd == Some(-1) {
                if let Some(path) = name {
                    let mut ev = vec![EvidenceItem {
                        source_table: "runtime_objects",
                        source_key: format!("{tid}:{oid}"),
                        node_id: nid.clone(),
                        input_id: Some(format!("core:{tid}")),
                        address_be: addr_be.clone(),
                        file_offset: None,
                        byte_length: None,
                    }];
                    let mut d = Map::new();
                    d.insert("object_id".into(), json!(oid));
                    d.insert("sysfd".into(), json!(-1));
                    d.insert("name".into(), json!(path));
                    rt_chain.enrich_activity(
                        &ChainQuery {
                            node_id: &nid,
                            process_key: &pm.process_key,
                            target_id: Some(&tid),
                            file_path: Some(path),
                            seed_object_ids: vec![oid.clone()],
                            seed_object_addrs: addr_be
                                .as_deref()
                                .and_then(blob_to_addr)
                                .into_iter()
                                .collect(),
                            ..Default::default()
                        },
                        &mut ev,
                        &mut d,
                    );
                    emitted.push(ActivitySpec {
                        node_id: nid.clone(),
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "open",
                        object_kind: "file",
                        object_id: path.to_string(),
                        object_label: format!("{path} (closed fd)"),
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: "residual",
                        certainty: "observed",
                        basis: "closed_go_os_file_handle".to_string(),
                        order_ns: node_capture_ns.get(&nid).copied().flatten(),
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: None,
                        data_preview: Some(format!("Sysfd=-1 name={path}")),
                        detail_json: Value::Object(d).to_string(),
                        evidence: ev,
                    });
                }
            }
        }
    }

    // Physical container image drift / memfd creation (`drift_files` backed by real `file_id` +
    // `process_key` + kernel inode). Excludes host `/etc` dcache (`host_persistence_config`) and
    // raw carved RAM pages (`kernel_page_residual`).
    {
        let mut s = db.prepare(
            "SELECT drift_id, node_id, pod_uid, process_key, drift_kind, backing_source, file_id,
                    path, fs_type, recovered_bytes, unlinked,
                    COALESCE(decrypted_sha256, content_sha256), preview_text, basis_json
             FROM drift_files
             WHERE drift_kind IN ('overlay_upper_artifact', 'tmpfs_artifact', 'volume_artifact', 'encrypted_artifact', 'writable_container_artifact', 'memfd_fileless')
               AND process_key IS NOT NULL
               AND file_id IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let did: String = r.get(0)?;
            let nid: String = r.get(1)?;
            let puid = normalize_pod_uid(r.get::<_, Option<String>>(2)?.as_deref());
            let pk: String = r.get(3)?;
            let dk: String = r.get(4)?;
            let bsrc: String = r.get(5)?;
            let fid: String = r.get(6)?;
            let path: String = r.get(7)?;
            let fs_type: Option<String> = r.get(8)?;
            let rec_b: i64 = r.get(9)?;
            let unlinked = r.get::<_, i64>(10)? != 0;
            let sha: Option<Vec<u8>> = r.get(11)?;
            let prev: Option<String> = r.get(12)?;
            let bjson: Option<String> = r.get(13)?;
            if written_drift_paths.contains(&(nid.clone(), pk.clone(), path.clone())) {
                continue;
            }
            let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            // Require physical modification/addition evidence: memfd_fileless, writable tmpfs/overlay
            // layer, open_fd backing, or recovered modified bytes (excludes bare read-only image binaries
            // with 0 recovered bytes on ext4).
            let has_physical_change = matches!(
                dk.as_str(),
                "overlay_upper_artifact"
                    | "tmpfs_artifact"
                    | "volume_artifact"
                    | "encrypted_artifact"
                    | "memfd_fileless"
            ) || rec_b > 0
                || sha.is_some()
                || bsrc == "open_fd"
                || matches!(fs_type.as_deref(), Some("tmpfs") | Some("overlay"));
            if !has_physical_change {
                continue;
            }
            written_drift_paths.insert((nid.clone(), pk.clone(), path.clone()));
            let ino_be = file_inode_by_id
                .get(&(nid.clone(), fid.clone()))
                .cloned()
                .or_else(|| {
                    bjson
                        .as_deref()
                        .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        .and_then(|v| extract_hex_addr_field(&v, "/inode_address"))
                        .map(|a| addr_to_blob(a).to_vec())
                });
            let mut ev = vec![
                EvidenceItem {
                    source_table: "drift_files",
                    source_key: did.clone(),
                    node_id: nid.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: ino_be.clone(),
                    file_offset: None,
                    byte_length: Some(rec_b),
                },
                EvidenceItem {
                    source_table: "files",
                    source_key: fid.clone(),
                    node_id: nid.clone(),
                    input_id: Some("lime:primary".to_string()),
                    address_be: ino_be.clone(),
                    file_offset: None,
                    byte_length: Some(rec_b),
                },
            ];
            let mut d = Map::new();
            d.insert("drift_id".into(), json!(did));
            d.insert("file_id".into(), json!(fid));
            d.insert("drift_kind".into(), json!(dk));
            d.insert("backing_source".into(), json!(bsrc));
            d.insert("fs_type".into(), json!(fs_type));
            d.insert("unlinked".into(), json!(unlinked));
            rt_chain.enrich_activity(
                &ChainQuery {
                    node_id: &nid,
                    process_key: &pm.process_key,
                    target_id: pm.target_id.as_deref(),
                    file_path: Some(&path),
                    ..Default::default()
                },
                &mut ev,
                &mut d,
            );
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: None,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone().or_else(|| puid.clone()),
                verb: "write",
                object_kind: "file",
                object_id: path.clone(),
                object_label: path,
                object_pod_uid: puid,
                temporal_state: if unlinked { "residual" } else { "retained" },
                certainty: "observed",
                basis: format!("container_drift:{dk}"),
                order_ns: node_capture_ns.get(&nid).copied().flatten(),
                time_basis: Some("capture_started_ns"),
                data_buffer_id: None,
                session_id: None,
                content_sha256: sha,
                data_bytes: (rec_b > 0).then_some(rec_b),
                data_preview: prev,
                detail_json: Value::Object(d).to_string(),
                evidence: ev,
            });
        }
    }

    // Pipe, stdio, TTY, and socket `data_buffers` -> `read`, `write`, `send`, `receive`
    {
        let mut s = db.prepare(
            "SELECT buffer_id, node_id, buffer_kind, direction, temporal_state, process_key, fd,
                    sock_addr_be, peer_sk_addr_be, pipe_inode_addr_be, skb_addr_be,
                    buffer_va_be, phys_addr_be, source_file_offset, byte_length,
                    content_sha256, preview_text
             FROM data_buffers
             WHERE buffer_kind != 'syscall_buf'",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let bid: i64 = r.get(0)?;
            let nid: String = r.get(1)?;
            let bkind: String = r.get(2)?;
            let bdir: String = r.get(3)?;
            let tstate_str: String = r.get(4)?;
            let tstate: &'static str = match tstate_str.as_str() {
                "in_progress" => "in_progress",
                "residual" => "residual",
                _ => "retained",
            };
            let pk_opt: Option<String> = r.get(5)?;
            let fd_opt: Option<i64> = r.get(6)?;
            let sock_be: Option<Vec<u8>> = r.get(7)?;
            let peer_be: Option<Vec<u8>> = r.get(8)?;
            let pipe_be: Option<Vec<u8>> = r.get(9)?;
            let skb_be: Option<Vec<u8>> = r.get(10)?;
            let buf_va: Option<Vec<u8>> = r.get(11)?;
            let phys_be: Option<Vec<u8>> = r.get(12)?;
            let soff: Option<i64> = r.get(13)?;
            let blen: i64 = r.get(14)?;
            let sha: Option<Vec<u8>> = r.get(15)?;
            let prev: Option<String> = r.get(16)?;
            let cap_ns = node_capture_ns.get(&nid).copied().flatten();
            let buf_ev = vec![EvidenceItem {
                source_table: "data_buffers",
                source_key: bid.to_string(),
                node_id: nid.clone(),
                input_id: Some("lime:primary".to_string()),
                address_be: phys_be
                    .or(skb_be)
                    .or(buf_va)
                    .or_else(|| sock_be.clone())
                    .or_else(|| pipe_be.clone()),
                file_offset: soff,
                byte_length: Some(blen),
            }];

            match bkind.as_str() {
                "pipe_unread" | "pipe_residual" => {
                    let Some(pa) = pipe_be.as_deref().and_then(blob_to_addr) else {
                        continue;
                    };
                    let pipe_id = format!("pipe:{pa:#x}");
                    let (verb, basis, state_lbl, endpoints) = if bkind == "pipe_unread" {
                        (
                            "write",
                            "pipe_unread_ring_buffer",
                            "in_progress",
                            pipe_writers.get(&(nid.clone(), pa)),
                        )
                    } else {
                        (
                            "read",
                            "pipe_residual_ring_buffer",
                            "residual",
                            pipe_readers.get(&(nid.clone(), pa)),
                        )
                    };
                    if let Some(list) = endpoints {
                        for (epk, efd) in list {
                            if let Some(&pidx) = proc_by_key.get(&(nid.clone(), epk.clone())) {
                                let pm = &procs[pidx];
                                let mut ev = buf_ev.clone();
                                ev.push(EvidenceItem {
                                    source_table: "pipes",
                                    source_key: format!("{pa:#x}"),
                                    node_id: nid.clone(),
                                    input_id: Some("lime:primary".to_string()),
                                    address_be: pipe_be.clone(),
                                    file_offset: None,
                                    byte_length: Some(blen),
                                });
                                let mut d = Map::new();
                                d.insert("fd".into(), json!(efd));
                                d.insert("pipe_inode_addr".into(), json!(format!("{pa:#x}")));
                                rt_chain.enrich_activity(
                                    &ChainQuery {
                                        node_id: &nid,
                                        process_key: &pm.process_key,
                                        target_id: pm.target_id.as_deref(),
                                        fd: Some(*efd),
                                        ..Default::default()
                                    },
                                    &mut ev,
                                    &mut d,
                                );
                                emitted.push(ActivitySpec {
                                    node_id: nid.clone(),
                                    dst_node_id: None,
                                    subject_kind: "process",
                                    subject_id: pm.process_key.clone(),
                                    subject_label: pm.label(),
                                    subject_pod_uid: pm.pod_uid.clone(),
                                    verb,
                                    object_kind: "pipe",
                                    object_id: pipe_id.clone(),
                                    object_label: pipe_id.clone(),
                                    object_pod_uid: pm.pod_uid.clone(),
                                    temporal_state: state_lbl,
                                    certainty: "observed",
                                    basis: basis.to_string(),
                                    order_ns: cap_ns,
                                    time_basis: Some("capture_started_ns"),
                                    data_buffer_id: Some(bid),
                                    session_id: None,
                                    content_sha256: sha.clone(),
                                    data_bytes: Some(blen),
                                    data_preview: prev.clone(),
                                    detail_json: Value::Object(d).to_string(),
                                    evidence: ev,
                                });
                            }
                        }
                    }
                }
                "stdio_buf" => {
                    let Some(ref pk) = pk_opt else { continue };
                    let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                        continue;
                    };
                    let pm = &procs[pidx];
                    let verb = if bdir == "write" { "write" } else { "read" };
                    let mut fpath_hint = None;
                    let (okind, oid, olbl) = if let Some(fd) = fd_opt {
                        if let Some(&of_idx) =
                            open_file_by_key_fd.get(&(nid.clone(), pk.clone(), fd))
                        {
                            let of = &open_files[of_idx].1;
                            fpath_hint = Some(of.path.clone());
                            if of.pipe_addr.is_some() {
                                ("pipe", of.path.clone(), of.path.clone())
                            } else if is_tty_path(&of.path) {
                                ("tty", of.path.clone(), of.path.clone())
                            } else if of.sk_addr.is_some() {
                                ("socket", of.path.clone(), of.path.clone())
                            } else {
                                ("file", of.path.clone(), of.path.clone())
                            }
                        } else {
                            ("file", format!("fd:{fd}"), format!("fd:{fd}"))
                        }
                    } else {
                        (
                            "file",
                            format!("stdio_buf:{bid}"),
                            format!("stdio_buf:{bid}"),
                        )
                    };
                    let mut ev = buf_ev;
                    let mut d = Map::new();
                    d.insert("fd".into(), json!(fd_opt));
                    rt_chain.enrich_activity(
                        &ChainQuery {
                            node_id: &nid,
                            process_key: &pm.process_key,
                            target_id: pm.target_id.as_deref(),
                            fd: fd_opt,
                            file_path: fpath_hint.as_deref(),
                            ..Default::default()
                        },
                        &mut ev,
                        &mut d,
                    );
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb,
                        object_kind: okind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: tstate,
                        certainty: "observed",
                        basis: format!("userspace_stdio_buffer:{bdir}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: Some(bid),
                        session_id: None,
                        content_sha256: sha,
                        data_bytes: Some(blen),
                        data_preview: prev,
                        detail_json: Value::Object(d).to_string(),
                        evidence: ev,
                    });
                }
                "tty_buf" => {
                    let Some(ref pk) = pk_opt else { continue };
                    let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                        continue;
                    };
                    let pm = &procs[pidx];
                    let verb = if bdir == "write" { "write" } else { "read" };
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: None,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb,
                        object_kind: "tty",
                        object_id: format!("tty_buf:{bid}"),
                        object_label: format!("tty (buf={bid})"),
                        object_pod_uid: pm.pod_uid.clone(),
                        temporal_state: tstate,
                        certainty: "observed",
                        basis: format!("kernel_tty_buffer:{bdir}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: Some(bid),
                        session_id: None,
                        content_sha256: sha,
                        data_bytes: Some(blen),
                        data_preview: prev,
                        detail_json: json!({ "buffer_id": bid }).to_string(),
                        evidence: buf_ev,
                    });
                }
                "socket_skb" | "control_socket" => {
                    let Some(sa) = sock_be.as_deref().and_then(blob_to_addr) else {
                        continue;
                    };
                    let Some(&sidx) = sock_by_node_addr.get(&(nid.clone(), sa)) else {
                        continue;
                    };
                    let sk = &sockets[sidx];
                    let owner_pk = pk_opt
                        .as_deref()
                        .or_else(|| sk.owners.first().map(|o| o.0.as_str()));
                    let Some(opk) = owner_pk else { continue };
                    let Some(&pidx) = proc_by_key.get(&(nid.clone(), opk.to_string())) else {
                        continue;
                    };
                    let pm = &procs[pidx];

                    let is_send = matches!(bdir.as_str(), "send" | "retransmit" | "peer_receive");
                    let verb = if is_send { "send" } else { "receive" };
                    if is_send {
                        send_covered_socks.insert((nid.clone(), pm.process_key.clone(), sa));
                    } else {
                        recv_covered_socks.insert((nid.clone(), pm.process_key.clone(), sa));
                    }
                    if let Some(ref csha) = sha {
                        skb_payload_dedup.insert((nid.clone(), sa, csha.clone()));
                    }

                    let (okind, oid, olbl, opod, dnid) = if bdir == "peer_receive" {
                        peer_be
                            .as_deref()
                            .and_then(blob_to_addr)
                            .and_then(|pa| sock_by_node_addr.get(&(nid.clone(), pa)))
                            .and_then(|&psidx| sockets[psidx].owners.first())
                            .and_then(|(ppk, _, ppod)| {
                                proc_by_key.get(&(nid.clone(), ppk.clone())).map(|&ppidx| {
                                    let ppm = &procs[ppidx];
                                    (
                                        "process",
                                        ppm.process_key.clone(),
                                        ppm.label(),
                                        ppm.pod_uid.clone().or_else(|| ppod.clone()),
                                        Some(ppm.node_id.clone()),
                                    )
                                })
                            })
                            .unwrap_or_else(|| resolve_sock_peer(sk))
                    } else {
                        resolve_sock_peer(sk)
                    };

                    let mut ev = buf_ev;
                    ev.push(EvidenceItem {
                        source_table: "sockets",
                        source_key: format!("{sa:#x}"),
                        node_id: nid.clone(),
                        input_id: Some("lime:primary".to_string()),
                        address_be: Some(sk.sock_be.clone()),
                        file_offset: None,
                        byte_length: None,
                    });
                    let mut d = Map::new();
                    d.insert("sock_address".into(), json!(format!("{sa:#x}")));
                    d.insert("direction".into(), json!(bdir));
                    rt_chain.enrich_activity(
                        &ChainQuery {
                            node_id: &nid,
                            process_key: &pm.process_key,
                            target_id: pm.target_id.as_deref(),
                            fd: fd_opt.or_else(|| {
                                sk.owners
                                    .iter()
                                    .find(|o| o.0 == pm.process_key)
                                    .map(|o| o.1)
                            }),
                            sock_addr: Some(sa),
                            ..Default::default()
                        },
                        &mut ev,
                        &mut d,
                    );
                    emitted.push(ActivitySpec {
                        node_id: nid,
                        dst_node_id: dnid,
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb,
                        object_kind: okind,
                        object_id: oid,
                        object_label: olbl,
                        object_pod_uid: opod,
                        temporal_state: tstate,
                        certainty: "observed",
                        basis: format!("{bkind}:{bdir}"),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: Some(bid),
                        session_id: None,
                        content_sha256: sha,
                        data_bytes: Some(blen),
                        data_preview: prev,
                        detail_json: Value::Object(d).to_string(),
                        evidence: ev,
                    });
                }
                _ => {}
            }
        }
    }

    // =========================================================================
    // 4. SOCKET DATA FLOW: SEND, RECEIVE
    //    (from objectively grounded `sessions`, kernel `tcp_sock` counters, and
    //     confirmed residual `conntrack` flows)
    // =========================================================================

    // Objectively grounded `sessions` -> `send` / `receive`
    // Grounding requirement (MUST satisfy at least one):
    //   1. Cryptographically AEAD/TLS tag-verified (`decrypted == 1`)
    //   2. Typed language-runtime protocol struct (`go_http_client`, `go_http_request`, or
    //      typed `k8s_api_request` with `detail_json.source == "go_api_request"`)
    //   3. Direct kernel socket queue (`kernel_socket_queue` with `sock_addr_be IS NOT NULL`
    //      and non-duplicate payload)
    //   4. Socket-bound Core buffer (`core_rw_buffer` ONLY when `sock_addr_be IS NOT NULL`,
    //      i.e., `unique_queue_payload_match`)
    // Explicitly EXCLUDED: unresolved `core_rw_buffer` scans, raw `k8s_api_request` scans,
    // and `kernel_syscall_buffer` (duplicates `active_syscall` and contains `direction='unknown'`).
    {
        let mut s = db.prepare(
            "SELECT session_id, node_id, process_key, target_id, pod_uid, source_kind, protocol,
                    direction, temporal_state, fd, sock_addr_be, local_endpoint, remote_endpoint,
                    method, host_header, path_or_uri, status_code, tls_sni, decrypted,
                    byte_length, content_sha256, preview_text, detail_json
             FROM sessions
             WHERE process_key IS NOT NULL
               AND protocol NOT IN ('stdio_buffer', 'bufio')",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let sid: String = r.get(0)?;
            let nid: String = r.get(1)?;
            let pk: String = r.get(2)?;
            let sess_tid: Option<String> = r.get(3)?;
            let puid = normalize_pod_uid(r.get::<_, Option<String>>(4)?.as_deref());
            let skind: String = r.get(5)?;
            let proto: String = r.get(6)?;
            let dir: String = r.get(7)?;
            let tstate_s: String = r.get(8)?;
            let tstate: &'static str = match tstate_s.as_str() {
                "in_progress" => "in_progress",
                "residual" => "residual",
                _ => "retained",
            };
            let fd_opt: Option<i64> = r.get(9)?;
            let sock_be: Option<Vec<u8>> = r.get(10)?;
            let local_ep: Option<String> = r.get(11)?;
            let remote_ep: Option<String> = r.get(12)?;
            let method: Option<String> = r.get(13)?;
            let host_hdr: Option<String> = r.get(14)?;
            let path_uri: Option<String> = r.get(15)?;
            let status_code: Option<i64> = r.get(16)?;
            let tls_sni: Option<String> = r.get(17)?;
            let decrypted = r.get::<_, i64>(18)? != 0;
            let blen: i64 = r.get(19)?;
            let sha: Option<Vec<u8>> = r.get(20)?;
            let prev: Option<String> = r.get(21)?;
            let sess_detail_str: Option<String> = r.get(22)?;
            let sess_detail_val = sess_detail_str
                .as_deref()
                .and_then(|s| serde_json::from_str::<Value>(s).ok());

            let Some(&pidx) = proc_by_key.get(&(nid.clone(), pk.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            let sock_addr_direct = sock_be.as_deref().and_then(blob_to_addr);

            // Strict objective grounding filter
            let is_typed_k8s_req = skind == "k8s_api_request"
                && sess_detail_val
                    .as_ref()
                    .and_then(|v| v.get("source"))
                    .and_then(Value::as_str)
                    .is_some_and(|src| src == "go_api_request" || src == "go_http_request");
            let is_grounded = decrypted
                || matches!(
                    skind.as_str(),
                    "go_http_client"
                        | "go_http_request"
                        | "go_http2_stream"
                        | "go_grpc_stream"
                        | "rust_h2_stream"
                        | "control_socket_call"
                )
                || is_typed_k8s_req
                || (skind == "core_rw_buffer" && sock_addr_direct.is_some())
                || (skind == "kernel_socket_queue"
                    && sock_addr_direct.is_some()
                    && !sha.as_ref().is_some_and(|csha| {
                        sock_addr_direct.is_some_and(|sa| {
                            skb_payload_dedup.contains(&(nid.clone(), sa, csha.clone()))
                        })
                    }));
            if !is_grounded {
                continue;
            }
            // Skip idle keep-alive `http.persistConn` pool rows with no recovered HTTP request,
            // TLS metadata, or payload bytes (actual socket byte traffic is still captured via
            // kernel `tcp_sock.bytes_sent` / `bytes_received`).
            if skind == "go_http_client"
                && !decrypted
                && method.is_none()
                && path_uri.is_none()
                && sha.is_none()
                && prev.as_deref().is_none_or(|s| s.trim().is_empty())
                && tls_sni.is_none()
            {
                continue;
            }

            // Direction resolution from explicit direction or parsed HTTP request/response semantics
            let is_http_req_method = method.as_deref().is_some_and(|m| {
                matches!(
                    m,
                    "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS"
                )
            });
            let is_send = if matches!(
                dir.as_str(),
                "outbound" | "request" | "client" | "cross_node" | "write" | "send"
            ) {
                true
            } else if matches!(
                dir.as_str(),
                "inbound" | "response" | "server" | "read" | "receive"
            ) {
                false
            } else {
                decrypted && is_http_req_method && status_code.is_none()
            };
            let verb = if is_send { "send" } else { "receive" };

            // Collect runtime object address hints from typed session detail_json
            let mut seed_addrs: Vec<u64> = Vec::new();
            if let Some(ref v) = sess_detail_val {
                for ptr in [
                    "/connection_address",
                    "/tls/tls_conn_address",
                    "/request_address",
                    "/va",
                ] {
                    if let Some(a) = extract_hex_addr_field(v, ptr) {
                        if a != 0 {
                            seed_addrs.push(a);
                        }
                    }
                }
            }
            let primary_addr_be = sock_be
                .clone()
                .or_else(|| seed_addrs.first().map(|&a| addr_to_blob(a).to_vec()));

            let mut ev = vec![EvidenceItem {
                source_table: "sessions",
                source_key: sid.clone(),
                node_id: nid.clone(),
                input_id: Some(
                    sess_tid
                        .as_deref()
                        .or(pm.target_id.as_deref())
                        .map(|t| format!("core:{t}"))
                        .unwrap_or_else(|| "lime:primary".to_string()),
                ),
                address_be: primary_addr_be,
                file_offset: None,
                byte_length: Some(blen),
            }];
            let mut d = Map::new();
            d.insert("protocol".into(), json!(proto));
            d.insert("source_kind".into(), json!(skind));
            d.insert("decrypted".into(), json!(decrypted));
            d.insert("method".into(), json!(method));
            d.insert("host_header".into(), json!(host_hdr));
            d.insert("path_or_uri".into(), json!(path_uri));
            d.insert("status_code".into(), json!(status_code));
            if let Some(ref sni) = tls_sni {
                d.insert("tls_sni".into(), json!(sni));
            }
            if let Some(fd) = fd_opt {
                d.insert("fd".into(), json!(fd));
            }

            let chain_summary = rt_chain.enrich_activity(
                &ChainQuery {
                    node_id: &nid,
                    process_key: &pm.process_key,
                    target_id: sess_tid.as_deref().or(pm.target_id.as_deref()),
                    fd: fd_opt,
                    sock_addr: sock_addr_direct,
                    seed_object_addrs: seed_addrs,
                    tls_sni_hint: tls_sni.as_deref().or(host_hdr.as_deref()),
                    ..Default::default()
                },
                &mut ev,
                &mut d,
            );

            let valid_host_hdr = host_hdr.as_deref().filter(|h| is_valid_session_host(h));
            let detail_remote = sess_detail_val.as_ref().and_then(|v| {
                v.get("request_remote")
                    .and_then(Value::as_str)
                    .filter(|s| is_valid_session_host(s))
                    .or_else(|| {
                        v.get("remote_endpoint")
                            .and_then(Value::as_str)
                            .filter(|s| is_valid_session_host(s))
                    })
            });
            let detail_remote_ip = detail_remote.and_then(|r| parse_endpoint_ip_port(r).0);

            let eff_sock_addr = sock_addr_direct.or_else(|| {
                let cand = chain_summary.resolved_sock_addr?;
                if !is_send {
                    if let Some(ref want_ip) = detail_remote_ip {
                        if let Some(sk) = sock_by_node_addr
                            .get(&(nid.clone(), cand))
                            .map(|&i| &sockets[i])
                        {
                            if sk.dst_ip.as_deref() != Some(want_ip.as_str()) {
                                return None;
                            }
                        }
                    }
                }
                Some(cand)
            });
            let sock_opt = eff_sock_addr.and_then(|sa| {
                sock_by_node_addr
                    .get(&(nid.clone(), sa))
                    .map(|&i| &sockets[i])
            });
            if let Some(sk) = sock_opt {
                if is_send {
                    send_covered_socks.insert((nid.clone(), pk.clone(), sk.sock_addr));
                } else {
                    recv_covered_socks.insert((nid.clone(), pk.clone(), sk.sock_addr));
                }
                if !ev.iter().any(|e| {
                    e.source_table == "sockets" && e.source_key == format!("{:#x}", sk.sock_addr)
                }) {
                    ev.push(EvidenceItem {
                        source_table: "sockets",
                        source_key: format!("{:#x}", sk.sock_addr),
                        node_id: nid.clone(),
                        input_id: Some("lime:primary".to_string()),
                        address_be: Some(sk.sock_be.clone()),
                        file_offset: None,
                        byte_length: None,
                    });
                }
                d.insert("sock_address".into(), json!(format!("{:#x}", sk.sock_addr)));
            }
            if fd_opt.is_none() {
                if let Some(rfd) = chain_summary.resolved_fd {
                    d.insert("fd".into(), json!(rfd));
                }
            }

            let resolve_endpoint_to_pod = |ep: &str| {
                let (rip, _) = parse_endpoint_ip_port(ep);
                if let Some((pnid, p_uid, p_name)) = rip.and_then(|ip| pod_by_ip.get(&ip)) {
                    let lbl = p_name
                        .as_deref()
                        .map(|n| format!("pod:{n} ({ep})"))
                        .unwrap_or_else(|| format!("pod:{p_uid} ({ep})"));
                    (
                        "pod",
                        p_uid.clone(),
                        lbl,
                        Some(p_uid.clone()),
                        Some(pnid.clone()),
                    )
                } else {
                    ("endpoint", ep.to_string(), ep.to_string(), None, None)
                }
            };
            let (okind, oid, olbl, opod, dnid) = if let Some(sk) = sock_opt {
                resolve_sock_peer(sk)
            } else if let Some(ref rep) = remote_ep {
                resolve_endpoint_to_pod(rep)
            } else if !is_send {
                // On inbound HTTP requests, Host is the server's own address; the actual peer is request_remote.
                if let Some(drep) = detail_remote {
                    resolve_endpoint_to_pod(drep)
                } else if let Some(h) = valid_host_hdr {
                    ("endpoint", h.to_string(), h.to_string(), None, None)
                } else {
                    let fallback = local_ep.clone().unwrap_or_else(|| format!("{proto}:{sid}"));
                    ("endpoint", fallback.clone(), fallback, None, None)
                }
            } else if let Some(h) = valid_host_hdr {
                ("endpoint", h.to_string(), h.to_string(), None, None)
            } else if let Some(drep) = detail_remote {
                resolve_endpoint_to_pod(drep)
            } else {
                let fallback = local_ep.clone().unwrap_or_else(|| format!("{proto}:{sid}"));
                ("endpoint", fallback.clone(), fallback, None, None)
            };

            let summary_preview = prev.or_else(|| {
                let m = method.as_deref()?;
                let u = path_uri.as_deref()?;
                Some(format!("{m} {u}").trim().to_string())
            });
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: dnid,
                subject_kind: "process",
                subject_id: pm.process_key.clone(),
                subject_label: pm.label(),
                subject_pod_uid: pm.pod_uid.clone().or(puid),
                verb,
                object_kind: okind,
                object_id: oid,
                object_label: olbl,
                object_pod_uid: opod,
                temporal_state: tstate,
                certainty: "observed",
                basis: format!("session:{proto}:{skind}"),
                order_ns: node_capture_ns.get(&nid).copied().flatten(),
                time_basis: Some("capture_started_ns"),
                data_buffer_id: None,
                session_id: Some(sid),
                content_sha256: sha,
                data_bytes: (blen > 0).then_some(blen),
                data_preview: summary_preview,
                detail_json: Value::Object(d).to_string(),
                evidence: ev,
            });
        }
    }

    // Active `sockets` -> `send` / `receive` strictly when kernel `tcp_sock.bytes_sent > 0` or
    // `tcp_sock.bytes_received > 0` (and not already covered by a richer payload on that socket).
    // Idle bare sockets (0 bytes sent/received) are EXCLUDED (they remain queryable in `sockets`).
    for sk in &sockets {
        if sk.state == "LISTEN" {
            continue;
        }
        let has_remote = sk.peer_sk_addr.is_some()
            || (sk.dst_ip.is_some() && sk.dst_port.is_some_and(|p| p > 0));
        if !has_remote {
            continue;
        }
        let has_sent = sk.bytes_sent.unwrap_or(0) > 0;
        let has_recv = sk.bytes_received.unwrap_or(0) > 0;
        if !has_sent && !has_recv {
            continue;
        }

        let cap_ns = node_capture_ns.get(&sk.node_id).copied().flatten();
        let (okind, oid, olbl, opod, dnid) = resolve_sock_peer(sk);
        let sock_tstate = if matches!(sk.state.as_str(), "SYN_SENT" | "SYN_RECV" | "NEW_SYN_RECV") {
            "in_progress"
        } else if is_residual_tcp_state(&sk.state, sk.is_timewait) {
            "residual"
        } else {
            "retained"
        };

        for (opk, ofd, _opod) in &sk.owners {
            let Some(&pidx) = proc_by_key.get(&(sk.node_id.clone(), opk.clone())) else {
                continue;
            };
            let pm = &procs[pidx];
            let mut base_sk_ev = vec![EvidenceItem {
                source_table: "sockets",
                source_key: format!("{:#x}", sk.sock_addr),
                node_id: sk.node_id.clone(),
                input_id: Some("lime:primary".to_string()),
                address_be: Some(sk.sock_be.clone()),
                file_offset: None,
                byte_length: None,
            }];
            let mut base_detail = Map::new();
            base_detail.insert("fd".into(), json!(ofd));
            base_detail.insert("state".into(), json!(sk.state));
            base_detail.insert("sock_address".into(), json!(format!("{:#x}", sk.sock_addr)));
            if let Some(bs) = sk.bytes_sent.filter(|&v| v > 0) {
                base_detail.insert("bytes_sent".into(), json!(bs));
            }
            if let Some(br) = sk.bytes_received.filter(|&v| v > 0) {
                base_detail.insert("bytes_received".into(), json!(br));
            }
            rt_chain.enrich_activity(
                &ChainQuery {
                    node_id: &sk.node_id,
                    process_key: &pm.process_key,
                    target_id: pm.target_id.as_deref(),
                    fd: Some(*ofd),
                    sock_addr: Some(sk.sock_addr),
                    ..Default::default()
                },
                &mut base_sk_ev,
                &mut base_detail,
            );

            // Direct kernel `tcp_sock.bytes_sent` / `bytes_received` (> 0)
            if let Some(bs) = sk.bytes_sent.filter(|&v| v > 0) {
                if !send_covered_socks.contains(&(
                    sk.node_id.clone(),
                    pm.process_key.clone(),
                    sk.sock_addr,
                )) {
                    emitted.push(ActivitySpec {
                        node_id: sk.node_id.clone(),
                        dst_node_id: dnid.clone(),
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "send",
                        object_kind: okind,
                        object_id: oid.clone(),
                        object_label: olbl.clone(),
                        object_pod_uid: opod.clone(),
                        temporal_state: sock_tstate,
                        certainty: "observed",
                        basis: "tcp_sock_bytes_sent".to_string(),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: Some(bs),
                        data_preview: Some(format!("{bs} bytes sent (tcp_sock.bytes_sent)")),
                        detail_json: Value::Object(base_detail.clone()).to_string(),
                        evidence: base_sk_ev.clone(),
                    });
                }
            }
            if let Some(br) = sk.bytes_received.filter(|&v| v > 0) {
                if !recv_covered_socks.contains(&(
                    sk.node_id.clone(),
                    pm.process_key.clone(),
                    sk.sock_addr,
                )) {
                    emitted.push(ActivitySpec {
                        node_id: sk.node_id.clone(),
                        dst_node_id: dnid.clone(),
                        subject_kind: "process",
                        subject_id: pm.process_key.clone(),
                        subject_label: pm.label(),
                        subject_pod_uid: pm.pod_uid.clone(),
                        verb: "receive",
                        object_kind: okind,
                        object_id: oid.clone(),
                        object_label: olbl.clone(),
                        object_pod_uid: opod.clone(),
                        temporal_state: sock_tstate,
                        certainty: "observed",
                        basis: "tcp_sock_bytes_received".to_string(),
                        order_ns: cap_ns,
                        time_basis: Some("capture_started_ns"),
                        data_buffer_id: None,
                        session_id: None,
                        content_sha256: None,
                        data_bytes: Some(br),
                        data_preview: Some(format!(
                            "{br} bytes received (tcp_sock.bytes_received)"
                        )),
                        detail_json: Value::Object(base_detail).to_string(),
                        evidence: base_sk_ev,
                    });
                }
            }
        }
    }

    // Residual kernel `conntrack` (`nf_conn`) TCP flows originating from a unique non-hostNetwork
    // Pod IP with kernel-confirmed traffic (`IPS_SEEN_REPLY` 0x2 or `IPS_CONFIRMED` 0x8) whose
    // socket already closed before capture (e.g., short-lived curl/wget payload downloads) -> `send`.
    {
        // Only traffic already represented by an emitted activity suppresses a residual flow.
        let represented_sockets: HashSet<_> = emitted
            .iter()
            .filter(|act| matches!(act.verb, "send" | "receive"))
            .flat_map(|act| &act.evidence)
            .filter(|ev| ev.source_table == "sockets")
            .filter_map(|ev| Some((ev.node_id.clone(), blob_to_addr(ev.address_be.as_deref()?)?)))
            .collect();
        let mut s = db.prepare(
            "SELECT node_id, ct_addr_be, protocol, orig_src_ip, orig_src_port,
                    orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port,
                    reply_dst_ip, reply_dst_port, status_bits, translated
             FROM conntrack
             WHERE lower(protocol) = 'tcp'
               AND orig_src_ip IS NOT NULL AND orig_src_port IS NOT NULL
               AND orig_dst_ip IS NOT NULL AND orig_dst_port IS NOT NULL",
        )?;
        let mut rows = s.query([])?;
        while let Some(r) = rows.next()? {
            let nid: String = r.get(0)?;
            let ct_be: Vec<u8> = r.get(1)?;
            let proto: String = r.get(2)?;
            let src_ip_raw: String = r.get(3)?;
            let src_port: i64 = r.get(4)?;
            let dst_ip_raw: String = r.get(5)?;
            let dst_port: i64 = r.get(6)?;
            let reply_src_ip: Option<String> = r.get(7)?;
            let reply_src_port: Option<i64> = r.get(8)?;
            let reply_dst_ip: Option<String> = r.get(9)?;
            let reply_dst_port: Option<i64> = r.get(10)?;
            let status_bits: Option<i64> = r.get(11)?;
            let translated: Option<i64> = r.get(12)?;

            // Require kernel netfilter IPS_SEEN_REPLY (0x2) or IPS_CONFIRMED (0x8)
            if !status_bits.is_some_and(|bits| (bits & 0x0a) != 0) {
                continue;
            }
            let (Some(src_ip), Some(dst_ip)) = (
                normalize_ip(Some(&src_ip_raw)),
                normalize_ip(Some(&dst_ip_raw)),
            ) else {
                continue;
            };
            if dst_port <= 0 || is_loopback_or_unspecified(Some(&dst_ip)) {
                continue;
            }
            let proto_l = proto.to_ascii_lowercase();
            let tuple = (
                proto_l.clone(),
                src_ip.clone(),
                src_port,
                dst_ip.clone(),
                dst_port,
            );
            let matching = sock_by_5tuple
                .get(&tuple)
                .into_iter()
                .flatten()
                .map(|&idx| &sockets[idx])
                .filter(|sk| sk.node_id == nid);
            if matching
                .clone()
                .any(|sk| represented_sockets.contains(&(nid.clone(), sk.sock_addr)))
            {
                continue;
            }
            let timewait: Vec<_> = matching
                .filter(|sk| sk.is_timewait && sk.owners.is_empty())
                .collect();
            let subject = if let Some(first) = timewait.first() {
                // Multiple observations of the tuple must agree on the pod.
                first
                    .attributed_pod
                    .as_ref()
                    .filter(|pod| {
                        timewait
                            .iter()
                            .all(|sk| sk.attributed_pod.as_ref() == Some(pod))
                    })
                    .map(|(uid, name)| (uid, name))
            } else {
                pod_by_ip
                    .get(&src_ip)
                    .filter(|(node, _, _)| node == &nid)
                    .map(|(_, uid, name)| (uid, name))
            };
            let Some((puid, pname)) = subject else {
                continue;
            };
            let Some(ct_addr) = blob_to_addr(&ct_be) else {
                continue;
            };
            let subj_lbl = pname
                .as_deref()
                .map(|n| format!("pod:{n} ({src_ip})"))
                .unwrap_or_else(|| format!("pod:{puid} ({src_ip})"));
            let dst_ep = format_proto_endpoint(&proto_l, &dst_ip, Some(dst_port));
            let src_ep = format_proto_endpoint(&proto_l, &src_ip, Some(src_port));
            let (okind, oid, olbl, opod, dnid) =
                if let Some((dpnid, dpuid, dpname)) = pod_by_ip.get(&dst_ip) {
                    let lbl = dpname
                        .as_deref()
                        .map(|n| format!("pod:{n} ({dst_ep})"))
                        .unwrap_or_else(|| format!("pod:{dpuid} ({dst_ep})"));
                    (
                        "pod",
                        dpuid.clone(),
                        lbl,
                        Some(dpuid.clone()),
                        Some(dpnid.clone()),
                    )
                } else {
                    ("endpoint", dst_ep.clone(), dst_ep.clone(), None, None)
                };
            let cap_ns = node_capture_ns.get(&nid).copied().flatten();
            let mut ev = vec![EvidenceItem {
                source_table: "conntrack",
                source_key: format!("{ct_addr:#x}"),
                node_id: nid.clone(),
                input_id: Some("lime:primary".to_string()),
                address_be: Some(ct_be),
                file_offset: None,
                byte_length: None,
            }];
            ev.extend(timewait.iter().map(|sk| EvidenceItem {
                source_table: "sockets",
                source_key: format!("{:#x}", sk.sock_addr),
                node_id: nid.clone(),
                input_id: Some("lime:primary".into()),
                address_be: Some(sk.sock_be.clone()),
                file_offset: None,
                byte_length: None,
            }));
            let seen_reply = status_bits.is_some_and(|b| (b & 0x02) != 0);
            let assured = status_bits.is_some_and(|b| (b & 0x04) != 0);
            let mut flags = Vec::new();
            if seen_reply {
                flags.push("IPS_SEEN_REPLY");
            }
            if assured {
                flags.push("IPS_ASSURED");
            }
            if flags.is_empty() {
                flags.push("IPS_CONFIRMED");
            }
            let mut d = Map::new();
            d.insert("protocol".into(), json!(proto_l));
            d.insert("ct_address".into(), json!(format!("{ct_addr:#x}")));
            d.insert("orig_src".into(), json!(src_ep));
            d.insert("orig_dst".into(), json!(dst_ep));
            if let (Some(ref rs), Some(rp)) = (&reply_src_ip, reply_src_port) {
                d.insert(
                    "reply_src".into(),
                    json!(format_proto_endpoint(&proto_l, rs, Some(rp))),
                );
            }
            if let (Some(ref rd), Some(rp)) = (&reply_dst_ip, reply_dst_port) {
                d.insert(
                    "reply_dst".into(),
                    json!(format_proto_endpoint(&proto_l, rd, Some(rp))),
                );
            }
            d.insert("status_bits".into(), json!(status_bits));
            d.insert("status_flags".into(), json!(flags));
            d.insert("translated".into(), json!(translated));
            emitted.push(ActivitySpec {
                node_id: nid.clone(),
                dst_node_id: dnid,
                subject_kind: "unknown",
                subject_id: format!("pod:{puid}"),
                subject_label: subj_lbl,
                subject_pod_uid: Some(puid.clone()),
                verb: "send",
                object_kind: okind,
                object_id: oid,
                object_label: olbl,
                object_pod_uid: opod,
                temporal_state: "residual",
                certainty: if timewait.is_empty() {
                    "observed"
                } else {
                    "derived"
                },
                basis: "residual_conntrack_flow".to_string(),
                order_ns: cap_ns,
                time_basis: Some("capture_started_ns"),
                data_buffer_id: None,
                session_id: None,
                content_sha256: None,
                data_bytes: None,
                data_preview: timewait
                    .is_empty()
                    .then(|| format!("{src_ep} -> {dst_ep} [conntrack: {}]", flags.join("|"))),
                detail_json: Value::Object(d).to_string(),
                evidence: ev,
            });
        }
    }

    // =========================================================================
    // Insert all materialized activities & evidence rows
    // (automatically hydrating UTF-8/hex previews for any content_blobs-backed activity)
    // =========================================================================
    let mut ins_act = db.prepare_cached(
        "INSERT INTO activities(
            node_id, dst_node_id, subject_kind, subject_id, subject_label, subject_pod_uid,
            verb, object_kind, object_id, object_label, object_pod_uid,
            temporal_state, certainty, basis, order_ns, time_basis,
            data_buffer_id, session_id, content_sha256, data_bytes, data_preview, detail_json
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
            ?17, ?18, ?19, ?20, ?21, ?22
         )",
    )?;
    let mut ins_ev = db.prepare_cached(
        "INSERT INTO activity_evidence(
            activity_id, ordinal, source_table, source_key, node_id, input_id,
            address_be, file_offset, byte_length
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?;

    #[allow(clippy::type_complexity)]
    let mut seen_act: HashSet<(
        String,
        String,
        &'static str,
        String,
        &'static str,
        String,
        Option<i64>,
        Option<String>,
        Option<String>,
    )> = HashSet::new();
    let mut blob_preview_cache: HashMap<Vec<u8>, (Option<String>, Option<i64>)> = HashMap::new();
    let mut count = 0usize;
    for mut act in emitted {
        let dedup_key = (
            act.node_id.clone(),
            act.subject_id.clone(),
            act.verb,
            act.object_id.clone(),
            act.temporal_state,
            act.basis.clone(),
            act.data_buffer_id,
            act.session_id.clone(),
            act.evidence
                .iter()
                .find(|e| e.source_table == "conntrack")
                .map(|e| e.source_key.clone()),
        );
        if !seen_act.insert(dedup_key) {
            continue;
        }
        if let Some(ref sha) = act.content_sha256 {
            let needs_preview = act
                .data_preview
                .as_deref()
                .is_none_or(|s| s.trim().is_empty());
            let needs_bytes = act.data_bytes.is_none_or(|n| n <= 0);
            if needs_preview || needs_bytes {
                let (cached_prev, cached_len) = blob_preview_cache
                    .entry(sha.clone())
                    .or_insert_with(|| match read_blob_bytes(db, sha) {
                        Ok(Some(raw)) => (format_blob_preview(&raw, 320), Some(raw.len() as i64)),
                        _ => (None, None),
                    })
                    .clone();
                if needs_preview {
                    act.data_preview = cached_prev;
                }
                if needs_bytes {
                    act.data_bytes = cached_len;
                }
            }
        }
        ins_act.execute(params![
            act.node_id,
            act.dst_node_id,
            act.subject_kind,
            act.subject_id,
            act.subject_label,
            act.subject_pod_uid,
            act.verb,
            act.object_kind,
            act.object_id,
            act.object_label,
            act.object_pod_uid,
            act.temporal_state,
            act.certainty,
            act.basis,
            act.order_ns,
            act.time_basis,
            act.data_buffer_id,
            act.session_id,
            act.content_sha256.as_deref(),
            act.data_bytes,
            act.data_preview,
            act.detail_json,
        ])?;
        let aid = db.last_insert_rowid();
        let mut seen_ev_keys: HashSet<(&'static str, String)> = HashSet::new();
        let mut ord = 0i64;
        for ev in act.evidence {
            if !seen_ev_keys.insert((ev.source_table, ev.source_key.clone())) {
                continue;
            }
            ins_ev.execute(params![
                aid,
                ord,
                ev.source_table,
                ev.source_key,
                ev.node_id,
                ev.input_id,
                ev.address_be.as_deref(),
                ev.file_offset,
                ev.byte_length,
            ])?;
            ord += 1;
        }
        count += 1;
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blob_store::{addr_to_blob, BlobWriter, SCHEMA_V13};

    fn setup_db() -> (Connection, BlobWriter) {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA_V13).unwrap();
        db.execute_batch(
            "INSERT INTO analysis_runs(run_id, schema_version, tool_version, mode, started_at, finished_at, overall_status, view_state)
             VALUES ('r1', 13, '0.1', 'single', 't0', 't1', 'complete', 'building');
             INSERT INTO capture_nodes(node_id, run_id, node_name, boot_id, capture_id, kernel_release, capture_policy, policy_status, overall_status, isf_path, capture_started_ns)
             VALUES ('n1', 'r1', 'node1', 'b1', 'c1', '6.8', 'full', 'ok', 'complete', 'k.isf', 1000000000);
             INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, pod_ip, state, netns_inum, mntns_inum, confidence)
             VALUES ('n1', 'pod-a', 'app-a', 'default', '10.244.0.10', 'running', 4026532100, 4026532101, 'HIGH'),
                    ('n1', 'pod-b', 'app-b', 'default', '10.244.0.20', 'running', 4026532200, 4026532201, 'HIGH');
             INSERT INTO namespaces(node_id, ns_kind, ns_inum, ns_addr_be, is_host_init) VALUES
               ('n1', 'net', 4026531992, X'FFFF888000100000', 1),
               ('n1', 'net', 4026532100, X'FFFF888000200000', 0);",
        )
        .unwrap();
        (db, BlobWriter::new())
    }

    fn insert_core_input(db: &Connection, target_id: &str) {
        db.execute(
            "INSERT INTO inputs(node_id, input_id, run_id, input_kind, file_path, sha256, size_bytes, capture_status, address_space, target_id)
             VALUES ('n1', ?1, 'r1', 'pod_core', '/tmp/core', '0000000000000000000000000000000000000000000000000000000000000000', 4096, 'ok', 'process_virtual', ?2)",
            params![format!("core:{target_id}"), target_id],
        )
        .unwrap();
    }

    #[test]
    fn all_9_kairos_verbs_positive_and_negative_controls() {
        let (db, mut blobs) = setup_db();
        let b_hello = blobs.put_bytes(&db, b"hello world").unwrap();
        let b_log = blobs.put_bytes(&db, b"audit line: secret write\n").unwrap();

        // Processes:
        // - p_shim (host pidns) -> p1 (pod pidns): cross-pidns `start` + `exec` (`/app/parent`)
        // - p1 -> p2 (same pod pidns): `clone` + `exec` (`/tmp/payload (deleted)`)
        // - p_exited (exited_slab, exit_status=0): `close`
        // - p_clean: ordinary live process with idle open FD (f_pos=0), uncached O_RDWR, and idle sockets -> ZERO noise!
        db.execute(
            "INSERT INTO processes(
                node_id, process_key, lifecycle, host_pid, ppid, parent_process_key, comm, exe_path,
                exe_unlinked, starttime_ticks, start_boottime_ns, task_addr_be, mm_addr_be,
                cred_addr_be, uid, euid, cap_effective, cred_differs, pod_uid, pod_name,
                netns_inum, mntns_inum, pidns_inum, exit_status
             ) VALUES
             ('n1', 'p_shim', 'live', 50, 1, NULL, 'containerd-shim', '/usr/bin/containerd-shim-runc-v2', 0, 50, 500, X'FFFF888000009000', X'FFFF888000009100', X'FFFF888000009200', 0, 0, 0, 0, NULL, NULL, 4026531992, 4026531840, 4026531836, NULL),
             ('n1', 'p1', 'live', 100, 50, 'p_shim', 'parent', '/app/parent', 0, 100, 1000, X'FFFF888000010000', X'FFFF888000011000', X'FFFF888000012000', 1000, 1000, 0, 0, 'pod-a', 'app-a', 4026532100, 4026532101, 4026532102, NULL),
             ('n1', 'p2', 'live', 101, 100, 'p1', 'child', '/tmp/payload', 1, 200, 2000, X'FFFF888000020000', X'FFFF888000021000', X'FFFF888000022000', 1000, 0, 1, 1, 'pod-a', 'app-a', 4026531992, 4026532101, 4026532102, NULL),
             ('n1', 'p_exited', 'exited_slab', 105, 100, 'p1', 'curl', NULL, 0, 210, 2100, X'FFFF888000025000', NULL, NULL, 1000, 1000, 0, 0, 'pod-a', 'app-a', 4026532100, 4026532101, 4026532102, 0),
             ('n1', 'p3', 'live', 200, 1, NULL, 'server', '/app/server', 0, 150, 1500, X'FFFF888000030000', X'FFFF888000031000', X'FFFF888000032000', 1000, 1000, 0, 0, 'pod-b', 'app-b', 4026532200, 4026532201, 4026532202, NULL),
             ('n1', 'p_clean', 'live', 300, 1, NULL, 'clean', '/app/clean', 0, 160, 1600, X'FFFF888000040000', X'FFFF888000041000', X'FFFF888000042000', 1000, 1000, 0, 0, 'pod-b', 'app-b', 4026532200, 4026532201, 4026532202, NULL)",
            [],
        )
        .unwrap();

        // Active syscalls for `exec` (`execve`) and `open` (`openat`)
        db.execute(
            "INSERT INTO threads(node_id, process_key, tid, task_addr_be, comm, state, syscall_name, path_arg, argv_args_json) VALUES
             ('n1', 'p2', 101, X'FFFF888000020000', 'child', 'R', 'execve', '/tmp/payload', '[\"/tmp/payload\",\"--run\"]'),
             ('n1', 'p2', 102, X'FFFF888000020500', 'child', 'R', 'openat', '/etc/shadow', NULL)",
            [],
        )
        .unwrap();

        // Cached file with mount-relative path matching `open_files` via exact kernel inode_addr_be!
        let log_ino = addr_to_blob(0xffff888000077777);
        db.execute(
            "INSERT INTO files(node_id, file_id, path, fs_type, inode_addr_be, cached_bytes, unlinked, status)
             VALUES ('n1', 'f_out', '/out.bin', 'ext4', ?1, 25, 0, 'complete')",
            params![&log_ino[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO file_extents(node_id, file_id, file_offset, phys_addr_be, byte_length, content_sha256)
             VALUES ('n1', 'f_out', 0, X'0000000000004000', 25, ?1)",
            params![&b_log[..]],
        )
        .unwrap();

        // Read (O_RDONLY f_mode=1, f_pos>0), Write (O_WRONLY f_mode=2, f_pos>0, matched by inode to cached blob)
        // Negative controls on p_clean: f_pos=0, uncached O_RDWR, /dev/null -> ZERO rows!
        db.execute(
            "INSERT INTO open_files(node_id, process_key, fd, file_addr_be, kind, path, inode_addr_be, f_pos, f_mode, unlinked) VALUES
             ('n1', 'p_clean', 3, X'FFFF888000050000', 'file', '/etc/opened_only', NULL, 0, 1, 0),
             ('n1', 'p_clean', 4, X'FFFF888000050100', 'file', '/tmp/ambiguous_rdwr', NULL, 128, 3, 0),
             ('n1', 'p_clean', 5, X'FFFF888000050200', 'file', '/dev/null', NULL, 0, 3, 0),
             ('n1', 'p2', 4, X'FFFF888000050300', 'file', '/var/secret.txt', NULL, 128, 1, 0),
             ('n1', 'p2', 5, X'FFFF888000050400', 'file', '/tmp/out.bin', ?1, 64, 2, 0)",
            params![&log_ino[..]],
        )
        .unwrap();

        // Sockets: active send/receive vs idle LISTEN & idle ESTABLISHED (0 bytes) on p_clean
        let s_listen = addr_to_blob(0xffff888000001000);
        let s_srv = addr_to_blob(0xffff888000002000);
        let s_cli = addr_to_blob(0xffff888000003000);
        let s_idle_listen = addr_to_blob(0xffff888000004000);
        let s_idle_cli = addr_to_blob(0xffff888000005000);
        db.execute(
            "INSERT INTO sockets(node_id, sock_addr_be, family, protocol, state, netns_inum, src_ip, src_port, dst_ip, dst_port, bytes_sent, bytes_received) VALUES
             ('n1', ?1, 'AF_INET', 'TCP', 'LISTEN', 4026532200, '0.0.0.0', 8080, NULL, NULL, 0, 0),
             ('n1', ?2, 'AF_INET', 'TCP', 'ESTABLISHED', 4026532200, '10.244.0.20', 8080, '10.244.0.10', 45000, 0, 11),
             ('n1', ?3, 'AF_INET', 'TCP', 'ESTABLISHED', 4026532100, '10.244.0.10', 45000, '10.244.0.20', 8080, 11, 0),
             ('n1', ?4, 'AF_INET', 'TCP', 'LISTEN', 4026532200, '0.0.0.0', 9999, NULL, NULL, 0, 0),
             ('n1', ?5, 'AF_INET', 'TCP', 'ESTABLISHED', 4026532200, '10.244.0.20', 51111, '10.96.0.10', 53, 0, 0)",
            params![&s_listen[..], &s_srv[..], &s_cli[..], &s_idle_listen[..], &s_idle_cli[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid) VALUES
             ('n1', ?1, 'p3', 3, 200, 'pod-b'),
             ('n1', ?2, 'p3', 4, 200, 'pod-b'),
             ('n1', ?3, 'p2', 6, 101, 'pod-a'),
             ('n1', ?4, 'p_clean', 7, 300, 'pod-b'),
             ('n1', ?5, 'p_clean', 8, 300, 'pod-b')",
            params![&s_listen[..], &s_srv[..], &s_cli[..], &s_idle_listen[..], &s_idle_cli[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO data_buffers(node_id, buffer_kind, direction, temporal_state, process_key, sock_addr_be, skb_addr_be, byte_length, content_sha256, preview_text) VALUES
             ('n1', 'socket_skb', 'send', 'in_progress', 'p2', ?1, X'FFFF888000090000', 11, ?2, 'hello world'),
             ('n1', 'socket_skb', 'receive', 'in_progress', 'p3', ?3, X'FFFF888000090100', 11, ?2, 'hello world')",
            params![&s_cli[..], &b_hello[..], &s_srv[..]],
        )
        .unwrap();

        let total = materialize_activities_v13(&db).unwrap();
        assert!(total >= 9);

        let verbs: HashSet<String> = db
            .prepare("SELECT DISTINCT verb FROM activities")
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();

        let expected: HashSet<String> = [
            "start", "close", "clone", "open", "exec", "read", "write", "send", "receive",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert_eq!(verbs, expected, "Must emit exact KAIROS 9-verb set");

        // Inode-matched `/tmp/out.bin` write activity must hydrate real UTF-8 preview from content_blobs!
        let write_prev: Option<String> = db
            .query_row(
                "SELECT data_preview FROM activities WHERE verb = 'write' AND object_id = '/tmp/out.bin'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(write_prev.as_deref(), Some("audit line: secret write"));

        // Negative controls: p_clean has NO activities at all
        let clean_acts: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE subject_id = 'p_clean'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            clean_acts, 0,
            "p_clean should emit ZERO activities for bare process / idle FD / O_RDWR / idle sockets"
        );

        // Every activity must have >= 1 activity_evidence row
        let orphan_acts: i64 = db
            .query_row(
                "SELECT count(*) FROM activities a
                 WHERE NOT EXISTS (SELECT 1 FROM activity_evidence e WHERE e.activity_id = a.activity_id)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(orphan_acts, 0);
    }

    #[test]
    fn go_tls_conn_full_objective_evidence_chain() {
        let (db, mut blobs) = setup_db();
        insert_core_input(&db, "2431:4993");
        let pt_sha = blobs
            .put_bytes(
                &db,
                b"GET /api/v1/namespaces/default/secrets HTTP/1.1\r\nHost: kubernetes.default.svc\r\n\r\n",
            )
            .unwrap();

        db.execute(
            "INSERT INTO processes(
                node_id, process_key, lifecycle, target_id, host_pid, comm, exe_path,
                task_addr_be, mm_addr_be, pod_uid, pod_name, runtime_family, runtime_version
             ) VALUES (
                'n1', '2431:4993', 'live', '2431:4993', 2431, 'peirates', '/tmp/peirates',
                X'FFFF8ABD81000000', X'FFFF8ABD81001000', 'pod-a', 'app-a', 'go', 'go1.26.8'
             )",
            [],
        )
        .unwrap();

        let sock_be = addr_to_blob(0xffff8abd82b19c80);
        db.execute(
            "INSERT INTO sockets(node_id, sock_addr_be, family, protocol, state, netns_inum, src_ip, src_port, dst_ip, dst_port, bytes_sent, bytes_received)
             VALUES ('n1', ?1, 'AF_INET', 'TCP', 'ESTABLISHED', 4026532100, '10.244.0.10', 48482, '10.96.0.1', 443, 512, 1024)",
            params![&sock_be[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid)
             VALUES ('n1', ?1, '2431:4993', 4, 2431, 'pod-a')",
            params![&sock_be[..]],
        )
        .unwrap();

        // Go runtime chain: goroutine(34) -> code_unit/code_edge -> runtime_root ->
        // http.persistConn -> (link /conn) -> tls.Conn -> (link /conn) -> net.TCPConn -> resource_binding(Sysfd=4) -> socket -> session
        let g_be = addr_to_blob(0x00000cb8c9204d20);
        let obj_pconn_be = addr_to_blob(0x00000cb8c9272280);
        let obj_tls_be = addr_to_blob(0x00000cb8c9328008);
        let obj_tcp_be = addr_to_blob(0x00000cb8c931e010);
        db.execute(
            "INSERT INTO goroutines(node_id, target_id, goid, g_addr_be, status_label, waitreason, top_func_name, top_pc_be)
             VALUES ('n1', '2431:4993', 34, ?1, '_Gwaiting', 'IO wait', 'runtime.gopark', ?2)",
            params![&g_be[..], &addr_to_blob(0x480bae)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO code_units(node_id, target_id, unit_id, input_id, name, kind, dialect, start_addr_be, end_addr_be, source_file, source_line, status)
             VALUES ('n1', '2431:4993', 'cu_tls_read', 'core:2431:4993', 'crypto/tls.(*Conn).readFromUntil', 'function', 'go', ?1, ?2, 'crypto/tls/conn.go', 828, 'observed')",
            params![&addr_to_blob(0x592ec0)[..], &addr_to_blob(0x593000)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO code_edges(node_id, target_id, caller_unit_id, call_index, pc_be, callee_name, callee_addr_be, edge_kind, target_status)
             VALUES ('n1', '2431:4993', 'cu_tls_read', 3, ?1, 'bytes.(*Buffer).ReadFrom', ?2, 'call', 'resolved')",
            params![&addr_to_blob(0x592f99)[..], &addr_to_blob(0x5139a0)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO runtime_objects(node_id, target_id, object_id, input_id, addr_be, type_name, object_kind, status) VALUES
             ('n1', '2431:4993', 'obj_pconn', 'core:2431:4993', ?1, 'http.persistConn', 'go_value', 'observed'),
             ('n1', '2431:4993', 'obj_tls', 'core:2431:4993', ?2, 'tls.Conn', 'go_value', 'observed'),
             ('n1', '2431:4993', 'obj_tcp', 'core:2431:4993', ?3, 'net.TCPConn', 'go_value', 'observed')",
            params![&obj_pconn_be[..], &obj_tls_be[..], &obj_tcp_be[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO runtime_links(node_id, target_id, link_id, source_id, dst_id, relationship, member_name, status, basis) VALUES
             ('n1', '2431:4993', 'lnk_1', 'obj_pconn', 'obj_tls', 'field_ref', '/conn', 'observed', 'go_struct_field:http.persistConn'),
             ('n1', '2431:4993', 'lnk_2', 'obj_tls', 'obj_tcp', 'field_ref', '/conn', 'observed', 'go_struct_field:tls.Conn')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO runtime_roots(node_id, target_id, root_id, input_id, kind, root_name, goroutine_addr_be, frame_index, slot_addr_be, func_name, raw_pc_be, status, target_object_id, basis)
             VALUES ('n1', '2431:4993', 'root_tls', 'core:2431:4993', 'goroutine_frame', 'goid=34:frame=9', ?1, 9, ?2, 'crypto/tls.(*Conn).readFromUntil', ?3, 'observed', 'obj_tls', 'gopclntab_gc_stackmap')",
            params![&g_be[..], &addr_to_blob(0x00000cb8c9300100)[..], &addr_to_blob(0x592f9e)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO resource_bindings(node_id, target_id, process_key, runtime_family, object_id, handle_type, binding_kind, fd, resource_kind, resource_key, sock_addr_be, remote_endpoint, basis)
             VALUES ('n1', '2431:4993', '2431:4993', 'go', 'obj_tls', 'tls.Conn', 'handle_fd_match', 4, 'socket', 'sock:0xffff8abd82b19c80', ?1, '10.96.0.1:443', 'Matched runtime handle tls.Conn Sysfd=4')",
            params![&sock_be[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO sessions(session_id, node_id, process_key, target_id, pod_uid, source_kind, protocol, direction, temporal_state, method, host_header, path_or_uri, decrypted, byte_length, content_sha256, preview_text, detail_json)
             VALUES ('sess_tls_1', 'n1', '2431:4993', '2431:4993', 'pod-a', 'runtime_tls_decrypted_core_buf', 'tls', 'buffer', 'retained', 'GET', 'kubernetes.default.svc', '/api/v1/namespaces/default/secrets', 1, 81, ?1, 'GET /api/v1/namespaces/default/secrets', '{\"tag_verified\":true,\"tls_version_label\":\"TLS 1.3\"}')",
            params![&pt_sha[..]],
        )
        .unwrap();

        materialize_activities_v13(&db).unwrap();

        let (aid, verb, detail_json): (i64, String, String) = db
            .query_row(
                "SELECT activity_id, verb, detail_json FROM activities WHERE session_id = 'sess_tls_1'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(verb, "send");

        let tables: HashSet<String> = db
            .prepare("SELECT DISTINCT source_table FROM activity_evidence WHERE activity_id = ?1")
            .unwrap()
            .query_map([aid], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for req_tbl in [
            "sessions",
            "sockets",
            "resource_bindings",
            "runtime_objects",
            "runtime_links",
            "runtime_roots",
            "goroutines",
            "code_units",
            "code_edges",
        ] {
            assert!(
                tables.contains(req_tbl),
                "Go TLS activity_evidence missing '{req_tbl}' (got {tables:?})"
            );
        }

        // Every linked runtime/kernel evidence item has a real memory address
        let null_addr_cnt: i64 = db
            .query_row(
                "SELECT count(*) FROM activity_evidence WHERE activity_id = ?1 AND source_table != 'sessions' AND address_be IS NULL",
                [aid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(null_addr_cnt, 0);

        let detail: Value = serde_json::from_str(&detail_json).unwrap();
        assert!(
            detail
                .pointer("/evidence_chain/goroutines/0/goid")
                .and_then(Value::as_i64)
                == Some(34)
        );
        assert!(
            detail
                .pointer("/evidence_chain/resource_bindings/0/fd")
                .and_then(Value::as_i64)
                == Some(4)
        );
        assert!(
            detail
                .pointer("/evidence_chain/code_units/0/name")
                .and_then(Value::as_str)
                == Some("crypto/tls.(*Conn).readFromUntil")
        );
        assert!(
            detail
                .pointer("/evidence_chain/code_edges/0/callee_name")
                .and_then(Value::as_str)
                == Some("bytes.(*Buffer).ReadFrom")
        );
    }

    #[test]
    fn uncertain_go_endpoints_are_not_used_in_objective_chains() {
        let (db, _blobs) = setup_db();
        insert_core_input(&db, "102:12");
        for status in ["observed", "candidate", "unresolved"] {
            db.execute(
                "INSERT INTO runtime_links(node_id, target_id, link_id, source_id, dst_id,
                    relationship, member_name, status, basis)
                 VALUES ('n1', '102:12', ?1, 'source', 'dst', 'field_ref', '/file', ?1, 'typed field')",
                [status],
            )
            .unwrap();
            db.execute(
                "INSERT INTO runtime_roots(node_id, target_id, root_id, input_id, kind, slot_addr_be,
                    target_object_id, status, basis)
                 VALUES ('n1', '102:12', ?1, 'core:102:12', 'stack_slot', zeroblob(8), 'dst', ?1, 'stack')",
                [status],
            )
            .unwrap();
        }
        let index = RuntimeChainIndex::load(&db).unwrap();
        assert_eq!(index.links.len(), 1);
        assert_eq!(index.links[0].link_id, "observed");
        assert_eq!(index.roots.len(), 1);
        assert_eq!(index.roots[0].root_id, "observed");
    }

    #[test]
    fn rust_process_child_and_call_stack_evidence_chain() {
        let (db, _blobs) = setup_db();
        insert_core_input(&db, "2393:8481");

        db.execute(
            "INSERT INTO processes(
                node_id, process_key, lifecycle, target_id, host_pid, comm, exe_path,
                task_addr_be, mm_addr_be, pod_uid, pod_name, runtime_family, runtime_version
             ) VALUES (
                'n1', '2393:8481', 'live', '2393:8481', 2393, 'rust_cred_spray', '/usr/local/bin/rust_cred_spray',
                X'FFFF8E2700010000', X'FFFF8E2700011000', 'pod-a', 'app-a', 'rust', 'rustc-1.98.0'
             )",
            [],
        )
        .unwrap();

        // Rust elf_thread + unwound frames + code_units (dialect='rust') + code_edges
        db.execute(
            "INSERT INTO elf_threads(node_id, input_id, thread_index, tid, pid, orig_rax, rip_be, regs_json)
             VALUES ('n1', 'core:2393:8481', 0, 2393, 2393, 202, ?1, '{\"rdi\": 1}')",
            params![&addr_to_blob(0x5ae190d5610f)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO code_units(node_id, target_id, unit_id, input_id, name, kind, dialect, start_addr_be, end_addr_be, status)
             VALUES ('n1', '2393:8481', 'cu_rust_spray', 'core:2393:8481', 'rust_cred_spray::run', 'function', 'rust', ?1, ?2, 'observed')",
            params![&addr_to_blob(0x5ae190d55ff0)[..], &addr_to_blob(0x5ae190d56600)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO code_edges(node_id, target_id, caller_unit_id, call_index, pc_be, callee_name, callee_addr_be, edge_kind, target_status)
             VALUES ('n1', '2393:8481', 'cu_rust_spray', 3, ?1, 'std::fs::File::open', ?2, 'call', 'resolved')",
            params![&addr_to_blob(0x5ae190d5610a)[..], &addr_to_blob(0x5ae190d60000)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO runtime_objects(node_id, target_id, object_id, input_id, addr_be, type_name, object_kind, status, fields_json) VALUES
             ('n1', '2393:8481', 'frames:0', 'core:2393:8481', NULL, 'frames', 'frames', 'observed', '{\"frames\":[{\"index\":0,\"function\":\"rust_cred_spray::run\",\"pc\":\"0x5ae190d5610f\",\"code_unit\":\"cu_rust_spray\",\"method\":\"dwarf_cfi\"}]}'),
             ('n1', '2393:8481', 'rust_child_0', 'core:2393:8481', ?1, 'std::process::Child', 'rust_process_child', 'observed', '{\"program\":\"/bin/sh\",\"args\":[\"/bin/sh\",\"-c\",\"id\"],\"pid\":4444}'),
             ('n1', '2393:8481', 'rust_tcp_0', 'core:2393:8481', ?2, 'std::net::tcp::TcpStream', 'rust_std_handle', 'observed', '{\"fd\":5}')",
            params![&addr_to_blob(0x5ae191001000)[..], &addr_to_blob(0x5ae191002000)[..]],
        )
        .unwrap();

        // Rust TcpStream socket + write-only log file with f_pos > 0
        let sock_be = addr_to_blob(0xffff8e2788001000);
        db.execute(
            "INSERT INTO sockets(node_id, sock_addr_be, family, protocol, state, netns_inum, src_ip, src_port, dst_ip, dst_port, bytes_sent, bytes_received)
             VALUES ('n1', ?1, 'AF_INET', 'TCP', 'ESTABLISHED', 4026532100, '10.244.0.10', 41000, '10.244.0.20', 8080, 256, 0)",
            params![&sock_be[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid)
             VALUES ('n1', ?1, '2393:8481', 5, 2393, 'pod-a')",
            params![&sock_be[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO resource_bindings(node_id, target_id, process_key, runtime_family, object_id, handle_type, binding_kind, fd, resource_kind, resource_key, sock_addr_be, remote_endpoint, basis)
             VALUES ('n1', '2393:8481', '2393:8481', 'rust', 'rust_tcp_0', 'std::net::tcp::TcpStream', 'handle_fd_match', 5, 'socket', 'sock:0xffff8e2788001000', ?1, '10.244.0.20:8080', 'Matched Rust TcpStream fd=5')",
            params![&sock_be[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO open_files(node_id, process_key, fd, file_addr_be, kind, path, f_pos, f_mode, unlinked)
             VALUES ('n1', '2393:8481', 1, X'FFFF8E27EB012E00', 'file', '/tmp/spray.log', 275, 2, 0)",
            [],
        )
        .unwrap();

        materialize_activities_v13(&db).unwrap();

        // 1) Rust `start` from `rust_process_child` carries runtime_objects + elf_threads + code_units
        let start_ev_tables: HashSet<String> = db
            .prepare(
                "SELECT DISTINCT e.source_table FROM activities a
                 JOIN activity_evidence e ON e.activity_id = a.activity_id
                 WHERE a.subject_id = '2393:8481' AND a.verb = 'start'",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(start_ev_tables.contains("runtime_objects"));
        assert!(start_ev_tables.contains("elf_threads"));
        assert!(start_ev_tables.contains("code_units"));
        assert!(start_ev_tables.contains("code_edges"));

        // 1b) Rust `exec` from `rust_process_child` records target binary `/bin/sh` with args
        let exec_cnt: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE subject_id = '2393:8481' AND verb = 'exec' AND object_id = '/bin/sh'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(exec_cnt, 1);

        // 2) Rust live stack call `std::fs::File::open` emits `open`
        let open_cnt: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE subject_id = '2393:8481' AND verb = 'open' AND basis = 'runtime_stack_call:std::fs::File::open'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(open_cnt, 1);

        // 3) Rust `send` carries TcpStream runtime_object + resource_bindings + sockets
        let send_ev_tables: HashSet<String> = db
            .prepare(
                "SELECT DISTINCT e.source_table FROM activities a
                 JOIN activity_evidence e ON e.activity_id = a.activity_id
                 WHERE a.subject_id = '2393:8481' AND a.verb = 'send'",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert!(send_ev_tables.contains("sockets"));
        assert!(send_ev_tables.contains("resource_bindings"));
        assert!(send_ev_tables.contains("runtime_objects"));

        // 4) Rust write-only `/tmp/spray.log` (`f_pos=275, f_mode=2`) emits `write`
        let write_cnt: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE subject_id = '2393:8481' AND verb = 'write' AND object_id = '/tmp/spray.log'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(write_cnt, 1);
    }

    #[test]
    fn native_elf_thread_syscall_load_and_buffer_chain() {
        let (db, mut blobs) = setup_db();
        insert_core_input(&db, "2200:4769");
        let b_msg = blobs.put_bytes(&db, b"MAGIC_PKT").unwrap();

        db.execute(
            "INSERT INTO processes(
                node_id, process_key, lifecycle, target_id, host_pid, comm, exe_path,
                task_addr_be, mm_addr_be, pod_uid, pod_name, runtime_family
             ) VALUES (
                'n1', '2200:4769', 'live', '2200:4769', 2200, 'bpfdoor', '/dev/shm/kdmtmpflush',
                X'FFFF8EF100010000', X'FFFF8EF100011000', 'pod-a', 'app-a', 'native'
             )",
            [],
        )
        .unwrap();

        // Native ELF thread halted in syscall 44 (`sendto`) on fd=3
        let sock_be = addr_to_blob(0xffff8ef103565000);
        db.execute(
            "INSERT INTO sockets(node_id, sock_addr_be, family, protocol, state, netns_inum, src_ip, src_port, dst_ip, dst_port, bytes_sent, bytes_received)
             VALUES ('n1', ?1, 'AF_INET', 'TCP', 'ESTABLISHED', 4026532100, '10.244.0.10', 40000, '192.168.76.10', 8081, 9, 0)",
            params![&sock_be[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO socket_owners(node_id, sock_addr_be, process_key, fd, host_pid, pod_uid)
             VALUES ('n1', ?1, '2200:4769', 3, 2200, 'pod-a')",
            params![&sock_be[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO open_files(node_id, process_key, fd, file_addr_be, kind, path, sk_addr_be)
             VALUES ('n1', '2200:4769', 3, X'FFFF8EF1092A3200', 'socket', 'socket:[19999]', ?1)",
            params![&sock_be[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO elf_threads(node_id, input_id, thread_index, tid, pid, orig_rax, rip_be, regs_json)
             VALUES ('n1', 'core:2200:4769', 0, 2200, 2200, 44, ?1, '{\"rdi\": 3, \"rdx\": 9}')",
            params![&addr_to_blob(0x401205)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO code_units(node_id, target_id, unit_id, input_id, name, kind, dialect, start_addr_be, end_addr_be, status)
             VALUES ('n1', '2200:4769', 'cu_native_send', 'core:2200:4769', 'send_beacon', 'function', 'c', ?1, ?2, 'observed')",
            params![&addr_to_blob(0x401180)[..], &addr_to_blob(0x401260)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO code_edges(node_id, target_id, caller_unit_id, call_index, pc_be, callee_name, callee_addr_be, edge_kind, target_status)
             VALUES ('n1', '2200:4769', 'cu_native_send', 0, ?1, 'sendto', ?2, 'call', 'resolved')",
            params![&addr_to_blob(0x401200)[..], &addr_to_blob(0x7f1000001000)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO elf_file_mappings(node_id, input_id, mapping_index, start_va_be, end_va_be, perms, path, source)
             VALUES ('n1', 'core:2200:4769', 1, ?1, ?2, 'r-xp', '/lib/x86_64-linux-gnu/libcrypto.so.3', 'manifest')",
            params![&addr_to_blob(0x7f1000000000)[..], &addr_to_blob(0x7f1000200000)[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO data_buffers(node_id, buffer_kind, direction, temporal_state, process_key, tid, fd, buffer_va_be, byte_length, content_sha256, preview_text)
             VALUES ('n1', 'syscall_buf', 'send', 'in_progress', '2200:4769', 2200, 3, ?1, 9, ?2, 'MAGIC_PKT')",
            params![&addr_to_blob(0x7ffc00010000)[..], &b_msg[..]],
        )
        .unwrap();

        materialize_activities_v13(&db).unwrap();

        // Native ELF thread syscall `sendto` emits `send` with elf_threads + open_files + sockets + data_buffers + code_units + code_edges
        let send_ev_tables: HashSet<String> = db
            .prepare(
                "SELECT DISTINCT e.source_table FROM activities a
                 JOIN activity_evidence e ON e.activity_id = a.activity_id
                 WHERE a.subject_id = '2200:4769' AND a.verb = 'send' AND a.basis = 'elf_thread_syscall:sendto'",
            )
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        for req in [
            "elf_threads",
            "open_files",
            "sockets",
            "data_buffers",
            "code_units",
            "code_edges",
        ] {
            assert!(
                send_ev_tables.contains(req),
                "Native elf_thread sendto missing '{req}' (got {send_ev_tables:?})"
            );
        }

        // Non-KAIROS `load` must NOT be emitted into `activities` (library mappings remain in `vmas`/`elf_file_mappings`)
        let non_kairos_cnt: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE verb NOT IN ('start','close','clone','open','exec','read','write','send','receive')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(non_kairos_cnt, 0);
    }

    #[test]
    fn negative_controls_reject_noise_heuristics_and_pid_collision() {
        let (db, mut blobs) = setup_db();
        insert_core_input(&db, "2182:4713");
        let b_str = blobs
            .put_bytes(&db, b"/src/go_suite/cmd/api_gateway")
            .unwrap();

        // Host kworker (pid=12, kernel thread mm=NULL) + containerized Go process (pid=2182, pidns=4026532999)
        // + PID-reused parent (starttime_ticks=500 > child starttime_ticks=200)
        db.execute(
            "INSERT INTO processes(
                node_id, process_key, lifecycle, target_id, host_pid, ppid, comm, exe_path,
                starttime_ticks, task_addr_be, mm_addr_be, pod_uid, pod_name, pidns_inum, runtime_family
             ) VALUES
             ('n1', '12:50', 'live', NULL, 12, 2, 'kworker/R-mm_pe', NULL, 50, X'FFFF888000000100', NULL, NULL, NULL, 4026531836, NULL),
             ('n1', '2182:4713', 'live', '2182:4713', 2182, 9999, 'api_gateway', '/usr/local/bin/api_gateway', 200, X'FFFF888000000200', X'FFFF888000000210', 'pod-a', 'app-a', 4026532999, 'go'),
             ('n1', '9999:500', 'live', NULL, 9999, 1, 'reused_pid', '/usr/bin/other', 500, X'FFFF888000000300', X'FFFF888000000310', NULL, NULL, 4026531836, NULL)",
            [],
        )
        .unwrap();

        // 1) Container `exec.Cmd` with container-local ns_pid=12 MUST NOT match host kworker pid=12
        db.execute(
            "INSERT INTO runtime_objects(node_id, target_id, object_id, input_id, addr_be, type_name, object_kind, status, fields_json)
             VALUES ('n1', '2182:4713', 'exec_cmd_0', 'core:2182:4713', ?1, 'exec.Cmd', 'go_exec_cmd', 'observed', '{\"path\":\"/bin/sh\",\"child_pid\":12}')",
            params![&addr_to_blob(0x2342537ac000)[..]],
        )
        .unwrap();

        // 2) Ungrounded sessions: unresolved `core_rw_buffer`, `kernel_syscall_buffer` (direction=unknown), raw `k8s_api_request`
        db.execute(
            "INSERT INTO sessions(session_id, node_id, process_key, target_id, source_kind, protocol, direction, temporal_state, decrypted, byte_length, content_sha256, preview_text, detail_json) VALUES
             ('s_bad_core', 'n1', '2182:4713', '2182:4713', 'core_rw_buffer', 'wire_payload', 'buffer', 'residual', 0, 29, ?1, '/src/go_suite/cmd/api_gateway', '{\"socket_attribution\":\"unresolved\"}'),
             ('s_bad_ksys', 'n1', '2182:4713', '2182:4713', 'kernel_syscall_buffer', 'wire_payload', 'unknown', 'in_progress', 0, 29, ?1, 'noise', '{\"direction\":\"unknown\"}'),
             ('s_bad_raw_k8s', 'n1', '2182:4713', '2182:4713', 'k8s_api_request', 'k8s_api', 'request', 'retained', 0, 29, ?1, 'GET /api', '{\"source\":\"raw_http1\"}')",
            params![&b_str[..]],
        )
        .unwrap();

        // 3) Heuristic drift rows (`host_persistence_config`, `kernel_page_residual`) & `host_accesses` (`mapped_mount`)
        db.execute(
            "INSERT INTO drift_files(drift_id, node_id, process_key, drift_kind, backing_source, file_id, path, recovered_bytes, unlinked, content_sha256, preview_text) VALUES
             ('d_host_etc', 'n1', NULL, 'host_persistence_config', 'kernel_dcache', 'f1', '/etc/passwd', 1024, 0, ?1, 'root:x:0:0'),
             ('d_carved', 'n1', NULL, 'host_persistence_config', 'kernel_page_residual', NULL, 'carved:cron:0', 64, 0, ?1, '* * * * * /tmp/x')",
            params![&b_str[..]],
        )
        .unwrap();
        db.execute(
            "INSERT INTO host_accesses(access_id, node_id, process_key, pod_uid, access_kind, severity, status, resource_path, host_path, basis)
             VALUES ('ha_1', 'n1', '2182:4713', 'pod-a', 'mapped_mount', 'high', 'observed', '/host_escape', '/tmp/host_target_dir', 'kernel_isolation_snapshot')",
            [],
        )
        .unwrap();

        materialize_activities_v13(&db).unwrap();

        // Container exec.Cmd ns_pid=12 must NOT link to host `12:50`
        let bad_kworker_link: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE object_id = '12:50'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bad_kworker_link, 0);

        // PID-reused parent (starttime 500 > child 200) must NOT emit clone/start
        let bad_reuse_clone: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE subject_id = '9999:500' AND verb IN ('clone', 'start')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bad_reuse_clone, 0);

        // Ungrounded sessions must NOT emit send/receive
        let bad_sess: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE session_id IN ('s_bad_core', 's_bad_ksys', 's_bad_raw_k8s')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bad_sess, 0);

        // Host /etc dcache drift and carved page residuals must NOT emit write
        let bad_write: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE verb = 'write'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(bad_write, 0);
    }

    #[test]
    fn unlinked_exe_emits_exec_with_single_deleted_suffix_and_argv_vector() {
        let (db, _bw) = setup_db();
        insert_core_input(&db, "2200:4769");
        db.execute(
            "INSERT INTO processes(node_id, process_key, lifecycle, target_id, host_pid, comm, exe_path, exe_unlinked, spoofed_comm, starttime_ticks, task_addr_be, mm_addr_be)
             VALUES ('n1', '2200:4769', 'live', '2200:4769', 2200, 'kworker/u8:2', '/dev/shm/kdmtmpflush (deleted)', 1, 1, 4769, X'FFFF888000002200', X'FFFF888000002210')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO runtime_objects(node_id, target_id, object_id, input_id, type_name, object_kind, status, fields_json)
             VALUES ('n1', '2200:4769', 'proc_vec:0', 'core:2200:4769', 'native_process_vector', 'native_process_vector', 'observed',
                     '{\"argc\":3,\"argv\":[\"/dev/shm/kdmtmpflush\",\"-c\",\"198.51.100.77\"],\"stack_vaddr\":\"0x7ffc12340000\"}')",
            [],
        )
        .unwrap();

        materialize_activities_v13(&db).unwrap();

        let (exec_basis, exec_label, exec_prev): (String, String, Option<String>) = db
            .query_row(
                "SELECT basis, object_label, data_preview FROM activities WHERE verb = 'exec' AND subject_id = '2200:4769'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(exec_basis, "unlinked_exe_image");
        assert_eq!(exec_label, "/dev/shm/kdmtmpflush (deleted)");
        assert_eq!(
            exec_prev.as_deref(),
            Some("/dev/shm/kdmtmpflush -c 198.51.100.77")
        );
    }

    #[test]
    fn ipv6_brackets_invalid_http_host_fallback_and_residual_conntrack_flow() {
        let (db, _bw) = setup_db();
        db.execute(
            "INSERT INTO pods(node_id, pod_uid, pod_name, pod_namespace, pod_ip, state, confidence, live_proc_count, dead_proc_count, target_count, open_socket_count, secret_count, drift_count, activity_count, containers_json, sources_json, basis_json)
             VALUES ('n1', 'pod-pay-1', 'payment-dispatcher', 'prod', '10.244.3.4', 'Running', 'high', 1, 0, 0, 1, 0, 0, 0, '[]', '[]', '{}')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO processes(node_id, process_key, lifecycle, host_pid, comm, pod_uid, pod_name, starttime_ticks, task_addr_be, mm_addr_be)
             VALUES ('n1', '2458:100', 'live', 2458, 'payment-dispatc', 'pod-pay-1', 'payment-dispatcher', 100, X'FFFF888000002458', X'FFFF888000002460')",
            [],
        )
        .unwrap();
        // 1. IPv6 peer socket with bytes_sent > 0 -> must format as `tcp:[2001:db8::1]:8443`, never unbracketed
        db.execute(
            "INSERT INTO sockets(node_id, sock_addr_be, family, protocol, state, src_ip, src_port, dst_ip, dst_port, netns_inum, bytes_sent, is_timewait, has_ktls)
             VALUES ('n1', X'FFFF888000008080', 'AF_INET6', 'TCP', 'ESTABLISHED', '::1', 42000, '2001:db8::1', 8443, 4026532000, 64, 0, 0)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO socket_owners(node_id, sock_addr_be, process_key, host_pid, fd, pod_uid)
             VALUES ('n1', X'FFFF888000008080', '2458:100', 2458, 7, 'pod-pay-1')",
            [],
        )
        .unwrap();
        // 2. Corrupt host_header (timestamp & >65535 port) must NOT become object_label; falls back to request_remote
        db.execute(
            "INSERT INTO sessions(session_id, node_id, process_key, pod_uid, source_kind, protocol, direction, temporal_state, host_header, method, path_or_uri, decrypted, byte_length, detail_json)
             VALUES ('s_ts', 'n1', '2458:100', 'pod-pay-1', 'go_http_request', 'http', 'inbound', 'in_progress',
                     '2026-12-01T17:45:34Z', 'GET', '/api/v1/catalog', 0, 0,
                     '{\"request_remote\":\"198.51.100.22:38553\",\"remote_endpoint\":\"198.51.100.15:35779\"}')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO sessions(session_id, node_id, process_key, pod_uid, source_kind, protocol, direction, temporal_state, host_header, method, path_or_uri, decrypted, byte_length, detail_json)
             VALUES ('s_port', 'n1', '2458:100', 'pod-pay-1', 'go_http_request', 'http', 'inbound', 'in_progress',
                     '198.51.100.17:575270', 'GET', '/api/v1/home', 0, 0,
                     '{\"request_remote\":\"198.51.100.13:40699\"}')",
            [],
        )
        .unwrap();
        // 2b. Inbound go_http_request with valid server Host header must prefer actual caller request_remote (not self Host)
        db.execute(
            "INSERT INTO sessions(session_id, node_id, process_key, pod_uid, source_kind, protocol, direction, temporal_state, host_header, method, path_or_uri, decrypted, byte_length, detail_json)
             VALUES ('s_inb', 'n1', '2458:100', 'pod-pay-1', 'go_http_request', 'http', 'inbound', 'retained',
                     'payment-dispatcher.commerce-prod.svc.cluster.local:8080', 'POST', '/internal/authorize', 0, 0,
                     '{\"request_remote\":\"10.244.3.2:41320\"}')",
            [],
        )
        .unwrap();
        // 3. Residual conntrack TCP flow with IPS_SEEN_REPLY|IPS_CONFIRMED (414) -> emits residual `send`
        db.execute(
            "INSERT INTO conntrack(node_id, ct_addr_be, netns_inum, zone_id, protocol, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port, reply_src_ip, reply_src_port, reply_dst_ip, reply_dst_port, status_bits, translated)
             VALUES ('n1', X'FFFF8F180413D800', 4026531840, 0, 'tcp', '10.244.3.4', 45142, '45.9.150.36', 80, '45.9.150.36', 80, '192.168.76.12', 34122, 414, 1)",
            [],
        )
        .unwrap();

        db.execute_batch("UPDATE pods SET netns_inum=123 WHERE pod_uid='pod-pay-1';
            INSERT INTO sockets(node_id,sock_addr_be,family,protocol,state,netns_inum,src_ip,src_port,dst_ip,dst_port,is_timewait)
            VALUES ('n1',X'0000000000000ABC','AF_INET','TCP','TIME_WAIT',123,'::ffff:10.244.3.4',45142,'45.9.150.36',80,1);
            INSERT INTO conntrack(node_id,ct_addr_be,protocol,orig_src_ip,orig_src_port,orig_dst_ip,orig_dst_port,reply_src_ip,reply_src_port,reply_dst_ip,reply_dst_port,status_bits)
            SELECT node_id,X'0000000000000DEF',protocol,orig_src_ip,45150,orig_dst_ip,orig_dst_port,reply_src_ip,reply_src_port,reply_dst_ip,reply_dst_port,status_bits FROM conntrack;").unwrap();
        materialize_activities_v13(&db).unwrap();

        let count: i64 = db
            .query_row(
                "SELECT count(*) FROM activities WHERE basis='residual_conntrack_flow'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 2);
        let evidence: Vec<String> = db.prepare("SELECT e.source_table || ':' || lower(hex(e.address_be))
            FROM activities a JOIN activity_evidence e USING(activity_id)
            WHERE a.certainty='derived' AND a.subject_kind='unknown' AND a.subject_id='pod:pod-pay-1'
              AND a.subject_pod_uid='pod-pay-1' AND a.verb='send' AND a.temporal_state='residual'
              AND a.data_bytes IS NULL AND a.data_preview IS NULL ORDER BY e.ordinal").unwrap()
            .query_map([], |r| r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(
            evidence,
            ["conntrack:ffff8f180413d800", "sockets:0000000000000abc"]
        );

        let ipv6_lbl: String = db
            .query_row(
                "SELECT object_label FROM activities WHERE verb = 'send' AND basis = 'tcp_sock_bytes_sent'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ipv6_lbl, "tcp:[2001:db8::1]:8443");

        let ts_lbl: String = db
            .query_row(
                "SELECT object_label FROM activities WHERE session_id = 's_ts'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(ts_lbl, "198.51.100.22:38553");

        let port_lbl: String = db
            .query_row(
                "SELECT object_label FROM activities WHERE session_id = 's_port'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(port_lbl, "198.51.100.13:40699");

        let inb_lbl: String = db
            .query_row(
                "SELECT object_label FROM activities WHERE session_id = 's_inb'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(inb_lbl, "10.244.3.2:41320");

        let (ct_verb, ct_subj, ct_obj, ct_state): (String, String, String, String) = db
            .query_row(
                "SELECT verb, subject_label, object_label, temporal_state FROM activities WHERE basis = 'residual_conntrack_flow'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap();
        assert_eq!(ct_verb, "send");
        assert_eq!(ct_subj, "pod:payment-dispatcher (10.244.3.4)");
        assert_eq!(ct_obj, "tcp:45.9.150.36:80");
        assert_eq!(ct_state, "residual");
    }
}

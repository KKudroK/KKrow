//! Strictly read-only, zero-blind-spot, MCP-friendly `kkrow show` subcommand tree.
//!
//! Covers 100% of all 51 physical Schema v13 tables, emits uniform JSON pagination envelopes,
//! validates inapplicable global filters explicitly, and never invokes decoders or ISF parsers.

use crate::render::{self, Colorizer};
use crate::workspace;
use anyhow::Result;
use clap::{Args, Subcommand};
use kkrow_storage::{
    build_capabilities_catalog, AnalysisReader, BindingFilter, ConntrackFilter, IndicatorFilter,
    QueryFilter, ValueMatch,
};
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;

/// Structured CLI error so `--json` returns machine-readable `{"error":{...}}`.
#[derive(Debug)]
pub struct StructuredCliError {
    pub code: &'static str,
    pub message: String,
    pub hint: Option<String>,
}

impl std::fmt::Display for StructuredCliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for StructuredCliError {}

impl StructuredCliError {
    pub fn unsupported_filter(cmd_name: &str, flag: &str, allowed: &[&str]) -> anyhow::Error {
        let allowed_str = if allowed.is_empty() {
            "none".to_string()
        } else {
            allowed.join(", ")
        };
        anyhow::Error::new(Self {
            code: "unsupported_filter",
            message: format!("Filter {flag} is not applicable to `show {cmd_name}`"),
            hint: Some(format!(
                "Allowed global filters for `show {cmd_name}`: {allowed_str}. Run `kkrow show capabilities --json` for details."
            )),
        })
    }

    pub fn invalid_argument(message: impl Into<String>, hint: Option<String>) -> anyhow::Error {
        anyhow::Error::new(Self {
            code: "invalid_argument",
            message: message.into(),
            hint,
        })
    }

    pub fn catalog_not_found(path: &std::path::Path) -> anyhow::Error {
        let display = workspace::clean_display_path(path);
        anyhow::Error::new(Self {
            code: "catalog_not_found",
            message: format!("No analysis result at {display} (missing analysis.db)"),
            hint: Some(
                "Check the -o path, run `kkrow use <DIR>`, or run `kkrow analyze` first.".into(),
            ),
        })
    }
}

#[derive(Args)]
#[command(
    about = "Query saved Schema v13 memory evidence and KAIROS 9-verb provenance (strictly read-only)",
    after_help = "Discovery : capabilities, find <QUERY>, entity <KIND> <ID>\nMetadata  : summary, nodes, inputs, coverage, diagnostics\nKubernetes: pods, pod <SEL>, host-accesses, secrets, between, drift, diff\nProcess   : processes, process <ID>, threads, vmas, anomalies, namespaces\nI/O & Net : open-files, files, pipes, sockets, conntrack, neighbors, buffers, log, carved\nRuntime   : code, flow, goroutines, objects, roots, links, bindings\nMemory/ISF: memory, structure, bytes\nProvenance: sessions, indicators, activities, timeline"
)]
pub struct ShowCmd {
    #[arg(
        long = "out",
        short = 'o',
        global = true,
        help = "Result directory or analysis.db path (or run `kkrow use <DIR>`)"
    )]
    pub out: Option<PathBuf>,

    #[arg(
        long = "limit",
        global = true,
        help = "Maximum rows per page (default: 20 in text, 50 in JSON)"
    )]
    pub limit: Option<std::num::NonZeroUsize>,

    #[arg(
        long = "offset",
        global = true,
        default_value_t = 0,
        help = "Row offset for pagination"
    )]
    pub offset: usize,

    #[arg(
        long = "all",
        global = true,
        help = "Return all matching rows without pagination limit"
    )]
    pub all: bool,

    #[arg(long = "node", global = true, help = "Filter by node_id or node_name")]
    pub node: Option<String>,

    #[arg(
        long = "pod",
        global = true,
        help = "Filter by pod UID, name, namespace, or namespace/name"
    )]
    pub pod: Option<String>,

    #[arg(long = "pid", global = true, help = "Filter by host PID")]
    pub pid: Option<i64>,

    #[arg(
        long = "target-id",
        global = true,
        help = "Filter by exact ELF Core target_id"
    )]
    pub target_id: Option<String>,

    #[arg(
        long = "detail",
        global = true,
        help = "Include stored detail fields where available"
    )]
    pub detail: bool,

    #[command(subcommand)]
    pub view: Option<ShowView>,
}

#[derive(Args, Default)]
pub struct PodSelection {
    /// Only show rows attributed to pods with collected PodDump cores
    #[arg(long)]
    target_only: bool,
    /// Exclude a Kubernetes namespace (repeatable)
    #[arg(long, value_name = "NS")]
    exclude_namespace: Vec<String>,
}

#[derive(Subcommand)]
pub enum ShowView {
    /// Self-describe all show commands, accepted filters, schemas, and 51/51 DB table coverage
    Capabilities,

    /// Run overview, node summary, table counts, coverage and diagnostic totals
    Summary,

    /// Per-node capture metadata, KASLR/CR3 anchors, and counts
    Nodes,

    /// Captured LiME, ELF Core, manifest, and ISF inputs
    Inputs {
        #[arg(long, help = "Filter by input_kind (e.g. lime, elf_core, isf)")]
        kind: Option<String>,
        #[arg(long, help = "Filter by capture_status")]
        status: Option<String>,
    },

    /// Per-subsystem extraction counts, caps, and omission records
    Coverage {
        #[arg(long, help = "Filter by subsystem name substring")]
        subsystem: Option<String>,
        #[arg(long = "capped-only", help = "Only show capped subsystems")]
        capped_only: bool,
    },

    /// Analysis warnings, errors, and stage diagnostics
    Diagnostics {
        #[arg(long, help = "Filter by severity (info, warning, error)")]
        severity: Option<String>,
        #[arg(long, help = "Filter by pipeline stage substring")]
        stage: Option<String>,
        #[arg(long, help = "Filter by diagnostic code substring")]
        code: Option<String>,
    },

    /// Reconstructed Kubernetes pod inventory
    Pods {
        #[arg(long, help = "Filter by Kubernetes namespace")]
        namespace: Option<String>,
        #[arg(long, help = "Filter by pod state")]
        state: Option<String>,
        #[arg(
            long,
            help = "Group Pod observations by Kubernetes namespace (pod_namespaces/v1 JSON)"
        )]
        group_by_namespace: bool,
    },

    /// Single-pod forensic dossier combining processes, sockets, sessions, secrets, drift, peers, and activities
    Pod {
        /// Pod UID, name, or namespace/name
        selector: String,
    },

    /// Inspect one process by process key or host PID
    Process { id: String },

    /// Live, exited-SLAB, core-only, and census-only processes (or --candidates for attribution candidates)
    Processes {
        #[command(flatten)]
        selection: PodSelection,
        #[arg(
            long,
            help = "Filter by lifecycle (live, exited_slab, core_only, census_only)"
        )]
        lifecycle: Option<String>,
        #[arg(long, help = "Filter by parent PID")]
        ppid: Option<i64>,
        #[arg(long, help = "Filter by comm substring")]
        comm: Option<String>,
        #[arg(
            long,
            help = "Filter by runtime_family substring (e.g. go, rust, native)"
        )]
        runtime: Option<String>,
        #[arg(
            long,
            value_name = "LAYER",
            conflicts_with = "candidates",
            help = "Filter by container executable layer (overlay_lower, overlay_upper, tmpfs, memfd, volume, unlinked, unknown)"
        )]
        exec_layer: Option<String>,
        #[arg(
            long = "unlinked-only",
            help = "Only show processes with unlinked executables"
        )]
        unlinked_only: bool,
        #[arg(
            long = "cred-differs",
            help = "Only show processes where cred != real_cred"
        )]
        cred_differs: bool,
        #[arg(long, help = "Query process_candidates table instead of processes")]
        candidates: bool,
    },

    /// Kernel threads, active syscalls, registers, and stack frames
    Threads {
        #[arg(long, help = "Filter by exact process_key")]
        process: Option<String>,
        #[arg(long, help = "Filter by syscall_name substring")]
        syscall: Option<String>,
        #[arg(long = "on-cpu-only", help = "Only show threads currently on CPU")]
        on_cpu_only: bool,
    },

    /// Process virtual memory areas (VMAs)
    Vmas {
        #[arg(long, help = "Filter by exact process_key")]
        process: Option<String>,
        #[arg(long = "exec-only", help = "Only show executable VMAs")]
        exec_only: bool,
        #[arg(long = "writable-only", help = "Only show writable VMAs")]
        writable_only: bool,
        #[arg(long = "anon-only", help = "Only show anonymous VMAs")]
        anon_only: bool,
        #[arg(long = "unlinked-only", help = "Only show unlinked file-backed VMAs")]
        unlinked_only: bool,
        #[arg(long, help = "Filter by backing path substring")]
        path: Option<String>,
    },

    /// Executable code-page anomalies (dirty private code, anonymous exec, hooks)
    Anomalies {
        #[arg(long, help = "Filter by exact process_key")]
        process: Option<String>,
        #[arg(long, help = "Filter by anomaly_kind substring")]
        kind: Option<String>,
    },

    /// Linux namespaces (net, mnt, pid, ipc, uts, user, cgroup)
    Namespaces {
        #[arg(
            long,
            help = "Filter by ns_kind (net, mnt, pid, ipc, uts, user, cgroup)"
        )]
        kind: Option<String>,
        #[arg(long = "host-only", help = "Only show host init namespaces")]
        host_only: bool,
        #[arg(long, help = "Filter by exact namespace inode number")]
        inum: Option<i64>,
    },

    /// Per-process open file descriptors
    #[command(name = "open-files", alias = "fds")]
    OpenFiles {
        #[arg(long, help = "Filter by exact process_key")]
        process: Option<String>,
        #[arg(long, help = "Filter by FD kind (file, socket, pipe, memfd, etc.)")]
        kind: Option<String>,
        #[arg(long, help = "Filter by path substring")]
        path: Option<String>,
        #[arg(long = "unlinked-only", help = "Only show unlinked open files")]
        unlinked_only: bool,
    },

    /// Page-cache files, physical page extents, and standalone file export
    Files {
        #[command(flatten)]
        selection: PodSelection,
        #[arg(long = "file-id", help = "Select exact file_id")]
        file_id: Option<String>,
        #[arg(long, help = "Filter by path substring")]
        path: Option<String>,
        #[arg(long = "fs-type", help = "Filter by filesystem type")]
        fs_type: Option<String>,
        #[arg(long = "unlinked-only", help = "Only show unlinked files")]
        unlinked_only: bool,
        #[arg(long = "cached-only", help = "Only show files with cached page bytes")]
        cached_only: bool,
        #[arg(long, help = "Include or query file_extents physical offsets")]
        extents: bool,
        #[arg(
            long = "save-to",
            help = "Extract a file from analysis.db into this directory using --file-id or a unique exact --path"
        )]
        save_to: Option<PathBuf>,
        #[arg(long = "max-bytes", help = "Maximum byte limit when using --save-to")]
        max_bytes: Option<u64>,
    },

    /// Kernel pipe ring buffers (unread and residual contents)
    Pipes {
        #[arg(
            long = "non-empty",
            help = "Only show pipes with unread or residual bytes"
        )]
        non_empty: bool,
    },

    /// Kernel sockets, socket owners, TIME_WAIT remnants, kTLS state, and BPF filters
    Sockets {
        #[arg(long, help = "Filter by protocol substring (tcp, udp, unix, etc.)")]
        protocol: Option<String>,
        #[arg(long, help = "Filter by socket state substring")]
        state: Option<String>,
        #[arg(long, help = "Filter by source or destination IP substring")]
        ip: Option<String>,
        #[arg(long, help = "Filter by source or destination port")]
        port: Option<i64>,
        #[arg(long = "timewait-only", help = "Only show TIME_WAIT sockets")]
        timewait_only: bool,
        #[arg(long = "ktls-only", help = "Only show sockets with kTLS enabled")]
        ktls_only: bool,
        #[arg(long, help = "Query socket_filters (BPF programs) directly")]
        filters: bool,
    },

    /// Netfilter conntrack tuples and NAT translations
    Conntrack {
        #[arg(long, help = "Filter by protocol")]
        protocol: Option<String>,
        #[arg(long, help = "Filter by IP substring")]
        ip: Option<String>,
        #[arg(long, help = "Filter by port")]
        port: Option<i64>,
        #[arg(long = "translated-only", help = "Only show NAT-translated entries")]
        translated_only: bool,
        /// Filter by the address scope of the original destination
        #[arg(long, value_parser = ["public", "private", "link_local", "loopback", "other"], ignore_case = true)]
        destination_scope: Option<String>,
        /// Match the original destination IP literally (exact match by default)
        #[arg(long)]
        destination_ip: Option<String>,
        /// Select how to match --destination-ip
        #[arg(long, requires = "destination_ip", value_parser = ["prefix", "contains", "eq"])]
        destination_match: Option<String>,
        /// With JSON, include exact counts for up to 100 original destinations
        #[arg(long)]
        destination_counts: bool,
    },

    /// Kernel ARP/NDP neighbor cache entries
    Neighbors {
        #[arg(long, help = "Filter by IP substring")]
        ip: Option<String>,
        #[arg(long, help = "Filter by MAC substring")]
        mac: Option<String>,
        #[arg(long, help = "Filter by network device substring")]
        dev: Option<String>,
        #[arg(long, help = "Filter by neighbor state substring")]
        state: Option<String>,
    },

    /// In-flight and residual raw data buffers (sk_buff, pipes, syscall/tty/stdio/control-socket)
    Buffers {
        #[arg(
            long,
            help = "Filter by buffer_kind (socket_skb, pipe_unread, pipe_residual, syscall_buf, tty_buf, stdio_buf, control_socket)"
        )]
        kind: Option<String>,
        #[arg(long, help = "Filter by direction")]
        direction: Option<String>,
        #[arg(
            long,
            help = "Filter by temporal_state (in_progress, retained, residual)"
        )]
        state: Option<String>,
        #[arg(long, help = "Search preview_text and parsed_json")]
        search: Option<String>,
    },

    /// Pre-classified host namespace sharing, host mounts, and host control-socket accesses
    #[command(name = "host-accesses")]
    HostAccesses {
        #[arg(long, help = "Filter by access_kind substring")]
        kind: Option<String>,
        #[arg(long, help = "Filter by severity")]
        severity: Option<String>,
    },

    /// Kernel ring-buffer (dmesg/printk) log messages
    #[command(alias = "printk")]
    Log {
        #[arg(long, help = "Filter by log level")]
        level: Option<i64>,
        #[arg(long = "since-seq", help = "Only show records with seq >= N")]
        since_seq: Option<i64>,
        #[arg(long, help = "Search log message substring")]
        search: Option<String>,
    },

    /// Physical-memory carved artifacts
    Carved {
        #[arg(long, help = "Filter by artifact_kind substring")]
        kind: Option<String>,
        #[arg(long, help = "Search preview_text and detail_json")]
        search: Option<String>,
    },

    /// Directly inspect reconstructed functions, disassembly, pseudocode, rust-like view, CFG, and call edges
    Code {
        /// Optional unit_id, function name, or hex address for direct single-function inspection
        selector: Option<String>,
        #[arg(long, help = "Select exact code unit by unit_id, name, or hex address")]
        unit: Option<String>,
        #[arg(long, help = "Filter function list by name substring")]
        name: Option<String>,
        #[arg(long, help = "Filter function list by module_path substring")]
        module: Option<String>,
        #[arg(long, help = "Filter by code unit kind")]
        kind: Option<String>,
        #[arg(long, help = "Filter by dialect (go, rust, native, etc.)")]
        dialect: Option<String>,
        #[arg(long, help = "Filter by reconstruction status")]
        status: Option<String>,
        #[arg(
            long,
            help = "Filter by hexadecimal address contained in [start_addr, end_addr]"
        )]
        addr: Option<String>,
        #[arg(long, help = "Query code_edges table directly")]
        edges: bool,
        #[arg(long, help = "Filter code_edges by caller unit_id or name substring")]
        caller: Option<String>,
        #[arg(long, help = "Filter code_edges by callee unit_id or name substring")]
        callee: Option<String>,
        #[arg(long = "edge-kind", help = "Filter code_edges by edge_kind")]
        edge_kind: Option<String>,
        #[arg(
            long,
            default_value = "all",
            value_parser = ["all", "summary", "disasm", "pseudocode", "rust-like", "cfg", "calls", "literals"],
            help = "Section(s) to render when inspecting one code unit"
        )]
        view: String,
    },

    /// Traverse function call graph (callers/callees) and inspect per-function CFG/arguments
    Flow {
        /// Function unit_id, name, or hex address (omit to list functions with edge counts)
        function: Option<String>,
        #[arg(
            long,
            default_value = "callees",
            value_parser = ["callees", "callers", "both"],
            help = "Call graph traversal direction"
        )]
        direction: String,
        #[arg(
            long,
            default_value_t = 2,
            value_parser = clap::value_parser!(u8).range(1..=6),
            help = "Traversal depth (1..=6)"
        )]
        depth: u8,
    },

    /// Recovered Go goroutines, wait reasons, and stack frames
    Goroutines {
        #[arg(long, help = "Filter by status_label substring")]
        status: Option<String>,
        #[arg(long, help = "Filter by waitreason substring")]
        waitreason: Option<String>,
        #[arg(long, help = "Filter by top function or stack frame substring")]
        func: Option<String>,
        #[arg(long, help = "List individual stack frames in text output")]
        frames: bool,
    },

    /// Typed runtime heap/stack objects
    Objects {
        #[arg(long = "type", help = "Filter by type_name substring")]
        type_name: Option<String>,
        #[arg(long, help = "Filter by object_kind")]
        kind: Option<String>,
        #[arg(long, help = "Filter by object category")]
        category: Option<String>,
        #[arg(
            long = "include-boilerplate",
            help = "Include standard-library boilerplate objects"
        )]
        include_boilerplate: bool,
        #[arg(long, help = "Search type_name, summary_text, and fields_json")]
        search: Option<String>,
    },

    /// Runtime GC/stack/global roots pointing into typed runtime objects
    Roots {
        #[arg(long, help = "Filter by root kind")]
        kind: Option<String>,
        #[arg(long, help = "Filter by exact target_object_id")]
        object: Option<String>,
        #[arg(long, help = "Filter by func_name substring")]
        func: Option<String>,
    },

    /// Directed runtime object reference graph edges
    Links {
        #[arg(long, help = "Filter by exact source_id")]
        source: Option<String>,
        #[arg(long, help = "Filter by exact dst_id")]
        dst: Option<String>,
        #[arg(long, help = "Filter by relationship kind")]
        relationship: Option<String>,
        #[arg(long, help = "Filter by member_name substring")]
        member: Option<String>,
    },

    /// Kernel-resource bindings for runtime objects and process file descriptors
    Bindings {
        #[arg(
            long,
            help = "Match process name, executable basename or argv[0] basename"
        )]
        comm: Option<String>,
        #[arg(long, help = "Filter by runtime_family")]
        runtime: Option<String>,
        #[arg(long = "resource-kind", help = "Filter by resource_kind")]
        resource_kind: Option<String>,
        #[arg(
            long,
            help = "Require a recorded runtime object on the same node and target"
        )]
        object_backed: bool,
        #[arg(long, help = "Filter by exact object_id")]
        object: Option<String>,
    },

    /// Raw memory inventory (regions, gaps, extents, ELF notes, ELF threads, ELF file mappings)
    Memory {
        #[arg(
            long,
            default_value = "regions",
            value_parser = ["regions", "gaps", "extents", "notes", "threads", "mappings"],
            help = "Memory inventory table to query"
        )]
        kind: String,
        #[arg(long, help = "Filter by exact input_id")]
        input: Option<String>,
        #[arg(long, help = "Filter by status")]
        status: Option<String>,
        #[arg(long, help = "Filter by path substring (regions/mappings)")]
        path: Option<String>,
    },

    /// Kernel ISF type layouts, stored kernel structures (with pre-decoded fields), and field reads
    Structure {
        /// Optional type_name for direct structure lookup
        type_name: Option<String>,
        /// Optional hex address for direct single-structure detail
        address: Option<String>,
        #[arg(long, help = "List kernel_type_layouts")]
        layouts: bool,
        #[arg(long = "type", help = "Filter by kernel type_name")]
        type_filter: Option<String>,
        #[arg(long, help = "Filter by exact hex structure address")]
        addr: Option<String>,
        #[arg(long = "owner-kind", help = "Filter structures by owner_kind")]
        owner_kind: Option<String>,
        #[arg(long = "owner-key", help = "Filter structures by owner_key substring")]
        owner_key: Option<String>,
        #[arg(long, help = "Filter field name substring")]
        field: Option<String>,
        #[arg(long, help = "Query kernel_field_reads table directly")]
        fields: bool,
    },

    /// Recovered unmasked credentials, Kubernetes JWTs, holder mismatches, and sightings
    Secrets {
        #[arg(long, help = "Filter by secret_kind substring")]
        kind: Option<String>,
        #[arg(
            long = "mismatch-only",
            help = "Only show tokens with holder_mismatch=1"
        )]
        mismatch_only: bool,
        #[arg(long = "cross-pod", help = "Only show secrets spread across pods")]
        cross_pod: bool,
        #[arg(long = "cross-node", help = "Only show secrets spread across nodes")]
        cross_node: bool,
        #[arg(
            long,
            help = "Query secret_sightings directly (or nest sightings in secrets)"
        )]
        sightings: bool,
    },

    /// Recovered application-layer sessions (HTTP, gRPC, TLS/kTLS, CRI, DB, SSH, AEAD-decrypted)
    Sessions {
        #[arg(long, help = "Filter by protocol substring")]
        protocol: Option<String>,
        #[arg(long = "source-kind", help = "Filter by source_kind substring")]
        source_kind: Option<String>,
        #[arg(long, help = "Filter by direction")]
        direction: Option<String>,
        #[arg(
            long,
            help = "Filter by temporal_state (in_progress, retained, residual)"
        )]
        state: Option<String>,
        #[arg(long = "decrypted-only", help = "Only show AEAD-decrypted sessions")]
        decrypted_only: bool,
        #[arg(
            long,
            help = "Search preview, URI, host header, remote endpoint, and SNI"
        )]
        search: Option<String>,
    },

    /// 4-tier intra-node and cross-node peer communication relations
    Between {
        #[arg(long, help = "Filter by peer pod name, endpoint, or VIP substring")]
        peer: Option<String>,
        #[arg(long, help = "Filter by correlation tier")]
        tier: Option<String>,
        #[arg(long, help = "Filter by relation_kind substring")]
        kind: Option<String>,
        #[arg(long = "cross-node-only", help = "Only show cross-node relations")]
        cross_node_only: bool,
    },

    /// Container filesystem drift, memfd/unlinked executables, and AEAD-decrypted files
    Drift {
        #[arg(long, help = "Filter by drift_kind substring")]
        kind: Option<String>,
        #[arg(long = "unlinked-only", help = "Only show unlinked drift files")]
        unlinked_only: bool,
        #[arg(long = "decrypted-only", help = "Only show AEAD-decrypted drift files")]
        decrypted_only: bool,
        #[arg(long, help = "Filter by path substring")]
        path: Option<String>,
    },

    /// Precomputed baseline-vs-candidate replica differences
    Diff {
        #[arg(long, help = "Filter by workload_stem substring")]
        stem: Option<String>,
        #[arg(
            long,
            help = "Filter by diff_category (process, drift, network, runtime_object, goroutine, secret)"
        )]
        category: Option<String>,
        #[arg(long, help = "Filter by severity")]
        severity: Option<String>,
    },

    /// Observed indicators, their sources, and saved VirusTotal reputation
    Indicators {
        #[arg(
            long,
            help = "Filter by kind (ip, domain, url, sha256). IP and domain include matching public URL hosts"
        )]
        kind: Option<String>,
        /// Filter by indicator value (substring by default)
        #[arg(long)]
        value: Option<String>,
        /// Match the indicator value literally using a prefix, substring, or equality
        #[arg(long, requires = "value", value_parser = ["prefix", "contains", "eq"])]
        value_match: Option<String>,
        /// Filter by IP address scope
        #[arg(long, value_parser = ["public", "private", "link_local", "loopback", "other"], ignore_case = true)]
        scope: Option<String>,
        /// Group matching observations by indicator kind and value
        #[arg(long)]
        distinct: bool,
        /// Only show indicators with saved reputation, highest malicious and suspicious counts first
        #[arg(long)]
        with_reputation: bool,
    },

    /// Materialized KAIROS 9-verb Subject -> Verb(+Data) -> Object provenance records
    Activities {
        #[command(flatten)]
        selection: PodSelection,
        #[arg(
            long,
            help = "Filter by KAIROS verb (start, close, clone, open, exec, read, write, send, receive)"
        )]
        verb: Option<String>,
        #[arg(long, help = "Filter by subject_id or subject_label substring")]
        subject: Option<String>,
        #[arg(long, help = "Filter by object_id or object_label substring")]
        object: Option<String>,
        #[arg(
            long = "subject-kind",
            help = "Filter by subject_kind (process, unknown)"
        )]
        subject_kind: Option<String>,
        #[arg(long = "object-kind", help = "Filter by object_kind")]
        object_kind: Option<String>,
        #[arg(
            long,
            help = "Filter by temporal_state (in_progress, retained, residual)"
        )]
        state: Option<String>,
        #[arg(long, help = "Filter by certainty (observed, derived)")]
        certainty: Option<String>,
        #[arg(
            long = "with-data-only",
            help = "Only show activities carrying recovered data"
        )]
        with_data_only: bool,
        #[arg(long, help = "Attach backing activity_evidence rows")]
        evidence: bool,
    },

    /// Chronologically ordered timeline across Residual -> Retained -> In progress states
    Timeline {
        #[command(flatten)]
        selection: PodSelection,
        #[arg(
            long,
            help = "Filter by temporal_state (in_progress, retained, residual)"
        )]
        state: Option<String>,
        #[arg(long = "include-log", help = "Include kernel_log entries in timeline")]
        include_log: bool,
    },

    /// Universal cross-table search returning entity links and follow-up commands
    Find {
        /// Keyword, IP, path, symbol name, ID, or hex address
        query: String,
    },

    /// Unified entity inspector linking any entity to its activities, content blobs, and reconstructed code
    Entity {
        /// Entity kind (process, pod, file, socket, pipe, buffer, session, secret, drift, code_unit, goroutine, object, activity, structure, indicator, anomaly, carved, host_access, peer_relation)
        kind: String,
        /// Entity identifier (goroutine: <target>:<goid>@<g_addr> when ambiguous)
        id: String,
    },

    /// Read raw bytes from content_blobs (by --sha256 or --input + --addr) without original dump files
    Bytes {
        #[arg(long, help = "SHA-256 hex digest or unique prefix (>= 8 hex chars)")]
        sha256: Option<String>,
        #[arg(long, help = "Input ID when reading by memory address")]
        input: Option<String>,
        #[arg(long, help = "Hex virtual or physical address (requires --input)")]
        addr: Option<String>,
        #[arg(
            long = "byte-offset",
            default_value_t = 0,
            help = "Byte offset within blob"
        )]
        byte_offset: usize,
        #[arg(
            long,
            default_value_t = 4096,
            help = "Maximum bytes to return (0 = entire blob)"
        )]
        length: usize,
        #[arg(
            long,
            default_value = "utf8",
            value_parser = ["hex", "utf8", "base64", "raw"],
            help = "Byte output format"
        )]
        format: String,
        #[arg(long, help = "List stored content_blobs metadata")]
        list: bool,
    },
}

fn validate_global_filters(cmd: &ShowCmd, cmd_name: &str, allowed: &[&str]) -> Result<()> {
    let checks = [
        ("--node", cmd.node.is_some()),
        ("--pod", cmd.pod.is_some()),
        ("--pid", cmd.pid.is_some()),
        ("--target-id", cmd.target_id.is_some()),
    ];
    for (flag, present) in checks {
        if present && !allowed.contains(&flag) {
            return Err(StructuredCliError::unsupported_filter(
                cmd_name, flag, allowed,
            ));
        }
    }
    Ok(())
}

fn pod_selection(cmd: &ShowCmd) -> Option<&PodSelection> {
    match cmd.view.as_ref()? {
        ShowView::Processes { selection, .. }
        | ShowView::Files { selection, .. }
        | ShowView::Timeline { selection, .. }
        | ShowView::Activities { selection, .. } => Some(selection),
        _ => None,
    }
}

fn build_filter(cmd: &ShowCmd, json_out: bool) -> QueryFilter {
    let default_limit = if json_out { 50 } else { 20 };
    let limit = if cmd.all {
        Some(0)
    } else {
        Some(cmd.limit.map(|n| n.get()).unwrap_or(default_limit))
    };
    let selection = pod_selection(cmd);
    QueryFilter {
        target_only: selection.is_some_and(|p| p.target_only),
        exclude_namespace: selection
            .map(|p| p.exclude_namespace.clone())
            .unwrap_or_default(),
        node: cmd.node.clone(),
        pod: cmd.pod.clone(),
        pid: cmd.pid,
        target_id: cmd.target_id.clone(),
        offset: cmd.offset,
        limit,
    }
}

fn active_filters_json(cmd: &ShowCmd, extra: Value) -> Value {
    let mut map = serde_json::Map::new();
    if let Some(ref v) = cmd.node {
        map.insert("node".into(), json!(v));
    }
    if let Some(ref v) = cmd.pod {
        map.insert("pod".into(), json!(v));
    }
    if let Some(v) = cmd.pid {
        map.insert("pid".into(), json!(v));
    }
    if let Some(ref v) = cmd.target_id {
        map.insert("target_id".into(), json!(v));
    }
    if let Some(selection) = pod_selection(cmd) {
        if selection.target_only {
            map.insert("target_only".into(), json!(true));
        }
        if !selection.exclude_namespace.is_empty() {
            map.insert(
                "exclude_namespace".into(),
                json!(selection.exclude_namespace),
            );
        }
    }
    if let Some(obj) = extra.as_object() {
        for (k, v) in obj {
            if !v.is_null() {
                map.insert(k.clone(), v.clone());
            }
        }
    }
    Value::Object(map)
}

fn literal_value_match(mode: &str) -> ValueMatch {
    match mode {
        "prefix" => ValueMatch::Prefix,
        "contains" => ValueMatch::Contains,
        "eq" => ValueMatch::Eq,
        _ => unreachable!("clap validates the literal value match mode"),
    }
}

pub fn handle_show(cmd: &ShowCmd, json_out: bool, col: Colorizer) -> Result<()> {
    let view = cmd.view.as_ref().unwrap_or(&ShowView::Summary);

    // `show capabilities` works even without selecting an output directory.
    if matches!(view, ShowView::Capabilities) {
        validate_global_filters(cmd, "capabilities", &[])?;
        let cap = build_capabilities_catalog();
        if json_out {
            render::emit_item_json("capabilities/v1", &cap)?;
        } else {
            render::render_capabilities(&cap, col);
        }
        return Ok(());
    }

    let resolved_out = workspace::resolve_output(cmd.out.as_deref())?;
    if !resolved_out.is_file() && !resolved_out.join("analysis.db").exists() {
        return Err(StructuredCliError::catalog_not_found(&resolved_out));
    }
    let reader = AnalysisReader::open(&resolved_out)?;
    let filter = build_filter(cmd, json_out);

    match view {
        ShowView::Capabilities => unreachable!(),
        ShowView::Summary => {
            validate_global_filters(cmd, "summary", &[])?;
            let item = reader.summary()?;
            if json_out && crate::agent_json::enabled() {
                let mut result = serde_json::to_value(&item)?;
                result["counts"]["nodes"] = json!(item.total_nodes);
                result["counts"]["pods"] = json!(item.unique_pods);
                result["counts"]["pod_observations"] = json!(item.pod_observations);
                render::emit_item_json("summary/v1", &result)?;
            } else if json_out {
                render::emit_item_json("summary/v1", &item)?;
            } else {
                render::render_summary(&item, col);
                let capped = reader.coverage(&QueryFilter::default(), Some("kernel_fds"), true)?;
                if capped.total > 0 {
                    crate::terminal::line(format_args!(
                        "  FD scan incomplete on {} node(s). See 'show coverage --subsystem kernel_fds --capped-only' for affected PIDs and reasons.",
                        capped.total
                    ));
                }
            }
        }
        ShowView::Nodes => {
            validate_global_filters(cmd, "nodes", &["--node"])?;
            let page = reader.nodes(&filter)?;
            if json_out {
                render::emit_list_json("nodes/v1", &page, active_filters_json(cmd, json!({})))?;
            } else {
                render::render_nodes(&page, col);
            }
        }
        ShowView::Inputs { kind, status } => {
            validate_global_filters(cmd, "inputs", &["--node", "--target-id"])?;
            let page = reader.inputs(&filter, kind.as_deref(), status.as_deref())?;
            if json_out {
                render::emit_list_json(
                    "inputs/v1",
                    &page,
                    active_filters_json(cmd, json!({"kind": kind, "status": status})),
                )?;
            } else {
                render::render_inputs(&page, col);
            }
        }
        ShowView::Coverage {
            subsystem,
            capped_only,
        } => {
            validate_global_filters(cmd, "coverage", &["--node"])?;
            let page = reader.coverage(&filter, subsystem.as_deref(), *capped_only)?;
            if json_out {
                render::emit_list_json(
                    "coverage/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"subsystem": subsystem, "capped_only": capped_only}),
                    ),
                )?;
            } else {
                render::render_coverage(&page, col);
            }
        }
        ShowView::Diagnostics {
            severity,
            stage,
            code,
        } => {
            validate_global_filters(cmd, "diagnostics", &["--node", "--target-id"])?;
            let page = reader.diagnostics(
                &filter,
                severity.as_deref(),
                stage.as_deref(),
                code.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "diagnostics/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"severity": severity, "stage": stage, "code": code}),
                    ),
                )?;
            } else {
                render::render_diagnostics(&page, col);
            }
        }
        ShowView::Pods {
            namespace,
            state,
            group_by_namespace,
        } => {
            validate_global_filters(cmd, "pods", &["--node", "--pod"])?;
            if *group_by_namespace {
                let page =
                    reader.pod_namespaces(&filter, namespace.as_deref(), state.as_deref())?;
                if json_out {
                    render::emit_list_json_with_metadata(
                        "pod_namespaces/v1",
                        &page,
                        active_filters_json(cmd, json!({"namespace": namespace, "state": state})),
                        Some(("group_by", json!("namespace"))),
                    )?;
                } else {
                    render::render_pod_namespaces(&page, col);
                }
            } else if json_out && crate::agent_json::enabled() {
                let page = reader.pods(&filter, namespace.as_deref(), state.as_deref())?;
                let names = crate::agent_json::node_names(&reader)?;
                let rows = page
                    .items
                    .iter()
                    .map(|pod| crate::agent_json::pod(pod, &names))
                    .collect::<Result<Vec<_>>>()?;
                render::emit_item_json("pods/v1", &rows)?;
            } else {
                let (page, counts) =
                    reader.pods_with_counts(&filter, namespace.as_deref(), state.as_deref())?;
                if json_out {
                    render::emit_pod_list_json(
                        &page,
                        &counts,
                        active_filters_json(cmd, json!({"namespace": namespace, "state": state})),
                    )?;
                } else {
                    render::render_pods(&page, &counts, col);
                }
            }
        }
        ShowView::Pod { selector } => {
            validate_global_filters(cmd, "pod", &["--node"])?;
            let item = reader.pod_dossier(cmd.node.as_deref(), selector)?;
            if json_out && crate::agent_json::enabled() {
                let names = crate::agent_json::node_names(&reader)?;
                let mut result = serde_json::to_value(&item)?;
                result["pod"] = crate::agent_json::pod(&item.pod, &names)?;
                render::emit_item_json("pod_dossier/v1", &result)?;
            } else if json_out {
                render::emit_item_json("pod_dossier/v1", &item)?;
            } else {
                render::render_pod_dossier(&item, col);
            }
        }
        ShowView::Process { id } => {
            validate_global_filters(cmd, "process", &["--node"])?;
            let process = reader.process(cmd.node.as_deref(), id)?;
            if json_out {
                render::emit_item_json("process/v1", &process)?;
            } else {
                render::render_process(&process, col);
            }
        }
        ShowView::Processes {
            exec_layer,
            lifecycle,
            ppid,
            comm,
            runtime,
            unlinked_only,
            cred_differs,
            candidates,
            ..
        } => {
            validate_global_filters(
                cmd,
                "processes",
                &["--node", "--pod", "--pid", "--target-id"],
            )?;
            if *candidates {
                let page = reader.process_candidates(&filter)?;
                if json_out {
                    render::emit_list_json(
                        "process_candidates/v1",
                        &page,
                        active_filters_json(cmd, json!({"candidates": true})),
                    )?;
                } else {
                    render::render_process_candidates(&page, col);
                }
            } else {
                let page = reader.processes(
                    &filter,
                    lifecycle.as_deref(),
                    *ppid,
                    comm.as_deref(),
                    runtime.as_deref(),
                    exec_layer.as_deref(),
                    *unlinked_only,
                    *cred_differs,
                )?;
                if json_out {
                    render::emit_list_json(
                        "processes/v1",
                        &page,
                        active_filters_json(
                            cmd,
                            json!({
                                "lifecycle": lifecycle,
                                "ppid": ppid,
                                "comm": comm,
                                "runtime": runtime,
                                "exec_layer": exec_layer,
                                "unlinked_only": unlinked_only,
                                "cred_differs": cred_differs,
                            }),
                        ),
                    )?;
                } else {
                    render::render_processes(&page, col);
                }
            }
        }
        ShowView::Threads {
            process,
            syscall,
            on_cpu_only,
        } => {
            validate_global_filters(cmd, "threads", &["--node", "--pod", "--pid"])?;
            let page = reader.threads(
                &filter,
                process.as_deref(),
                syscall.as_deref(),
                *on_cpu_only,
            )?;
            if json_out {
                render::emit_list_json(
                    "threads/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"process": process, "syscall": syscall, "on_cpu_only": on_cpu_only}),
                    ),
                )?;
            } else {
                render::render_threads(&page, col);
            }
        }
        ShowView::Vmas {
            process,
            exec_only,
            writable_only,
            anon_only,
            unlinked_only,
            path,
        } => {
            validate_global_filters(cmd, "vmas", &["--node", "--pod", "--pid"])?;
            let page = reader.vmas(
                &filter,
                process.as_deref(),
                *exec_only,
                *writable_only,
                *anon_only,
                *unlinked_only,
                path.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "vmas/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({
                            "process": process,
                            "exec_only": exec_only,
                            "writable_only": writable_only,
                            "anon_only": anon_only,
                            "unlinked_only": unlinked_only,
                            "path": path,
                        }),
                    ),
                )?;
            } else {
                render::render_vmas(&page, col);
            }
        }
        ShowView::Anomalies { process, kind } => {
            validate_global_filters(cmd, "anomalies", &["--node", "--pod", "--pid"])?;
            let page = reader.code_anomalies(&filter, process.as_deref(), kind.as_deref())?;
            if json_out {
                render::emit_list_json(
                    "code_anomalies/v1",
                    &page,
                    active_filters_json(cmd, json!({"process": process, "kind": kind})),
                )?;
            } else {
                render::render_anomalies(&page, col);
            }
        }
        ShowView::Namespaces {
            kind,
            host_only,
            inum,
        } => {
            validate_global_filters(cmd, "namespaces", &["--node"])?;
            let page = reader.namespaces(&filter, kind.as_deref(), *host_only, *inum)?;
            if json_out {
                render::emit_list_json(
                    "namespaces/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"kind": kind, "host_only": host_only, "inum": inum}),
                    ),
                )?;
            } else {
                render::render_namespaces(&page, col);
            }
        }
        ShowView::OpenFiles {
            process,
            kind,
            path,
            unlinked_only,
        } => {
            validate_global_filters(cmd, "open-files", &["--node", "--pod", "--pid"])?;
            let page = reader.open_files(
                &filter,
                process.as_deref(),
                kind.as_deref(),
                path.as_deref(),
                *unlinked_only,
            )?;
            if json_out {
                render::emit_list_json(
                    "open_files/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"process": process, "kind": kind, "path": path, "unlinked_only": unlinked_only}),
                    ),
                )?;
            } else {
                render::render_open_files(&page, col);
            }
        }
        ShowView::Files {
            file_id,
            path,
            fs_type,
            unlinked_only,
            cached_only,
            extents,
            save_to,
            max_bytes,
            ..
        } => {
            validate_global_filters(cmd, "files", &["--node"])?;
            if let Some(dest) = save_to {
                if file_id.is_none() && path.is_none() {
                    return Err(StructuredCliError::invalid_argument(
                        "--save-to requires --file-id or a unique exact --path",
                        Some("List files first with `kkrow show files --json` to obtain file_id or path.".into()),
                    ));
                }
                let res = reader.export_filtered_file(
                    &filter,
                    file_id.as_deref(),
                    path.as_deref(),
                    dest,
                    *max_bytes,
                )?;
                if json_out {
                    render::emit_item_json("saved_file/v1", &res)?;
                } else {
                    render::render_save_file(&res, col);
                }
            } else if *extents
                && path.is_none()
                && fs_type.is_none()
                && !*unlinked_only
                && !*cached_only
            {
                let page = reader.file_extents(&filter, file_id.as_deref())?;
                if json_out {
                    render::emit_list_json(
                        "file_extents/v1",
                        &page,
                        active_filters_json(cmd, json!({"file_id": file_id, "extents": true})),
                    )?;
                } else {
                    render::render_file_extents(&page, col);
                }
            } else {
                let page = reader.files(
                    &filter,
                    file_id.as_deref(),
                    path.as_deref(),
                    fs_type.as_deref(),
                    *unlinked_only,
                    *cached_only,
                    *extents || cmd.detail || file_id.is_some(),
                )?;
                if json_out {
                    render::emit_list_json(
                        "files/v1",
                        &page,
                        active_filters_json(
                            cmd,
                            json!({
                                "file_id": file_id,
                                "path": path,
                                "fs_type": fs_type,
                                "unlinked_only": unlinked_only,
                                "cached_only": cached_only,
                                "extents": extents,
                            }),
                        ),
                    )?;
                } else {
                    render::render_files(&page, col);
                }
            }
        }
        ShowView::Pipes { non_empty } => {
            validate_global_filters(cmd, "pipes", &["--node"])?;
            let page = reader.pipes(&filter, *non_empty)?;
            if json_out {
                render::emit_list_json(
                    "pipes/v1",
                    &page,
                    active_filters_json(cmd, json!({"non_empty": non_empty})),
                )?;
            } else {
                render::render_pipes(&page, col);
            }
        }
        ShowView::Sockets {
            protocol,
            state,
            ip,
            port,
            timewait_only,
            ktls_only,
            filters,
        } => {
            validate_global_filters(cmd, "sockets", &["--node", "--pod", "--pid"])?;
            if *filters
                && protocol.is_none()
                && state.is_none()
                && ip.is_none()
                && port.is_none()
                && !*timewait_only
                && !*ktls_only
            {
                let page = reader.socket_filters(&filter)?;
                if json_out {
                    render::emit_list_json(
                        "socket_filters/v1",
                        &page,
                        active_filters_json(cmd, json!({"filters": true})),
                    )?;
                } else {
                    render::render_socket_filters(&page, col);
                }
            } else {
                let page = reader.sockets(
                    &filter,
                    protocol.as_deref(),
                    state.as_deref(),
                    ip.as_deref(),
                    *port,
                    *timewait_only,
                    *ktls_only,
                    *filters || cmd.detail,
                )?;
                if json_out {
                    render::emit_list_json(
                        "sockets/v1",
                        &page,
                        active_filters_json(
                            cmd,
                            json!({
                                "protocol": protocol,
                                "state": state,
                                "ip": ip,
                                "port": port,
                                "timewait_only": timewait_only,
                                "ktls_only": ktls_only,
                                "filters": filters,
                            }),
                        ),
                    )?;
                } else {
                    render::render_sockets(&page, col);
                }
            }
        }
        ShowView::Conntrack {
            protocol,
            ip,
            port,
            translated_only,
            destination_scope,
            destination_ip,
            destination_match,
            destination_counts,
        } => {
            validate_global_filters(cmd, "conntrack", &["--node"])?;
            anyhow::ensure!(
                json_out || !*destination_counts,
                "--destination-counts requires --json"
            );
            let mode = destination_ip
                .as_ref()
                .map(|_| destination_match.as_deref().unwrap_or("eq"));
            let (page, counts) = reader.filtered_conntrack(
                &filter,
                ConntrackFilter {
                    protocol: protocol.as_deref(),
                    ip: ip.as_deref(),
                    port: *port,
                    translated_only: *translated_only,
                    destination_scope: destination_scope.as_deref(),
                    destination: destination_ip.as_deref().zip(mode.map(literal_value_match)),
                },
                *destination_counts,
            )?;
            if json_out {
                let metadata = counts
                    .map(|counts| {
                        serde_json::to_value(counts).map(|value| ("destination_counts", value))
                    })
                    .transpose()?;
                render::emit_list_json_with_metadata(
                    "conntrack/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({
                            "protocol": protocol,
                            "ip": ip,
                            "port": port,
                            "translated_only": translated_only,
                            "destination_scope": destination_scope.as_ref().map(|scope| scope.to_ascii_lowercase()),
                            "destination_ip": destination_ip,
                            "destination_match": mode,
                            "destination_counts": destination_counts.then_some(true),
                        }),
                    ),
                    metadata,
                )?;
            } else {
                render::render_conntrack(&page, col);
            }
        }
        ShowView::Neighbors {
            ip,
            mac,
            dev,
            state,
        } => {
            validate_global_filters(cmd, "neighbors", &["--node"])?;
            let page = reader.neighbors(
                &filter,
                ip.as_deref(),
                mac.as_deref(),
                dev.as_deref(),
                state.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "neighbors/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"ip": ip, "mac": mac, "dev": dev, "state": state}),
                    ),
                )?;
            } else {
                render::render_neighbors(&page, col);
            }
        }
        ShowView::Buffers {
            kind,
            direction,
            state,
            search,
        } => {
            validate_global_filters(cmd, "buffers", &["--node", "--pod", "--pid"])?;
            let page = reader.data_buffers(
                &filter,
                kind.as_deref(),
                direction.as_deref(),
                state.as_deref(),
                search.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "data_buffers/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"kind": kind, "direction": direction, "state": state, "search": search}),
                    ),
                )?;
            } else {
                render::render_buffers(&page, col);
            }
        }
        ShowView::HostAccesses { kind, severity } => {
            validate_global_filters(cmd, "host-accesses", &["--node", "--pod", "--pid"])?;
            let page = reader.host_accesses(&filter, kind.as_deref(), severity.as_deref())?;
            if json_out {
                render::emit_list_json(
                    "host_accesses/v1",
                    &page,
                    active_filters_json(cmd, json!({"kind": kind, "severity": severity})),
                )?;
            } else {
                render::render_host_accesses(&page, col);
            }
        }
        ShowView::Log {
            level,
            since_seq,
            search,
        } => {
            validate_global_filters(cmd, "log", &["--node"])?;
            let page = reader.kernel_log(&filter, *level, *since_seq, search.as_deref())?;
            if json_out {
                render::emit_list_json(
                    "kernel_log/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"level": level, "since_seq": since_seq, "search": search}),
                    ),
                )?;
            } else {
                render::render_kernel_log(&page, col);
            }
        }
        ShowView::Carved { kind, search } => {
            validate_global_filters(cmd, "carved", &["--node", "--pod"])?;
            let page = reader.carved_artifacts(&filter, kind.as_deref(), search.as_deref())?;
            if json_out {
                render::emit_list_json(
                    "carved_artifacts/v1",
                    &page,
                    active_filters_json(cmd, json!({"kind": kind, "search": search})),
                )?;
            } else {
                render::render_carved(&page, col);
            }
        }
        ShowView::Code {
            selector,
            unit,
            name,
            module,
            kind,
            dialect,
            status,
            addr,
            edges,
            caller,
            callee,
            edge_kind,
            view: view_mode,
        } => {
            validate_global_filters(cmd, "code", &["--node", "--pod", "--pid", "--target-id"])?;
            if *edges || caller.is_some() || callee.is_some() || edge_kind.is_some() {
                let page = reader.code_edges(
                    &filter,
                    caller.as_deref(),
                    callee.as_deref(),
                    edge_kind.as_deref(),
                )?;
                if json_out {
                    render::emit_list_json(
                        "code_edges/v1",
                        &page,
                        active_filters_json(
                            cmd,
                            json!({"edges": true, "caller": caller, "callee": callee, "edge_kind": edge_kind}),
                        ),
                    )?;
                } else {
                    render::render_code_edges(&page, col);
                }
            } else if let Some(sel) = unit.as_deref().or(selector.as_deref()) {
                let item = reader.code_unit_detail(&filter, sel)?;
                if json_out {
                    render::emit_item_json("code_unit_detail/v1", &item)?;
                } else {
                    render::render_code_detail(&item, view_mode, col);
                }
            } else {
                let page = reader.code_units(
                    &filter,
                    module.as_deref(),
                    name.as_deref(),
                    kind.as_deref(),
                    dialect.as_deref(),
                    status.as_deref(),
                    addr.as_deref(),
                )?;
                if json_out {
                    render::emit_list_json(
                        "code_units/v1",
                        &page,
                        active_filters_json(
                            cmd,
                            json!({
                                "name": name,
                                "module": module,
                                "kind": kind,
                                "dialect": dialect,
                                "status": status,
                                "addr": addr,
                            }),
                        ),
                    )?;
                } else {
                    render::render_code_units(&page, col);
                }
            }
        }
        ShowView::Flow {
            function,
            direction,
            depth,
        } => {
            validate_global_filters(cmd, "flow", &["--node", "--pod", "--pid", "--target-id"])?;
            if let Some(sel) = function.as_deref() {
                let item = reader.call_flow(&filter, sel, direction, usize::from(*depth), true)?;
                if json_out {
                    render::emit_item_json("call_flow/v1", &item)?;
                } else {
                    render::render_call_flow(&item, col);
                }
            } else {
                let page = reader.code_units(&filter, None, None, None, None, None, None)?;
                if json_out {
                    render::emit_list_json(
                        "code_units/v1",
                        &page,
                        active_filters_json(cmd, json!({})),
                    )?;
                } else {
                    render::render_code_units(&page, col);
                }
            }
        }
        ShowView::Goroutines {
            status,
            waitreason,
            func,
            frames,
        } => {
            validate_global_filters(
                cmd,
                "goroutines",
                &["--node", "--pod", "--pid", "--target-id"],
            )?;
            let page = reader.goroutines(
                &filter,
                status.as_deref(),
                waitreason.as_deref(),
                func.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "goroutines/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"status": status, "waitreason": waitreason, "func": func}),
                    ),
                )?;
            } else {
                render::render_goroutines(&page, col, *frames);
            }
        }
        ShowView::Objects {
            type_name,
            kind,
            category,
            include_boilerplate,
            search,
        } => {
            validate_global_filters(cmd, "objects", &["--node", "--pod", "--pid", "--target-id"])?;
            let page = reader.runtime_objects(
                &filter,
                type_name.as_deref(),
                kind.as_deref(),
                category.as_deref(),
                *include_boilerplate,
                search.as_deref(),
                cmd.detail,
            )?;
            if json_out {
                render::emit_list_json(
                    "runtime_objects/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({
                            "type": type_name,
                            "kind": kind,
                            "category": category,
                            "include_boilerplate": include_boilerplate,
                            "search": search,
                            "detail": cmd.detail,
                        }),
                    ),
                )?;
            } else {
                render::render_objects(&page, col);
            }
        }
        ShowView::Roots { kind, object, func } => {
            validate_global_filters(cmd, "roots", &["--node", "--pod", "--pid", "--target-id"])?;
            let page = reader.runtime_roots(
                &filter,
                kind.as_deref(),
                object.as_deref(),
                func.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "runtime_roots/v1",
                    &page,
                    active_filters_json(cmd, json!({"kind": kind, "object": object, "func": func})),
                )?;
            } else {
                render::render_roots(&page, col);
            }
        }
        ShowView::Links {
            source,
            dst,
            relationship,
            member,
        } => {
            validate_global_filters(cmd, "links", &["--node", "--pod", "--pid", "--target-id"])?;
            let page = reader.runtime_links(
                &filter,
                source.as_deref(),
                dst.as_deref(),
                relationship.as_deref(),
                member.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "runtime_links/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"source": source, "dst": dst, "relationship": relationship, "member": member}),
                    ),
                )?;
            } else {
                render::render_links(&page, col);
            }
        }
        ShowView::Bindings {
            comm,
            runtime,
            resource_kind,
            object_backed,
            object,
        } => {
            validate_global_filters(
                cmd,
                "bindings",
                &["--node", "--pod", "--pid", "--target-id"],
            )?;
            let page = reader.bindings(
                &filter,
                BindingFilter {
                    runtime_family: runtime.as_deref(),
                    resource_kind: resource_kind.as_deref(),
                    object_id: object.as_deref(),
                    object_backed_only: *object_backed,
                    comm: comm.as_deref(),
                },
            )?;
            if json_out {
                render::emit_list_json(
                    "resource_bindings/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"runtime": runtime, "resource_kind": resource_kind, "object": object, "comm": comm, "object_backed": object_backed.then_some(true)}),
                    ),
                )?;
            } else {
                render::render_bindings(&page, col);
            }
        }
        ShowView::Memory {
            kind,
            input,
            status,
            path,
        } => {
            validate_global_filters(cmd, "memory", &["--node", "--target-id"])?;
            let meta = json!({"kind": kind, "input": input, "status": status, "path": path});
            match kind.as_str() {
                "regions" => {
                    let page = reader.memory_regions(
                        &filter,
                        input.as_deref(),
                        status.as_deref(),
                        path.as_deref(),
                    )?;
                    if json_out {
                        render::emit_list_json(
                            "memory_regions/v1",
                            &page,
                            active_filters_json(cmd, meta),
                        )?;
                    } else {
                        render::render_memory_regions(&page, col);
                    }
                }
                "gaps" => {
                    let page = reader.memory_gaps(&filter, input.as_deref(), status.as_deref())?;
                    if json_out {
                        render::emit_list_json(
                            "memory_gaps/v1",
                            &page,
                            active_filters_json(cmd, meta),
                        )?;
                    } else {
                        render::render_memory_gaps(&page, col);
                    }
                }
                "extents" => {
                    let page =
                        reader.memory_extents(&filter, input.as_deref(), status.as_deref())?;
                    if json_out {
                        render::emit_list_json(
                            "memory_extents/v1",
                            &page,
                            active_filters_json(cmd, meta),
                        )?;
                    } else {
                        render::render_memory_extents(&page, col);
                    }
                }
                "notes" => {
                    let page = reader.elf_notes(&filter, input.as_deref())?;
                    if json_out {
                        render::emit_list_json(
                            "elf_notes/v1",
                            &page,
                            active_filters_json(cmd, meta),
                        )?;
                    } else {
                        render::render_elf_notes(&page, col);
                    }
                }
                "threads" => {
                    let page = reader.elf_threads(&filter, input.as_deref())?;
                    if json_out {
                        render::emit_list_json(
                            "elf_threads/v1",
                            &page,
                            active_filters_json(cmd, meta),
                        )?;
                    } else {
                        render::render_elf_threads(&page, col);
                    }
                }
                "mappings" => {
                    let page =
                        reader.elf_file_mappings(&filter, input.as_deref(), path.as_deref())?;
                    if json_out {
                        render::emit_list_json(
                            "elf_file_mappings/v1",
                            &page,
                            active_filters_json(cmd, meta),
                        )?;
                    } else {
                        render::render_elf_mappings(&page, col);
                    }
                }
                other => {
                    return Err(StructuredCliError::invalid_argument(
                        format!("Unsupported memory kind '{other}'"),
                        Some("Use regions, gaps, extents, notes, threads, or mappings.".into()),
                    ));
                }
            }
        }
        ShowView::Structure {
            type_name,
            address,
            layouts,
            type_filter,
            addr,
            owner_kind,
            owner_key,
            field,
            fields,
        } => {
            validate_global_filters(cmd, "structure", &["--node"])?;
            let eff_type = type_filter.as_deref().or(type_name.as_deref());
            let eff_addr = addr.as_deref().or(address.as_deref());
            if *layouts {
                let page = reader.kernel_type_layouts(&filter, eff_type)?;
                if json_out {
                    render::emit_list_json(
                        "kernel_type_layouts/v1",
                        &page,
                        active_filters_json(cmd, json!({"layouts": true, "type": eff_type})),
                    )?;
                } else {
                    render::render_type_layouts(&page, col);
                }
            } else if *fields {
                let page =
                    reader.kernel_field_reads(&filter, eff_type, eff_addr, field.as_deref())?;
                if json_out {
                    render::emit_list_json(
                        "kernel_field_reads/v1",
                        &page,
                        active_filters_json(
                            cmd,
                            json!({"fields": true, "type": eff_type, "addr": eff_addr, "field": field}),
                        ),
                    )?;
                } else {
                    render::render_field_reads(&page, col);
                }
            } else if let (Some(tn), Some(a)) = (eff_type, eff_addr) {
                let item =
                    reader.kernel_structure_detail(cmd.node.as_deref(), tn, a, field.as_deref())?;
                if json_out {
                    render::emit_item_json("kernel_structure_detail/v1", &item)?;
                } else {
                    render::render_structure_detail(&item, col);
                }
            } else {
                let page = reader.kernel_structures(
                    &filter,
                    eff_type,
                    eff_addr,
                    owner_kind.as_deref(),
                    owner_key.as_deref(),
                )?;
                if json_out {
                    render::emit_list_json(
                        "kernel_structures/v1",
                        &page,
                        active_filters_json(
                            cmd,
                            json!({"type": eff_type, "addr": eff_addr, "owner_kind": owner_kind, "owner_key": owner_key}),
                        ),
                    )?;
                } else {
                    render::render_structures(&page, col);
                }
            }
        }
        ShowView::Secrets {
            kind,
            mismatch_only,
            cross_pod,
            cross_node,
            sightings,
        } => {
            validate_global_filters(cmd, "secrets", &["--node", "--pod"])?;
            if *sightings && kind.is_none() && !*mismatch_only && !*cross_pod && !*cross_node {
                let page = reader.secret_sightings(&filter, None)?;
                if json_out {
                    render::emit_list_json(
                        "secret_sightings/v1",
                        &page,
                        active_filters_json(cmd, json!({"sightings": true})),
                    )?;
                } else {
                    render::render_secret_sightings(&page, col);
                }
            } else {
                let page = reader.secrets(
                    &filter,
                    kind.as_deref(),
                    *mismatch_only,
                    *cross_pod,
                    *cross_node,
                    *sightings || cmd.detail,
                )?;
                if json_out {
                    render::emit_list_json(
                        "secrets/v1",
                        &page,
                        active_filters_json(
                            cmd,
                            json!({
                                "kind": kind,
                                "mismatch_only": mismatch_only,
                                "cross_pod": cross_pod,
                                "cross_node": cross_node,
                                "sightings": sightings,
                            }),
                        ),
                    )?;
                } else {
                    render::render_secrets(&page, col);
                }
            }
        }
        ShowView::Sessions {
            protocol,
            source_kind,
            direction,
            state,
            decrypted_only,
            search,
        } => {
            validate_global_filters(
                cmd,
                "sessions",
                &["--node", "--pod", "--pid", "--target-id"],
            )?;
            let page = reader.sessions(
                &filter,
                protocol.as_deref(),
                source_kind.as_deref(),
                direction.as_deref(),
                state.as_deref(),
                *decrypted_only,
                search.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "sessions/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({
                            "protocol": protocol,
                            "source_kind": source_kind,
                            "direction": direction,
                            "state": state,
                            "decrypted_only": decrypted_only,
                            "search": search,
                        }),
                    ),
                )?;
            } else {
                render::render_sessions(&page, col);
            }
        }
        ShowView::Between {
            peer,
            tier,
            kind,
            cross_node_only,
        } => {
            validate_global_filters(cmd, "between", &["--node", "--pod"])?;
            let page = reader.peer_relations(
                &filter,
                peer.as_deref(),
                tier.as_deref(),
                kind.as_deref(),
                *cross_node_only,
            )?;
            if json_out {
                render::emit_list_json(
                    "peer_relations/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"peer": peer, "tier": tier, "kind": kind, "cross_node_only": cross_node_only}),
                    ),
                )?;
            } else {
                render::render_peer_relations(&page, col);
            }
        }
        ShowView::Drift {
            kind,
            unlinked_only,
            decrypted_only,
            path,
        } => {
            validate_global_filters(cmd, "drift", &["--node", "--pod", "--pid"])?;
            let page = reader.drift_files(
                &filter,
                kind.as_deref(),
                *unlinked_only,
                *decrypted_only,
                path.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "drift_files/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"kind": kind, "unlinked_only": unlinked_only, "decrypted_only": decrypted_only, "path": path}),
                    ),
                )?;
            } else {
                render::render_drift(&page, col);
            }
        }
        ShowView::Diff {
            stem,
            category,
            severity,
        } => {
            validate_global_filters(cmd, "diff", &["--node", "--pod"])?;
            let page = reader.replica_differences(
                &filter,
                stem.as_deref(),
                category.as_deref(),
                severity.as_deref(),
            )?;
            if json_out {
                render::emit_list_json(
                    "replica_differences/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({"stem": stem, "category": category, "severity": severity}),
                    ),
                )?;
            } else {
                render::render_diff(&page, col);
            }
        }
        ShowView::Indicators {
            kind,
            value,
            value_match,
            scope,
            distinct,
            with_reputation,
        } => {
            validate_global_filters(cmd, "indicators", &["--node", "--pod", "--pid"])?;
            let mode = value_match.as_deref().map(literal_value_match);
            let page = reader.indicators_with_value_match(
                &filter,
                IndicatorFilter {
                    kind: kind.as_deref(),
                    value: value.as_deref(),
                    scope: scope.as_deref(),
                    distinct: *distinct,
                    with_reputation: *with_reputation,
                },
                mode,
            )?;
            if json_out {
                render::emit_list_json(
                    "indicators/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({
                            "kind": kind,
                            "value": value,
                            "value_match": value_match,
                            "scope": scope.as_ref().map(|scope| scope.to_ascii_lowercase()),
                            "distinct": distinct.then_some(true),
                            "with_reputation": with_reputation.then_some(true),
                        }),
                    ),
                )?;
            } else {
                render::render_indicators(&page, col);
            }
        }
        ShowView::Activities {
            verb,
            subject,
            object,
            subject_kind,
            object_kind,
            state,
            certainty,
            with_data_only,
            evidence,
            ..
        } => {
            validate_global_filters(cmd, "activities", &["--node", "--pod"])?;
            let page = reader.activities(
                &filter,
                verb.as_deref(),
                subject.as_deref(),
                object.as_deref(),
                subject_kind.as_deref(),
                object_kind.as_deref(),
                state.as_deref(),
                certainty.as_deref(),
                *with_data_only,
                *evidence || cmd.detail,
            )?;
            if json_out {
                render::emit_list_json(
                    "activities/v1",
                    &page,
                    active_filters_json(
                        cmd,
                        json!({
                            "verb": verb,
                            "subject": subject,
                            "object": object,
                            "subject_kind": subject_kind,
                            "object_kind": object_kind,
                            "state": state,
                            "certainty": certainty,
                            "with_data_only": with_data_only,
                            "evidence": evidence,
                        }),
                    ),
                )?;
            } else {
                render::render_activities(&page, col);
            }
        }
        ShowView::Timeline {
            state, include_log, ..
        } => {
            validate_global_filters(cmd, "timeline", &["--node", "--pod"])?;
            let page = reader.timeline(&filter, state.as_deref(), *include_log)?;
            if json_out {
                render::emit_list_json(
                    "timeline/v1",
                    &page,
                    active_filters_json(cmd, json!({"state": state, "include_log": include_log})),
                )?;
            } else {
                render::render_timeline(&page, col);
            }
        }
        ShowView::Find { query } => {
            validate_global_filters(cmd, "find", &["--node", "--pod"])?;
            let page = reader.find(&filter, query)?;
            if json_out {
                render::emit_list_json(
                    "find_hits/v1",
                    &page,
                    active_filters_json(cmd, json!({"query": query})),
                )?;
            } else {
                render::render_find(&page, col);
            }
        }
        ShowView::Entity { kind, id } => {
            validate_global_filters(cmd, "entity", &["--node"])?;
            let item = reader.entity(cmd.node.as_deref(), kind, id)?;
            if json_out {
                render::emit_item_json("entity_detail/v1", &item)?;
            } else {
                render::render_entity(&item, col);
            }
        }
        ShowView::Bytes {
            sha256,
            input,
            addr,
            byte_offset,
            length,
            format,
            list,
        } => {
            let by_address = input.is_some() && addr.is_some() && sha256.is_none() && !list;
            if (*list && (sha256.is_some() || input.is_some() || addr.is_some()))
                || (sha256.is_some() && (input.is_some() || addr.is_some()))
            {
                return Err(StructuredCliError::invalid_argument(
                    "Choose one byte source: --list, --sha256, or --input with --addr.",
                    None,
                ));
            }
            validate_global_filters(cmd, "bytes", &["--node"])?;
            if cmd.node.is_some() && !by_address {
                return Err(anyhow::Error::new(StructuredCliError {
                    code: "unsupported_filter",
                    message: "Shared content blobs have no node filter.".into(),
                    hint: Some("Use --node with --input and --addr to read a node's bytes.".into()),
                }));
            }
            if *list || (sha256.is_none() && input.is_none() && addr.is_none()) {
                let page = reader.list_blobs(&filter)?;
                if json_out {
                    render::emit_list_json(
                        "content_blobs/v1",
                        &page,
                        active_filters_json(cmd, json!({"list": true})),
                    )?;
                } else {
                    render::render_blobs(&page, col);
                }
            } else if let Some(sha) = sha256.as_deref() {
                let want_raw = !json_out && format == "raw";
                let item =
                    reader.read_bytes_by_sha256(sha, *byte_offset, *length, format, want_raw)?;
                if json_out {
                    render::emit_item_json("bytes/v1", &item)?;
                } else if want_raw {
                    if let Some(raw) = item.raw_bytes {
                        std::io::stdout().write_all(&raw)?;
                    }
                } else {
                    render::render_bytes(&item, col);
                }
            } else if let (Some(inp), Some(a)) = (input.as_deref(), addr.as_deref()) {
                let want_raw = !json_out && format == "raw";
                let item = reader.read_bytes_at_addr(
                    cmd.node.as_deref(),
                    inp,
                    a,
                    *length,
                    format,
                    want_raw,
                )?;
                if json_out {
                    render::emit_item_json("bytes/v1", &item)?;
                } else if want_raw {
                    if let Some(raw) = item.raw_bytes {
                        std::io::stdout().write_all(&raw)?;
                    }
                } else {
                    render::render_bytes(&item, col);
                }
            } else {
                return Err(StructuredCliError::invalid_argument(
                    "Specify --sha256 <HEX>, or both --input <ID> and --addr <HEX>, or --list",
                    Some(
                        "Run `kkrow show bytes --list --json` to browse stored content_blobs."
                            .into(),
                    ),
                ));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod catalog_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn advertised_command_options_match_the_cli() {
        let show = ShowView::augment_subcommands(clap::Command::new("show"));
        for capability in build_capabilities_catalog().commands {
            let command = show.find_subcommand(capability.command).unwrap();
            let parser: BTreeSet<_> = command
                .get_arguments()
                .filter_map(|arg| arg.get_long())
                .collect();
            let catalog: BTreeSet<_> = capability
                .command_filters
                .iter()
                .filter_map(|flag| flag.strip_prefix("--"))
                .filter(|name| *name != "detail") // Shared by all show commands.
                .collect();
            assert_eq!(parser, catalog, "show {}", capability.command);
        }
    }
}

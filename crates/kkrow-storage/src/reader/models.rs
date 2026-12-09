//! Read-only Schema v13 view structs returned by [`crate::reader::AnalysisReader`].
//!
//! Views retain precomputed Schema v13 data. Indicator observations can include
//! the canonical lookup target and its stored reputation.

use crate::code_store::StoredFunctionFlow;
use crate::ioc::IocReputation;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Uniform paginated result returned by list queries.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub total: i64,
    pub offset: usize,
    pub limit: usize,
    pub has_more: bool,
}

impl<T> Page<T> {
    pub fn new(items: Vec<T>, total: i64, offset: usize, limit: usize) -> Self {
        let fetched = items.len();
        let consumed = i64::try_from(offset.saturating_add(fetched)).unwrap_or(i64::MAX);
        let has_more = consumed < total;
        Self {
            items,
            total,
            offset,
            limit,
            has_more,
        }
    }
}

/// Pod identity counts for the entire query scope, before row pagination.
#[derive(Debug, Clone, Serialize)]
pub struct PodCounts {
    pub observations: i64,
    pub unique_uids: i64,
    pub active_uids: i64,
    pub target_uids: i64,
}

/// A namespace name observed in Kubernetes Pod rows and its scoped observation count.
#[derive(Debug, Clone, Serialize)]
pub struct PodNamespaceView {
    pub namespace: String,
    pub observations: i64,
}

/// Shared query filter scope passed into `AnalysisReader` queries.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct QueryFilter {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub target_only: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_namespace: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default)]
    pub offset: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl QueryFilter {
    pub fn effective_limit(&self, default_limit: usize) -> usize {
        self.limit.unwrap_or(default_limit)
    }

    pub fn sql_limit(&self, default_limit: usize) -> i64 {
        match self.limit {
            Some(0) => -1, // unlimited
            limit => i64::try_from(limit.unwrap_or(default_limit)).unwrap_or(i64::MAX),
        }
    }
}

// =============================================================================
// 1. Capture & Provenance Metadata
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummaryView {
    pub run_id: String,
    pub schema_version: i64,
    pub tool_version: String,
    pub mode: String,
    pub started_at: String,
    pub finished_at: String,
    pub overall_status: String,
    pub view_state: String,
    pub total_nodes: i64,
    pub total_pods: i64,
    // Older serialized summaries lack these counts; reading a database populates both.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_pods: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_observations: Option<i64>,
    pub total_processes: i64,
    pub total_activities: i64,
    pub counts: TableCountSummary,
    pub nodes: Vec<CaptureNodeView>,
    pub diagnostic_counts: DiagnosticCounts,
    pub summary_json: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TableCountSummary {
    pub inputs: i64,
    pub content_blobs: i64,
    pub memory_regions: i64,
    pub memory_gaps: i64,
    pub memory_extents: i64,
    pub elf_notes: i64,
    pub elf_threads: i64,
    pub elf_file_mappings: i64,
    pub kernel_type_layouts: i64,
    pub kernel_structures: i64,
    pub kernel_field_reads: i64,
    pub processes: i64,
    pub process_candidates: i64,
    pub threads: i64,
    pub vmas: i64,
    pub code_anomalies: i64,
    pub namespaces: i64,
    pub open_files: i64,
    pub files: i64,
    pub file_extents: i64,
    pub pipes: i64,
    pub sockets: i64,
    pub socket_owners: i64,
    pub socket_filters: i64,
    pub data_buffers: i64,
    pub conntrack: i64,
    pub neighbors: i64,
    pub host_accesses: i64,
    pub kernel_log: i64,
    pub carved_artifacts: i64,
    pub code_units: i64,
    pub code_edges: i64,
    pub goroutines: i64,
    pub runtime_objects: i64,
    pub runtime_roots: i64,
    pub runtime_links: i64,
    pub resource_bindings: i64,
    pub pods: i64,
    pub secrets: i64,
    pub secret_sightings: i64,
    pub sessions: i64,
    pub peer_relations: i64,
    pub drift_files: i64,
    pub replica_differences: i64,
    pub indicators: i64,
    pub activities: i64,
    pub activity_evidence: i64,
    pub coverage: i64,
    pub diagnostics: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DiagnosticCounts {
    pub info: i64,
    pub warning: i64,
    pub error: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureNodeView {
    pub node_id: String,
    pub run_id: String,
    pub node_name: String,
    pub boot_id: String,
    pub capture_id: String,
    pub kernel_release: String,
    pub capture_policy: String,
    pub policy_status: String,
    pub policy_note: String,
    pub ram_bytes_total: i64,
    pub selected_bytes: i64,
    pub excluded_bytes: i64,
    pub kaslr_slide: Option<String>,
    pub root_pgt_phys: Option<String>,
    pub capture_started_at: Option<String>,
    pub capture_ended_at: Option<String>,
    pub capture_started_ns: Option<i64>,
    pub capture_ended_ns: Option<i64>,
    pub isolation_status: String,
    pub overall_status: String,
    pub isf_path: String,
    pub pod_count: i64,
    pub process_count: i64,
    pub input_count: i64,
    pub activity_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InputView {
    pub node_id: String,
    pub input_id: String,
    pub run_id: String,
    pub input_kind: String,
    pub file_path: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub captured_started_at: Option<String>,
    pub captured_ended_at: Option<String>,
    pub capture_started_ns: Option<i64>,
    pub capture_ended_ns: Option<i64>,
    pub clock_domain: Option<String>,
    pub capture_status: String,
    pub address_space: Option<String>,
    pub target_id: Option<String>,
    pub inventory_status: Option<String>,
    pub inventory_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticView {
    pub diagnostic_id: i64,
    pub node_id: Option<String>,
    pub stage: String,
    pub severity: String,
    pub code: String,
    pub target_id: Option<String>,
    pub message: String,
    pub detail_json: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageView {
    pub coverage_id: i64,
    pub node_id: String,
    pub subsystem: String,
    pub scope_kind: String,
    pub item_count: i64,
    pub capped: bool,
    pub limit_value: Option<i64>,
    pub omitted_count: i64,
    pub status: String,
    pub note: Option<String>,
}

// =============================================================================
// 2. Raw Memory & ELF Core Inventory
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContentBlobMetaView {
    pub sha256: String,
    pub encoding: String,
    pub raw_length: i64,
    pub stored_length: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BytesReadView {
    pub source_kind: String,
    pub sha256: Option<String>,
    pub node_id: Option<String>,
    pub input_id: Option<String>,
    pub start_addr: Option<String>,
    pub offset: usize,
    pub requested_length: usize,
    pub returned_length: usize,
    pub total_length: usize,
    pub encoding: String,
    pub format: String,
    pub data: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_bytes: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryRegionView {
    pub node_id: String,
    pub input_id: String,
    pub region_index: i64,
    pub start_addr: String,
    pub byte_length: i64,
    pub file_offset: Option<i64>,
    pub file_length: Option<i64>,
    pub flags: Option<i64>,
    pub status: String,
    pub kind: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryGapView {
    pub node_id: String,
    pub input_id: String,
    pub gap_index: i64,
    pub manifest_input_id: Option<String>,
    pub start_addr: String,
    pub byte_length: i64,
    pub status: String,
    pub reason: Option<String>,
    pub errno: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryExtentView {
    pub node_id: String,
    pub input_id: String,
    pub region_index: i64,
    pub extent_offset: i64,
    pub byte_length: i64,
    pub status: String,
    pub source_file_offset: Option<i64>,
    pub content_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfNoteView {
    pub node_id: String,
    pub input_id: String,
    pub note_index: i64,
    pub note_name: String,
    pub note_type: i64,
    pub kind: String,
    pub file_offset: i64,
    pub descriptor_length: i64,
    pub decode_state: String,
    pub content_sha256: Option<String>,
    pub decoded_json: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfThreadView {
    pub node_id: String,
    pub input_id: String,
    pub thread_index: i64,
    pub tid: i64,
    pub pid: Option<i64>,
    pub ppid: Option<i64>,
    pub pgrp: Option<i64>,
    pub sid: Option<i64>,
    pub current_signal: Option<i64>,
    pub si_signo: Option<i64>,
    pub si_code: Option<i64>,
    pub si_errno: Option<i64>,
    pub sigpend: Option<i64>,
    pub sighold: Option<i64>,
    pub utime_us: Option<i64>,
    pub stime_us: Option<i64>,
    pub fault_addr: Option<String>,
    pub sig_sender_pid: Option<i64>,
    pub sig_sender_uid: Option<i64>,
    pub rip: Option<String>,
    pub rsp: Option<String>,
    pub rbp: Option<String>,
    pub rax: Option<String>,
    pub orig_rax: Option<i64>,
    pub regs_json: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfFileMappingView {
    pub node_id: String,
    pub input_id: String,
    pub mapping_index: i64,
    pub start_va: String,
    pub end_va: String,
    pub page_offset: i64,
    pub perms: Option<String>,
    pub dev: Option<String>,
    pub inode: Option<i64>,
    pub path: String,
    pub source: String,
}

// =============================================================================
// 3. Kernel ISF Type & Structure Inventory
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelTypeLayoutView {
    pub node_id: String,
    pub type_name: String,
    pub size_bytes: i64,
    pub fields_json: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelStructureView {
    pub node_id: String,
    pub type_name: String,
    pub addr: String,
    pub size_bytes: i64,
    pub status: String,
    pub available_bytes: i64,
    pub fragment_count: i64,
    pub owner_kind: Option<String>,
    pub owner_key: Option<String>,
    pub spans_json: Value,
    pub content_sha256: Option<String>,
    pub decoded_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelFieldReadView {
    pub node_id: String,
    pub type_name: String,
    pub addr: String,
    pub field_ordinal: i64,
    pub field_name: String,
    pub field_type: String,
    pub byte_offset: i64,
    pub bit_offset: i64,
    pub bit_length: i64,
    pub status: String,
    pub decoded_value: Option<String>,
    pub raw_hex: Option<String>,
    pub pointer_target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelStructureDetailView {
    pub structure: KernelStructureView,
    pub layout: Option<KernelTypeLayoutView>,
    pub decoded_members: Option<Value>,
    pub field_reads: Vec<KernelFieldReadView>,
}

// =============================================================================
// 4. Processes, Threads, Memory Map & Namespaces
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessView {
    pub node_id: String,
    pub process_key: String,
    pub lifecycle: String,
    pub target_id: Option<String>,
    pub host_pid: i64,
    pub host_tgid: Option<i64>,
    pub ns_pid: Option<i64>,
    pub ppid: Option<i64>,
    pub parent_process_key: Option<String>,
    pub parent_comm: Option<String>,
    pub tracer_pid: Option<i64>,
    pub comm: String,
    pub exe_path: Option<String>,
    pub exec_layer: Option<String>,
    pub exec_backing_path: Option<String>,
    pub exe_inode_addr: Option<String>,
    pub exe_unlinked: bool,
    pub spoofed_comm: bool,
    pub starttime_ticks: Option<i64>,
    pub start_boottime_ns: Option<i64>,
    pub task_addr: Option<String>,
    pub mm_addr: Option<String>,
    pub mm_pgd_phys: Option<String>,
    pub cred_addr: Option<String>,
    pub real_cred_addr: Option<String>,
    pub cred_differs: bool,
    pub uid: Option<i64>,
    pub euid: Option<i64>,
    pub suid: Option<i64>,
    pub gid: Option<i64>,
    pub egid: Option<i64>,
    pub cap_effective: Option<i64>,
    pub cap_permitted: Option<i64>,
    pub cap_bounding: Option<i64>,
    pub loginuid: Option<i64>,
    pub sessionid: Option<i64>,
    pub task_state: Option<String>,
    pub exit_state: Option<String>,
    pub exit_code: Option<i64>,
    pub exit_status: Option<i64>,
    pub term_signal: Option<i64>,
    pub task_flags: Option<i64>,
    pub utime_ns: Option<i64>,
    pub stime_ns: Option<i64>,
    pub sum_exec_runtime_ns: Option<i64>,
    pub cgroup_path: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_id: Option<String>,
    pub container_name: Option<String>,
    pub uts_nodename: Option<String>,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
    pub userns_inum: Option<i64>,
    pub pidns_inum: Option<i64>,
    pub ipcns_inum: Option<i64>,
    pub utsns_inum: Option<i64>,
    pub cgroupns_inum: Option<i64>,
    pub runtime_family: Option<String>,
    pub runtime_version: Option<String>,
    pub match_status: String,
    pub attribution_skew_state: Option<String>,
    pub attribution_skew_ns: Option<i64>,
    pub is_shim_exec_child: bool,
    pub delta_ticks_after_sandbox: Option<i64>,
    pub argv: Vec<String>,
    pub environ: Vec<String>,
    pub host_mounts: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessCandidateView {
    pub node_id: String,
    pub target_id: String,
    pub candidate_key: String,
    pub host_pid: i64,
    pub core_starttime_ticks: Option<i64>,
    pub kernel_process_key: Option<String>,
    pub kernel_starttime_ticks: Option<i64>,
    pub task_addr: Option<String>,
    pub candidate_status: String,
    pub basis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreadView {
    pub node_id: String,
    pub process_key: String,
    pub host_pid: Option<i64>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub tid: i64,
    pub task_addr: Option<String>,
    pub comm: String,
    pub state: Option<String>,
    pub on_cpu: bool,
    pub syscall_nr: Option<i64>,
    pub syscall_name: Option<String>,
    pub syscall_ret: Option<i64>,
    pub arg0: Option<i64>,
    pub arg1: Option<i64>,
    pub arg2: Option<i64>,
    pub arg3: Option<i64>,
    pub arg4: Option<i64>,
    pub arg5: Option<i64>,
    pub rip: Option<String>,
    pub rsp: Option<String>,
    pub rbp: Option<String>,
    pub path_arg: Option<String>,
    pub argv_args: Option<Value>,
    pub sockaddr_arg: Option<String>,
    pub frames: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VmaView {
    pub node_id: String,
    pub process_key: String,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub start_va: String,
    pub end_va: String,
    pub perms: String,
    pub flags: i64,
    pub file_offset: i64,
    pub path: Option<String>,
    pub inode_addr: Option<String>,
    pub inode_number: Option<i64>,
    pub unlinked: bool,
    pub is_anonymous: bool,
    pub is_exec: bool,
    pub is_writable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeAnomalyView {
    pub anomaly_id: i64,
    pub node_id: String,
    pub process_key: String,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub vma_start_va: String,
    pub page_va: String,
    pub phys_addr: Option<String>,
    pub anomaly_kind: String,
    pub backing_path: Option<String>,
    pub byte_length: i64,
    pub diff_bytes: i64,
    pub content_sha256: Option<String>,
    pub detail_json: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NamespaceView {
    pub node_id: String,
    pub ns_kind: String,
    pub ns_inum: i64,
    pub ns_addr: Option<String>,
    pub is_host_init: bool,
    pub process_count: i64,
    pub owner_userns_inum: Option<i64>,
    pub detail_json: Option<Value>,
}

// =============================================================================
// 5. Files, IPC, Network & Host Access
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenFileView {
    pub node_id: String,
    pub process_key: String,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub fd: i64,
    pub file_addr: Option<String>,
    pub kind: String,
    pub path: String,
    pub inode_addr: Option<String>,
    pub inode_number: Option<i64>,
    pub sk_addr: Option<String>,
    pub pipe_inode_addr: Option<String>,
    pub f_pos: Option<i64>,
    pub f_flags: Option<i64>,
    pub f_mode: Option<i64>,
    pub f_cred_uid: Option<i64>,
    pub close_on_exec: Option<bool>,
    pub filesystem_magic: Option<i64>,
    pub unlinked: Option<bool>,
    pub superblock_addr: Option<String>,
    pub mapping_addr: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileView {
    pub node_id: String,
    pub file_id: String,
    pub path: String,
    pub fs_type: String,
    pub inode_addr: Option<String>,
    pub inode_number: Option<i64>,
    pub size_bytes: i64,
    pub cached_pages: i64,
    pub cached_bytes: i64,
    pub unlinked: bool,
    pub status: String,
    pub sha256: Option<String>,
    pub issues: Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extents: Vec<FileExtentView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileExtentView {
    pub node_id: String,
    pub file_id: String,
    pub file_offset: i64,
    pub phys_addr: String,
    pub source_file_offset: Option<i64>,
    pub byte_length: i64,
    pub content_sha256: Option<String>,
    pub read_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipeView {
    pub node_id: String,
    pub pipe_inode_addr: String,
    pub inode_number: Option<i64>,
    pub ring_size: i64,
    pub head: i64,
    pub tail: i64,
    pub readers: i64,
    pub writers: i64,
    pub files: i64,
    pub unread_bytes: i64,
    pub unread_sha256: Option<String>,
    pub residual_bytes: i64,
    pub residual_sha256: Option<String>,
    pub preview_text: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketOwnerView {
    pub node_id: String,
    pub sock_addr: String,
    pub process_key: String,
    pub fd: i64,
    pub host_pid: i64,
    pub pod_uid: Option<String>,
    pub comm: Option<String>,
    pub pod_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketFilterView {
    pub node_id: String,
    pub sock_addr: String,
    pub filter_index: i64,
    pub prog_addr: Option<String>,
    pub filter_kind: String,
    pub insn_count: i64,
    pub summary: Option<String>,
    pub content_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SocketView {
    pub node_id: String,
    pub sock_addr: String,
    pub file_addr: Option<String>,
    pub inode_number: Option<i64>,
    pub netns_inum: Option<i64>,
    pub family: String,
    pub protocol: String,
    pub state: String,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub unix_path: Option<String>,
    pub peer_sk_addr: Option<String>,
    pub snd_nxt: Option<i64>,
    pub rcv_nxt: Option<i64>,
    pub snd_una: Option<i64>,
    pub copied_seq: Option<i64>,
    pub bytes_sent: Option<i64>,
    pub bytes_received: Option<i64>,
    pub segs_in: Option<i64>,
    pub segs_out: Option<i64>,
    pub lsndtime: Option<i64>,
    pub rcv_tstamp: Option<i64>,
    pub sk_err: Option<i64>,
    pub sk_err_soft: Option<i64>,
    pub sk_shutdown: Option<i64>,
    pub is_timewait: bool,
    pub has_ktls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributed_pod_uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution_basis: Option<String>,
    pub owners: Vec<SocketOwnerView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<SocketFilterView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataBufferView {
    pub buffer_id: i64,
    pub node_id: String,
    pub buffer_kind: String,
    pub direction: String,
    pub temporal_state: String,
    pub process_key: Option<String>,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub tid: Option<i64>,
    pub fd: Option<i64>,
    pub sock_addr: Option<String>,
    pub peer_sk_addr: Option<String>,
    pub pipe_inode_addr: Option<String>,
    pub skb_addr: Option<String>,
    pub buffer_va: Option<String>,
    pub phys_addr: Option<String>,
    pub source_file_offset: Option<i64>,
    pub tcp_seq: Option<i64>,
    pub consumed_bytes: i64,
    pub byte_length: i64,
    pub content_sha256: Option<String>,
    pub preview_text: Option<String>,
    pub parsed_json: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConntrackView {
    pub node_id: String,
    pub ct_addr: String,
    pub netns_inum: Option<i64>,
    pub zone_id: i64,
    pub protocol: String,
    pub orig_src_ip: String,
    pub orig_src_port: i64,
    pub orig_dst_ip: String,
    pub orig_dst_port: i64,
    pub reply_src_ip: String,
    pub reply_src_port: i64,
    pub reply_dst_ip: String,
    pub reply_dst_port: i64,
    pub status_bits: i64,
    pub translated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeighborView {
    pub node_id: String,
    pub neigh_addr: String,
    pub netns_inum: Option<i64>,
    pub family: String,
    pub ip_addr: String,
    pub mac_addr: Option<String>,
    pub dev_name: Option<String>,
    pub state: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostAccessView {
    pub access_id: String,
    pub node_id: String,
    pub process_key: Option<String>,
    pub host_pid: Option<i64>,
    pub host_tid: Option<i64>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub container_id: Option<String>,
    pub access_kind: String,
    pub severity: String,
    pub status: String,
    pub resource_path: Option<String>,
    pub host_path: Option<String>,
    pub devname: Option<String>,
    pub mount_flags: Option<Value>,
    pub superblock_flags: Option<Value>,
    pub basis: String,
    pub detail_json: Option<Value>,
}

// =============================================================================
// 6. Kernel Remnants
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KernelLogView {
    pub node_id: String,
    pub seq: i64,
    pub timestamp_ns: Option<i64>,
    pub level: Option<i64>,
    pub facility: Option<i64>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CarvedArtifactView {
    pub carve_id: i64,
    pub node_id: String,
    pub artifact_kind: String,
    pub phys_addr: Option<String>,
    pub source_file_offset: Option<i64>,
    pub byte_length: i64,
    pub pod_uid: Option<String>,
    pub process_key: Option<String>,
    pub content_sha256: Option<String>,
    pub preview_text: Option<String>,
    pub detail_json: Option<Value>,
}

// =============================================================================
// 7. Language Runtimes, Code Reconstruction & Resource Linkage
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeUnitView {
    pub node_id: String,
    pub target_id: String,
    pub unit_id: String,
    pub input_id: String,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub module_path: Option<String>,
    pub name: String,
    pub kind: String,
    pub dialect: Option<String>,
    pub start_addr: String,
    pub end_addr: String,
    pub source_file: Option<String>,
    pub source_line: Option<i64>,
    pub status: String,
    pub cfg_closed: Option<bool>,
    pub detail_sha256: Option<String>,
    pub outgoing_edge_count: i64,
    pub incoming_edge_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeEdgeView {
    pub node_id: String,
    pub target_id: String,
    pub caller_unit_id: String,
    pub caller_name: Option<String>,
    pub call_index: i64,
    pub pc: String,
    pub callee_unit_id: Option<String>,
    pub callee_name: Option<String>,
    pub callee_addr: Option<String>,
    pub edge_kind: String,
    pub target_status: String,
    pub tail: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeUnitDetailView {
    pub unit: CodeUnitView,
    pub flow: Option<StoredFunctionFlow>,
    pub outgoing_edges: Vec<CodeEdgeView>,
    pub incoming_edges: Vec<CodeEdgeView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallFlowNodeView {
    pub depth: i64,
    pub direction: String,
    pub node_id: String,
    pub target_id: String,
    pub caller_unit_id: String,
    pub caller_name: Option<String>,
    pub callee_unit_id: Option<String>,
    pub callee_name: Option<String>,
    pub callee_addr: Option<String>,
    pub pc: String,
    pub edge_kind: String,
    pub target_status: String,
    pub tail: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallFlowView {
    pub root: CodeUnitView,
    pub direction: String,
    pub max_depth: usize,
    pub flow: Option<StoredFunctionFlow>,
    pub graph_edges: Vec<CallFlowNodeView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GoroutineView {
    pub node_id: String,
    pub target_id: String,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub goid: i64,
    pub g_addr: Option<String>,
    pub tid: Option<i64>,
    pub atomicstatus: Option<i64>,
    pub status_label: Option<String>,
    pub waitreason: Option<String>,
    pub top_func_name: Option<String>,
    pub top_pc: Option<String>,
    pub stack_lo: Option<String>,
    pub stack_hi: Option<String>,
    pub frame_count: i64,
    pub frames: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeObjectView {
    pub node_id: String,
    pub target_id: String,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub object_id: String,
    pub input_id: String,
    pub addr: Option<String>,
    pub type_name: String,
    pub object_kind: String,
    pub category: String,
    pub is_boilerplate: bool,
    pub status: String,
    pub summary_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields_json: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeRootView {
    pub node_id: String,
    pub target_id: String,
    pub root_id: String,
    pub input_id: String,
    pub kind: String,
    pub root_name: Option<String>,
    pub goroutine_addr: Option<String>,
    pub frame_index: Option<i64>,
    pub slot_addr: String,
    pub value_addr: Option<String>,
    pub func_name: Option<String>,
    pub raw_pc: Option<String>,
    pub status: String,
    pub target_object_id: Option<String>,
    pub basis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeLinkView {
    pub node_id: String,
    pub target_id: String,
    pub link_id: String,
    pub source_id: String,
    pub dst_id: String,
    pub relationship: String,
    pub member_name: Option<String>,
    pub element_index: Option<i64>,
    pub status: String,
    pub basis: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceBindingView {
    pub binding_id: i64,
    pub node_id: String,
    pub target_id: String,
    pub process_key: Option<String>,
    pub host_pid: Option<i64>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub runtime_family: String,
    pub object_id: String,
    /// A runtime object with this ID was recorded on this node and target.
    #[serde(default)]
    pub object_backed: bool,
    pub handle_type: String,
    pub binding_kind: String,
    pub fd: Option<i64>,
    pub resource_kind: String,
    pub resource_key: String,
    pub sock_addr: Option<String>,
    pub file_path: Option<String>,
    pub local_endpoint: Option<String>,
    pub remote_endpoint: Option<String>,
    pub basis: String,
}

// =============================================================================
// 8. Kubernetes, Credentials, Sessions, Peer Relations, Drift & Diff
// =============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodView {
    pub node_id: String,
    pub pod_uid: String,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub pod_ip: Option<String>,
    pub state: String,
    pub netns_inum: Option<i64>,
    pub mntns_inum: Option<i64>,
    pub pause_pid: Option<i64>,
    pub confidence: String,
    pub live_proc_count: i64,
    pub dead_proc_count: i64,
    pub target_count: i64,
    pub open_socket_count: i64,
    pub secret_count: i64,
    pub drift_count: i64,
    pub activity_count: i64,
    pub containers: Value,
    pub sources: Value,
    pub basis: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PodDossierView {
    pub pod: PodView,
    pub processes: Vec<ProcessView>,
    pub sockets: Vec<SocketView>,
    pub sessions: Vec<SessionView>,
    pub secrets: Vec<SecretSightingView>,
    pub drift_files: Vec<DriftFileView>,
    pub host_accesses: Vec<HostAccessView>,
    pub peer_relations: Vec<PeerRelationView>,
    pub activities: Vec<ActivityView>,
    pub replica_differences: Vec<ReplicaDifferenceView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretSightingView {
    pub sighting_id: i64,
    pub secret_id: String,
    pub secret_kind: Option<String>,
    pub key_or_label: Option<String>,
    pub node_id: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub process_key: Option<String>,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub location_kind: String,
    pub address_or_path: Option<String>,
    pub is_origin_pod: bool,
    pub claim_time_state: Option<String>,
    pub context_preview: Option<String>,
    pub findings: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretView {
    pub secret_id: String,
    pub secret_kind: String,
    pub key_or_label: String,
    pub sha256_prefix: String,
    pub raw_value: String,
    pub jwt_namespace: Option<String>,
    pub jwt_service_account: Option<String>,
    pub jwt_pod_name: Option<String>,
    pub jwt_pod_uid: Option<String>,
    pub jwt_issuer: Option<String>,
    pub jwt_exp: Option<i64>,
    pub jwt_nbf: Option<i64>,
    pub origin_node_id: Option<String>,
    pub origin_pod_uid: Option<String>,
    pub origin_pod_name: Option<String>,
    pub sighting_count: i64,
    pub cross_pod_spread: bool,
    pub cross_node_spread: bool,
    pub holder_mismatch: bool,
    pub findings: Value,
    pub basis: Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sightings: Vec<SecretSightingView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionView {
    pub session_id: String,
    pub node_id: String,
    pub process_key: Option<String>,
    pub target_id: Option<String>,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub host_pid: Option<i64>,
    pub comm: Option<String>,
    pub source_kind: String,
    pub protocol: String,
    pub direction: String,
    pub temporal_state: String,
    pub fd: Option<i64>,
    pub sock_addr: Option<String>,
    pub local_endpoint: Option<String>,
    pub remote_endpoint: Option<String>,
    pub method: Option<String>,
    pub host_header: Option<String>,
    pub path_or_uri: Option<String>,
    pub status_code: Option<i64>,
    pub tls_sni: Option<String>,
    pub tls_cipher: Option<String>,
    pub decrypted: bool,
    pub byte_length: i64,
    pub content_sha256: Option<String>,
    pub preview_text: Option<String>,
    pub detail_json: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerRelationView {
    pub relation_id: String,
    pub relation_kind: String,
    pub tier: String,
    pub flow_category: String,
    pub src_node_id: String,
    pub src_pod_uid: Option<String>,
    pub src_pod_name: Option<String>,
    pub src_process_key: Option<String>,
    pub src_pid: Option<i64>,
    pub src_endpoint: String,
    pub dst_node_id: String,
    pub dst_pod_uid: Option<String>,
    pub dst_pod_name: Option<String>,
    pub dst_process_key: Option<String>,
    pub dst_pid: Option<i64>,
    pub dst_endpoint: String,
    pub service_vip: Option<String>,
    pub protocol: String,
    pub state: Option<String>,
    pub observed_at: Option<String>,
    pub observed_clock_domain: Option<String>,
    pub confidence: String,
    pub basis: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftFileView {
    pub drift_id: String,
    pub node_id: String,
    pub pod_uid: Option<String>,
    pub pod_name: Option<String>,
    pub pod_namespace: Option<String>,
    pub process_key: Option<String>,
    pub host_pid: Option<i64>,
    pub drift_kind: String,
    pub backing_source: String,
    pub file_id: Option<String>,
    pub path: String,
    pub fs_type: Option<String>,
    pub size_bytes: i64,
    pub recovered_bytes: i64,
    pub unlinked: bool,
    pub sha256: Option<String>,
    pub content_sha256: Option<String>,
    pub decrypted_sha256: Option<String>,
    pub decrypt_basis: Option<String>,
    pub preview_text: Option<String>,
    pub basis: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplicaDifferenceView {
    pub diff_id: i64,
    pub workload_stem: String,
    pub baseline_node_id: String,
    pub baseline_pod_uid: String,
    pub baseline_pod_name: Option<String>,
    pub candidate_node_id: String,
    pub candidate_pod_uid: String,
    pub candidate_pod_name: Option<String>,
    pub diff_category: String,
    pub severity: String,
    pub summary: String,
    pub detail_json: Value,
}

// =============================================================================
// 9. Indicators, Activities, Timeline, Search & Unified Entity Inspector
// =============================================================================

#[derive(Debug, Default)]
pub struct BindingFilter<'a> {
    pub runtime_family: Option<&'a str>,
    pub resource_kind: Option<&'a str>,
    pub object_id: Option<&'a str>,
    pub object_backed_only: bool,
    pub comm: Option<&'a str>,
}

#[derive(Debug, Default)]
pub struct IndicatorFilter<'a> {
    pub kind: Option<&'a str>,
    pub value: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub distinct: bool,
    pub with_reputation: bool,
}

/// Literal comparison against a stored catalog value.
#[derive(Debug, Clone, Copy, Default)]
pub enum ValueMatch {
    Prefix,
    Contains,
    #[default]
    Eq,
}

pub use ValueMatch as IndicatorValueMatch;

#[derive(Debug, Default)]
pub struct ConntrackFilter<'a> {
    pub protocol: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub port: Option<i64>,
    pub translated_only: bool,
    pub destination_scope: Option<&'a str>,
    pub destination: Option<(&'a str, ValueMatch)>,
}

#[derive(Debug, Serialize)]
pub struct ConntrackDestinationBucket {
    pub destination_ip: String,
    pub count: usize,
}

#[derive(Debug, Serialize)]
pub struct ConntrackDestinationCounts {
    pub unique_total: usize,
    pub buckets: Vec<ConntrackDestinationBucket>,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndicatorView {
    pub indicator_id: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip_scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub occurrence_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_tables: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nodes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pods: Option<Vec<String>>,
    pub indicator_kind: String,
    pub indicator_value: String,
    pub node_id: String,
    pub pod_uid: Option<String>,
    pub process_key: Option<String>,
    pub host_pid: Option<i64>,
    pub source_table: String,
    pub source_key: String,
    pub file_path: Option<String>,
    pub recovered_bytes: Option<i64>,
    pub size_bytes: Option<i64>,
    pub hash_coverage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookup_target: Option<IndicatorLookupTarget>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reputation: Option<IocReputation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndicatorLookupTarget {
    pub kind: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityEvidenceView {
    pub activity_id: i64,
    pub ordinal: i64,
    pub source_table: String,
    pub source_key: String,
    pub node_id: String,
    pub input_id: Option<String>,
    pub address: Option<String>,
    pub file_offset: Option<i64>,
    pub byte_length: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivityView {
    pub activity_id: i64,
    pub node_id: String,
    pub dst_node_id: Option<String>,
    pub subject_kind: String,
    pub subject_id: String,
    pub subject_label: String,
    pub subject_pod_uid: Option<String>,
    pub verb: String,
    pub object_kind: String,
    pub object_id: String,
    pub object_label: String,
    pub object_pod_uid: Option<String>,
    pub temporal_state: String,
    pub certainty: String,
    pub basis: String,
    pub order_ns: Option<i64>,
    pub time_basis: Option<String>,
    pub data_buffer_id: Option<i64>,
    pub session_id: Option<String>,
    pub content_sha256: Option<String>,
    pub data_bytes: Option<i64>,
    pub data_preview: Option<String>,
    pub detail_json: Value,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<ActivityEvidenceView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEntryView {
    pub entry_kind: String,
    pub node_id: String,
    pub temporal_state: String,
    pub order_ns: Option<i64>,
    pub time_basis: Option<String>,
    pub timestamp_utc: Option<String>,
    pub summary: String,
    pub entity_kind: String,
    pub entity_id: String,
    pub verb: Option<String>,
    pub subject_label: Option<String>,
    pub object_label: Option<String>,
    pub content_sha256: Option<String>,
    pub data_preview: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindHitView {
    pub entity_kind: String,
    pub source_table: String,
    pub node_id: String,
    pub entity_id: String,
    pub label: String,
    pub match_field: String,
    pub preview: Option<String>,
    pub content_sha256: Option<String>,
    pub suggested_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelatedBlobRef {
    pub role: String,
    pub sha256: String,
    pub raw_length: Option<i64>,
    pub encoding: Option<String>,
    pub suggested_command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityDetailView {
    pub entity_kind: String,
    pub entity_id: String,
    pub node_id: Option<String>,
    pub entity: Value,
    pub activities: Vec<ActivityView>,
    pub blobs: Vec<RelatedBlobRef>,
    pub related_code: Vec<CodeUnitView>,
    pub related_bindings: Vec<ResourceBindingView>,
}

-- rrudrok Schema v13: 51 STRICT physical tables, 0 views, 0 polymorphic catch-all bags.
-- All virtual and physical addresses are 8-byte big-endian BLOBs.
-- All byte offsets and lengths are signed 64-bit INTEGERs.
-- Every node-scoped table carries node_id as its leading key; cross-node tables carry src_node_id / dst_node_id.

PRAGMA foreign_keys = ON;
PRAGMA user_version = 13;

-- =============================================================================
-- 1. Capture & Provenance Metadata (5 tables)
-- =============================================================================

CREATE TABLE analysis_runs (
    run_id TEXT PRIMARY KEY,
    schema_version INTEGER NOT NULL CHECK(schema_version = 13),
    tool_version TEXT NOT NULL,
    mode TEXT NOT NULL CHECK(mode IN ('single', 'cluster')),
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    overall_status TEXT NOT NULL,
    view_state TEXT NOT NULL CHECK(view_state IN ('building', 'complete', 'failed')),
    total_nodes INTEGER NOT NULL DEFAULT 0,
    total_pods INTEGER NOT NULL DEFAULT 0,
    total_processes INTEGER NOT NULL DEFAULT 0,
    total_activities INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE capture_nodes (
    node_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    node_name TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    capture_id TEXT NOT NULL,
    kernel_release TEXT NOT NULL,
    capture_policy TEXT NOT NULL,
    policy_status TEXT NOT NULL,
    policy_note TEXT NOT NULL DEFAULT '',
    ram_bytes_total INTEGER NOT NULL DEFAULT 0,
    selected_bytes INTEGER NOT NULL DEFAULT 0,
    excluded_bytes INTEGER NOT NULL DEFAULT 0,
    kaslr_slide_be BLOB CHECK(kaslr_slide_be IS NULL OR length(kaslr_slide_be) = 8),
    root_pgt_phys_be BLOB CHECK(root_pgt_phys_be IS NULL OR length(root_pgt_phys_be) = 8),
    capture_started_at TEXT,
    capture_ended_at TEXT,
    capture_started_ns INTEGER,
    capture_ended_ns INTEGER,
    isolation_status TEXT NOT NULL DEFAULT 'unavailable',
    overall_status TEXT NOT NULL,
    isf_path TEXT NOT NULL
) STRICT;

CREATE TABLE inputs (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    input_id TEXT NOT NULL,
    run_id TEXT NOT NULL REFERENCES analysis_runs(run_id) ON DELETE CASCADE,
    input_kind TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
    captured_started_at TEXT,
    captured_ended_at TEXT,
    capture_started_ns INTEGER,
    capture_ended_ns INTEGER,
    clock_domain TEXT,
    capture_status TEXT NOT NULL,
    address_space TEXT CHECK(address_space IS NULL OR address_space IN ('physical', 'process_virtual')),
    target_id TEXT,
    inventory_status TEXT,
    inventory_detail TEXT,
    PRIMARY KEY (node_id, input_id)
) STRICT;

CREATE TABLE diagnostics (
    diagnostic_id INTEGER PRIMARY KEY,
    node_id TEXT REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    severity TEXT NOT NULL CHECK(severity IN ('info', 'warning', 'error')),
    code TEXT NOT NULL,
    target_id TEXT,
    message TEXT NOT NULL,
    detail_json TEXT
) STRICT;

CREATE TABLE coverage (
    coverage_id INTEGER PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    subsystem TEXT NOT NULL,
    scope_kind TEXT NOT NULL,
    item_count INTEGER NOT NULL CHECK(item_count >= 0),
    capped INTEGER NOT NULL CHECK(capped IN (0, 1)),
    limit_value INTEGER,
    omitted_count INTEGER NOT NULL DEFAULT 0 CHECK(omitted_count >= 0),
    status TEXT NOT NULL,
    note TEXT
) STRICT;

-- =============================================================================
-- 2. Raw Memory & ELF Core Inventory (7 tables)
-- =============================================================================

CREATE TABLE content_blobs (
    sha256 BLOB PRIMARY KEY CHECK(length(sha256) = 32),
    encoding TEXT NOT NULL CHECK(encoding IN ('raw', 'lz4')),
    raw_length INTEGER NOT NULL CHECK(raw_length >= 0),
    data BLOB NOT NULL
) STRICT;

CREATE TABLE memory_regions (
    node_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    region_index INTEGER NOT NULL CHECK(region_index >= 0),
    start_addr_be BLOB NOT NULL CHECK(length(start_addr_be) = 8),
    byte_length INTEGER NOT NULL CHECK(byte_length >= 0),
    file_offset INTEGER,
    file_length INTEGER,
    flags INTEGER,
    status TEXT NOT NULL,
    kind TEXT NOT NULL,
    path TEXT,
    PRIMARY KEY (node_id, input_id, region_index),
    FOREIGN KEY (node_id, input_id) REFERENCES inputs(node_id, input_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE memory_gaps (
    node_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    gap_index INTEGER NOT NULL CHECK(gap_index >= 0),
    manifest_input_id TEXT,
    start_addr_be BLOB NOT NULL CHECK(length(start_addr_be) = 8),
    byte_length INTEGER NOT NULL CHECK(byte_length >= 0),
    status TEXT NOT NULL,
    reason TEXT,
    errno INTEGER,
    PRIMARY KEY (node_id, input_id, gap_index),
    FOREIGN KEY (node_id, input_id) REFERENCES inputs(node_id, input_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE memory_extents (
    node_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    region_index INTEGER NOT NULL,
    extent_offset INTEGER NOT NULL CHECK(extent_offset >= 0),
    byte_length INTEGER NOT NULL CHECK(byte_length >= 0),
    status TEXT NOT NULL CHECK(status IN (
        'stored', 'zero', 'excluded', 'policy_excluded', 'not_captured', 'truncated', 'read_error', 'unavailable'
    )),
    source_file_offset INTEGER,
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    PRIMARY KEY (node_id, input_id, region_index, extent_offset),
    FOREIGN KEY (node_id, input_id, region_index)
        REFERENCES memory_regions(node_id, input_id, region_index) ON DELETE CASCADE
) STRICT;

CREATE TABLE elf_notes (
    node_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    note_index INTEGER NOT NULL CHECK(note_index >= 0),
    note_name TEXT NOT NULL,
    note_type INTEGER NOT NULL,
    kind TEXT NOT NULL,
    file_offset INTEGER NOT NULL CHECK(file_offset >= 0),
    descriptor_length INTEGER NOT NULL CHECK(descriptor_length >= 0),
    decode_state TEXT NOT NULL,
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    decoded_json TEXT,
    PRIMARY KEY (node_id, input_id, note_index),
    FOREIGN KEY (node_id, input_id) REFERENCES inputs(node_id, input_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE elf_threads (
    node_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    thread_index INTEGER NOT NULL CHECK(thread_index >= 0),
    tid INTEGER NOT NULL,
    pid INTEGER,
    ppid INTEGER,
    pgrp INTEGER,
    sid INTEGER,
    current_signal INTEGER,
    si_signo INTEGER,
    si_code INTEGER,
    si_errno INTEGER,
    sigpend INTEGER,
    sighold INTEGER,
    utime_us INTEGER,
    stime_us INTEGER,
    fault_addr_be BLOB CHECK(fault_addr_be IS NULL OR length(fault_addr_be) = 8),
    sig_sender_pid INTEGER,
    sig_sender_uid INTEGER,
    rip_be BLOB CHECK(rip_be IS NULL OR length(rip_be) = 8),
    rsp_be BLOB CHECK(rsp_be IS NULL OR length(rsp_be) = 8),
    rbp_be BLOB CHECK(rbp_be IS NULL OR length(rbp_be) = 8),
    rax_be BLOB CHECK(rax_be IS NULL OR length(rax_be) = 8),
    orig_rax INTEGER,
    regs_json TEXT,
    PRIMARY KEY (node_id, input_id, thread_index),
    FOREIGN KEY (node_id, input_id) REFERENCES inputs(node_id, input_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE elf_file_mappings (
    node_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    mapping_index INTEGER NOT NULL CHECK(mapping_index >= 0),
    start_va_be BLOB NOT NULL CHECK(length(start_va_be) = 8),
    end_va_be BLOB NOT NULL CHECK(length(end_va_be) = 8),
    page_offset INTEGER NOT NULL DEFAULT 0,
    perms TEXT,
    dev TEXT,
    inode INTEGER,
    path TEXT NOT NULL,
    source TEXT NOT NULL CHECK(source IN ('nt_file', 'manifest')),
    PRIMARY KEY (node_id, input_id, mapping_index),
    FOREIGN KEY (node_id, input_id) REFERENCES inputs(node_id, input_id) ON DELETE CASCADE
) STRICT;

-- =============================================================================
-- 3. Kernel ISF Type & Structure Inventory (3 tables)
-- =============================================================================

CREATE TABLE kernel_type_layouts (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    type_name TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
    fields_json TEXT NOT NULL,
    PRIMARY KEY (node_id, type_name)
) STRICT;

CREATE TABLE kernel_structures (
    node_id TEXT NOT NULL,
    type_name TEXT NOT NULL,
    addr_be BLOB NOT NULL CHECK(length(addr_be) = 8),
    size_bytes INTEGER NOT NULL CHECK(size_bytes >= 0),
    status TEXT NOT NULL CHECK(status IN ('complete', 'partial', 'unavailable')),
    available_bytes INTEGER NOT NULL CHECK(available_bytes >= 0),
    fragment_count INTEGER NOT NULL CHECK(fragment_count >= 0),
    owner_kind TEXT,
    owner_key TEXT,
    spans_json TEXT NOT NULL DEFAULT '[]',
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    decoded_sha256 BLOB REFERENCES content_blobs(sha256),
    PRIMARY KEY (node_id, type_name, addr_be),
    FOREIGN KEY (node_id, type_name) REFERENCES kernel_type_layouts(node_id, type_name) ON DELETE CASCADE
) STRICT;

CREATE TABLE kernel_field_reads (
    node_id TEXT NOT NULL,
    type_name TEXT NOT NULL,
    addr_be BLOB NOT NULL CHECK(length(addr_be) = 8),
    field_ordinal INTEGER NOT NULL CHECK(field_ordinal >= 0),
    field_name TEXT NOT NULL,
    field_type TEXT NOT NULL,
    byte_offset INTEGER NOT NULL CHECK(byte_offset >= 0),
    bit_offset INTEGER NOT NULL DEFAULT 0,
    bit_length INTEGER NOT NULL CHECK(bit_length >= 0),
    status TEXT NOT NULL CHECK(status IN ('available', 'read_error', 'unavailable')),
    decoded_value TEXT,
    raw_hex TEXT,
    pointer_target_be BLOB CHECK(pointer_target_be IS NULL OR length(pointer_target_be) = 8),
    PRIMARY KEY (node_id, type_name, addr_be, field_ordinal),
    FOREIGN KEY (node_id, type_name, addr_be)
        REFERENCES kernel_structures(node_id, type_name, addr_be) ON DELETE CASCADE
) STRICT;

-- =============================================================================
-- 4. Processes, Threads, Memory Map & Namespaces (6 tables)
-- =============================================================================

CREATE TABLE processes (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    process_key TEXT NOT NULL,
    lifecycle TEXT NOT NULL CHECK(lifecycle IN ('live', 'exited_slab', 'core_only', 'census_only')),
    target_id TEXT,
    host_pid INTEGER NOT NULL,
    host_tgid INTEGER,
    ns_pid INTEGER,
    ppid INTEGER,
    parent_process_key TEXT,
    parent_comm TEXT,
    tracer_pid INTEGER,
    comm TEXT NOT NULL,
    exe_path TEXT,
    exe_inode_addr_be BLOB CHECK(exe_inode_addr_be IS NULL OR length(exe_inode_addr_be) = 8),
    exe_unlinked INTEGER NOT NULL DEFAULT 0 CHECK(exe_unlinked IN (0, 1)),
    spoofed_comm INTEGER NOT NULL DEFAULT 0 CHECK(spoofed_comm IN (0, 1)),
    starttime_ticks INTEGER,
    start_boottime_ns INTEGER,
    task_addr_be BLOB CHECK(task_addr_be IS NULL OR length(task_addr_be) = 8),
    mm_addr_be BLOB CHECK(mm_addr_be IS NULL OR length(mm_addr_be) = 8),
    mm_pgd_phys_be BLOB CHECK(mm_pgd_phys_be IS NULL OR length(mm_pgd_phys_be) = 8),
    cred_addr_be BLOB CHECK(cred_addr_be IS NULL OR length(cred_addr_be) = 8),
    real_cred_addr_be BLOB CHECK(real_cred_addr_be IS NULL OR length(real_cred_addr_be) = 8),
    cred_differs INTEGER NOT NULL DEFAULT 0 CHECK(cred_differs IN (0, 1)),
    uid INTEGER,
    euid INTEGER,
    suid INTEGER,
    gid INTEGER,
    egid INTEGER,
    cap_effective INTEGER,
    cap_permitted INTEGER,
    cap_bounding INTEGER,
    loginuid INTEGER,
    sessionid INTEGER,
    task_state TEXT,
    exit_state TEXT,
    exit_code INTEGER,
    exit_status INTEGER,
    term_signal INTEGER,
    task_flags INTEGER,
    utime_ns INTEGER,
    stime_ns INTEGER,
    sum_exec_runtime_ns INTEGER,
    cgroup_path TEXT,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    container_id TEXT,
    container_name TEXT,
    uts_nodename TEXT,
    netns_inum INTEGER,
    mntns_inum INTEGER,
    userns_inum INTEGER,
    pidns_inum INTEGER,
    ipcns_inum INTEGER,
    utsns_inum INTEGER,
    cgroupns_inum INTEGER,
    runtime_family TEXT,
    runtime_version TEXT,
    match_status TEXT NOT NULL DEFAULT 'kernel_only',
    attribution_skew_state TEXT,
    attribution_skew_ns INTEGER,
    is_shim_exec_child INTEGER NOT NULL DEFAULT 0 CHECK(is_shim_exec_child IN (0, 1)),
    delta_ticks_after_sandbox INTEGER,
    argv_json TEXT NOT NULL DEFAULT '[]',
    environ_json TEXT NOT NULL DEFAULT '[]',
    host_mounts_json TEXT NOT NULL DEFAULT '[]',
    exec_layer TEXT CHECK(exec_layer IS NULL OR exec_layer IN (
        'overlay_lower', 'overlay_upper', 'tmpfs', 'memfd', 'volume', 'unlinked', 'unknown'
    )),
    exec_backing_path TEXT,
    PRIMARY KEY (node_id, process_key)
) STRICT;

CREATE TABLE process_candidates (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    target_id TEXT NOT NULL,
    candidate_key TEXT NOT NULL,
    host_pid INTEGER NOT NULL,
    core_starttime_ticks INTEGER,
    kernel_process_key TEXT,
    kernel_starttime_ticks INTEGER,
    task_addr_be BLOB CHECK(task_addr_be IS NULL OR length(task_addr_be) = 8),
    candidate_status TEXT NOT NULL,
    basis TEXT NOT NULL,
    PRIMARY KEY (node_id, target_id, candidate_key)
) STRICT;

CREATE TABLE threads (
    node_id TEXT NOT NULL,
    process_key TEXT NOT NULL,
    tid INTEGER NOT NULL,
    task_addr_be BLOB CHECK(task_addr_be IS NULL OR length(task_addr_be) = 8),
    comm TEXT NOT NULL,
    state TEXT,
    on_cpu INTEGER NOT NULL DEFAULT 0 CHECK(on_cpu IN (0, 1)),
    syscall_nr INTEGER,
    syscall_name TEXT,
    syscall_ret INTEGER,
    arg0 INTEGER,
    arg1 INTEGER,
    arg2 INTEGER,
    arg3 INTEGER,
    arg4 INTEGER,
    arg5 INTEGER,
    rip_be BLOB CHECK(rip_be IS NULL OR length(rip_be) = 8),
    rsp_be BLOB CHECK(rsp_be IS NULL OR length(rsp_be) = 8),
    rbp_be BLOB CHECK(rbp_be IS NULL OR length(rbp_be) = 8),
    path_arg TEXT,
    argv_args_json TEXT,
    sockaddr_arg TEXT,
    frames_json TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (node_id, process_key, tid),
    FOREIGN KEY (node_id, process_key) REFERENCES processes(node_id, process_key) ON DELETE CASCADE
) STRICT;

CREATE TABLE vmas (
    node_id TEXT NOT NULL,
    process_key TEXT NOT NULL,
    start_va_be BLOB NOT NULL CHECK(length(start_va_be) = 8),
    end_va_be BLOB NOT NULL CHECK(length(end_va_be) = 8),
    perms TEXT NOT NULL,
    flags INTEGER NOT NULL DEFAULT 0,
    file_offset INTEGER NOT NULL DEFAULT 0,
    path TEXT,
    inode_addr_be BLOB CHECK(inode_addr_be IS NULL OR length(inode_addr_be) = 8),
    inode_number INTEGER,
    unlinked INTEGER NOT NULL DEFAULT 0 CHECK(unlinked IN (0, 1)),
    is_anonymous INTEGER NOT NULL DEFAULT 0 CHECK(is_anonymous IN (0, 1)),
    is_exec INTEGER NOT NULL DEFAULT 0 CHECK(is_exec IN (0, 1)),
    is_writable INTEGER NOT NULL DEFAULT 0 CHECK(is_writable IN (0, 1)),
    PRIMARY KEY (node_id, process_key, start_va_be),
    FOREIGN KEY (node_id, process_key) REFERENCES processes(node_id, process_key) ON DELETE CASCADE
) STRICT;

CREATE TABLE code_anomalies (
    anomaly_id INTEGER PRIMARY KEY,
    node_id TEXT NOT NULL,
    process_key TEXT NOT NULL,
    vma_start_va_be BLOB NOT NULL CHECK(length(vma_start_va_be) = 8),
    page_va_be BLOB NOT NULL CHECK(length(page_va_be) = 8),
    phys_addr_be BLOB CHECK(phys_addr_be IS NULL OR length(phys_addr_be) = 8),
    anomaly_kind TEXT NOT NULL,
    backing_path TEXT,
    byte_length INTEGER NOT NULL DEFAULT 0,
    diff_bytes INTEGER NOT NULL DEFAULT 0,
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    detail_json TEXT,
    FOREIGN KEY (node_id, process_key) REFERENCES processes(node_id, process_key) ON DELETE CASCADE
) STRICT;

CREATE TABLE namespaces (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    ns_kind TEXT NOT NULL CHECK(ns_kind IN ('net', 'mnt', 'pid', 'ipc', 'uts', 'user', 'cgroup')),
    ns_inum INTEGER NOT NULL,
    ns_addr_be BLOB CHECK(ns_addr_be IS NULL OR length(ns_addr_be) = 8),
    is_host_init INTEGER NOT NULL DEFAULT 0 CHECK(is_host_init IN (0, 1)),
    process_count INTEGER NOT NULL DEFAULT 0,
    owner_userns_inum INTEGER,
    detail_json TEXT,
    PRIMARY KEY (node_id, ns_kind, ns_inum)
) STRICT;

-- =============================================================================
-- 5. Files, IPC, Network & Host Access (11 tables)
-- =============================================================================

CREATE TABLE open_files (
    node_id TEXT NOT NULL,
    process_key TEXT NOT NULL,
    fd INTEGER NOT NULL,
    file_addr_be BLOB CHECK(file_addr_be IS NULL OR length(file_addr_be) = 8),
    kind TEXT NOT NULL,
    path TEXT NOT NULL,
    inode_addr_be BLOB CHECK(inode_addr_be IS NULL OR length(inode_addr_be) = 8),
    inode_number INTEGER,
    sk_addr_be BLOB CHECK(sk_addr_be IS NULL OR length(sk_addr_be) = 8),
    pipe_inode_addr_be BLOB CHECK(pipe_inode_addr_be IS NULL OR length(pipe_inode_addr_be) = 8),
    f_pos INTEGER,
    f_flags INTEGER,
    f_mode INTEGER,
    f_cred_uid INTEGER,
    close_on_exec INTEGER CHECK(close_on_exec IS NULL OR close_on_exec IN (0, 1)),
    filesystem_magic INTEGER,
    unlinked INTEGER CHECK(unlinked IS NULL OR unlinked IN (0, 1)),
    superblock_addr_be BLOB CHECK(superblock_addr_be IS NULL OR length(superblock_addr_be) = 8),
    mapping_addr_be BLOB CHECK(mapping_addr_be IS NULL OR length(mapping_addr_be) = 8),
    PRIMARY KEY (node_id, process_key, fd),
    FOREIGN KEY (node_id, process_key) REFERENCES processes(node_id, process_key) ON DELETE CASCADE
) STRICT;

CREATE TABLE files (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    file_id TEXT NOT NULL,
    path TEXT NOT NULL,
    fs_type TEXT NOT NULL,
    inode_addr_be BLOB CHECK(inode_addr_be IS NULL OR length(inode_addr_be) = 8),
    inode_number INTEGER,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    cached_pages INTEGER NOT NULL DEFAULT 0,
    cached_bytes INTEGER NOT NULL DEFAULT 0,
    unlinked INTEGER NOT NULL DEFAULT 0 CHECK(unlinked IN (0, 1)),
    status TEXT NOT NULL,
    sha256 TEXT,
    issues_json TEXT NOT NULL DEFAULT '[]',
    PRIMARY KEY (node_id, file_id)
) STRICT;

CREATE TABLE file_extents (
    node_id TEXT NOT NULL,
    file_id TEXT NOT NULL,
    file_offset INTEGER NOT NULL CHECK(file_offset >= 0),
    phys_addr_be BLOB NOT NULL CHECK(length(phys_addr_be) = 8),
    source_file_offset INTEGER,
    byte_length INTEGER NOT NULL CHECK(byte_length >= 0),
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    read_error TEXT,
    PRIMARY KEY (node_id, file_id, file_offset),
    FOREIGN KEY (node_id, file_id) REFERENCES files(node_id, file_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE pipes (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    pipe_inode_addr_be BLOB NOT NULL CHECK(length(pipe_inode_addr_be) = 8),
    inode_number INTEGER,
    ring_size INTEGER NOT NULL DEFAULT 0,
    head INTEGER NOT NULL DEFAULT 0,
    tail INTEGER NOT NULL DEFAULT 0,
    readers INTEGER NOT NULL DEFAULT 0,
    writers INTEGER NOT NULL DEFAULT 0,
    files INTEGER NOT NULL DEFAULT 0,
    unread_bytes INTEGER NOT NULL DEFAULT 0,
    unread_sha256 BLOB REFERENCES content_blobs(sha256),
    residual_bytes INTEGER NOT NULL DEFAULT 0,
    residual_sha256 BLOB REFERENCES content_blobs(sha256),
    preview_text TEXT,
    PRIMARY KEY (node_id, pipe_inode_addr_be)
) STRICT;

CREATE TABLE sockets (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    sock_addr_be BLOB NOT NULL CHECK(length(sock_addr_be) = 8),
    file_addr_be BLOB CHECK(file_addr_be IS NULL OR length(file_addr_be) = 8),
    inode_number INTEGER,
    netns_inum INTEGER,
    family TEXT NOT NULL,
    protocol TEXT NOT NULL,
    state TEXT NOT NULL,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    unix_path TEXT,
    peer_sk_addr_be BLOB CHECK(peer_sk_addr_be IS NULL OR length(peer_sk_addr_be) = 8),
    snd_nxt INTEGER,
    rcv_nxt INTEGER,
    snd_una INTEGER,
    copied_seq INTEGER,
    bytes_sent INTEGER,
    bytes_received INTEGER,
    segs_in INTEGER,
    segs_out INTEGER,
    lsndtime INTEGER,
    rcv_tstamp INTEGER,
    sk_err INTEGER,
    sk_err_soft INTEGER,
    sk_shutdown INTEGER,
    is_timewait INTEGER NOT NULL DEFAULT 0 CHECK(is_timewait IN (0, 1)),
    has_ktls INTEGER NOT NULL DEFAULT 0 CHECK(has_ktls IN (0, 1)),
    PRIMARY KEY (node_id, sock_addr_be)
) STRICT;

CREATE TABLE socket_owners (
    node_id TEXT NOT NULL,
    sock_addr_be BLOB NOT NULL CHECK(length(sock_addr_be) = 8),
    process_key TEXT NOT NULL,
    fd INTEGER NOT NULL DEFAULT -1,
    host_pid INTEGER NOT NULL,
    pod_uid TEXT,
    PRIMARY KEY (node_id, sock_addr_be, process_key, fd),
    FOREIGN KEY (node_id, sock_addr_be) REFERENCES sockets(node_id, sock_addr_be) ON DELETE CASCADE,
    FOREIGN KEY (node_id, process_key) REFERENCES processes(node_id, process_key) ON DELETE CASCADE
) STRICT;

CREATE TABLE socket_filters (
    node_id TEXT NOT NULL,
    sock_addr_be BLOB NOT NULL CHECK(length(sock_addr_be) = 8),
    filter_index INTEGER NOT NULL CHECK(filter_index >= 0),
    prog_addr_be BLOB CHECK(prog_addr_be IS NULL OR length(prog_addr_be) = 8),
    filter_kind TEXT NOT NULL,
    insn_count INTEGER NOT NULL DEFAULT 0,
    summary TEXT,
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    PRIMARY KEY (node_id, sock_addr_be, filter_index),
    FOREIGN KEY (node_id, sock_addr_be) REFERENCES sockets(node_id, sock_addr_be) ON DELETE CASCADE
) STRICT;

CREATE TABLE data_buffers (
    buffer_id INTEGER PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    buffer_kind TEXT NOT NULL CHECK(buffer_kind IN (
        'socket_skb', 'pipe_unread', 'pipe_residual', 'syscall_buf', 'tty_buf', 'stdio_buf', 'control_socket'
    )),
    direction TEXT NOT NULL CHECK(direction IN (
        'send', 'receive', 'peer_receive', 'retransmit', 'out_of_order', 'read', 'write', 'residual', 'unknown'
    )),
    temporal_state TEXT NOT NULL CHECK(temporal_state IN ('in_progress', 'retained', 'residual')),
    process_key TEXT,
    tid INTEGER,
    fd INTEGER,
    sock_addr_be BLOB CHECK(sock_addr_be IS NULL OR length(sock_addr_be) = 8),
    peer_sk_addr_be BLOB CHECK(peer_sk_addr_be IS NULL OR length(peer_sk_addr_be) = 8),
    pipe_inode_addr_be BLOB CHECK(pipe_inode_addr_be IS NULL OR length(pipe_inode_addr_be) = 8),
    skb_addr_be BLOB CHECK(skb_addr_be IS NULL OR length(skb_addr_be) = 8),
    buffer_va_be BLOB CHECK(buffer_va_be IS NULL OR length(buffer_va_be) = 8),
    phys_addr_be BLOB CHECK(phys_addr_be IS NULL OR length(phys_addr_be) = 8),
    source_file_offset INTEGER,
    tcp_seq INTEGER,
    consumed_bytes INTEGER NOT NULL DEFAULT 0,
    byte_length INTEGER NOT NULL CHECK(byte_length >= 0),
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    preview_text TEXT,
    parsed_json TEXT
) STRICT;

CREATE TABLE conntrack (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    ct_addr_be BLOB NOT NULL CHECK(length(ct_addr_be) = 8),
    netns_inum INTEGER,
    zone_id INTEGER NOT NULL DEFAULT 0,
    protocol TEXT NOT NULL,
    orig_src_ip TEXT NOT NULL,
    orig_src_port INTEGER NOT NULL,
    orig_dst_ip TEXT NOT NULL,
    orig_dst_port INTEGER NOT NULL,
    reply_src_ip TEXT NOT NULL,
    reply_src_port INTEGER NOT NULL,
    reply_dst_ip TEXT NOT NULL,
    reply_dst_port INTEGER NOT NULL,
    status_bits INTEGER NOT NULL DEFAULT 0,
    translated INTEGER NOT NULL DEFAULT 0 CHECK(translated IN (0, 1)),
    PRIMARY KEY (node_id, ct_addr_be)
) STRICT;

CREATE TABLE neighbors (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    neigh_addr_be BLOB NOT NULL CHECK(length(neigh_addr_be) = 8),
    netns_inum INTEGER,
    family TEXT NOT NULL DEFAULT 'AF_INET',
    ip_addr TEXT NOT NULL,
    mac_addr TEXT,
    dev_name TEXT,
    state TEXT,
    PRIMARY KEY (node_id, neigh_addr_be)
) STRICT;

CREATE TABLE host_accesses (
    access_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    process_key TEXT,
    host_pid INTEGER,
    host_tid INTEGER,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    container_id TEXT,
    access_kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    resource_path TEXT,
    host_path TEXT,
    devname TEXT,
    mount_flags_json TEXT,
    superblock_flags_json TEXT,
    basis TEXT NOT NULL,
    detail_json TEXT
) STRICT;

-- =============================================================================
-- 6. Kernel Remnants (2 tables)
-- =============================================================================

CREATE TABLE kernel_log (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    timestamp_ns INTEGER,
    level INTEGER,
    facility INTEGER,
    message TEXT NOT NULL,
    PRIMARY KEY (node_id, seq)
) STRICT;

CREATE TABLE carved_artifacts (
    carve_id INTEGER PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    artifact_kind TEXT NOT NULL,
    phys_addr_be BLOB CHECK(phys_addr_be IS NULL OR length(phys_addr_be) = 8),
    source_file_offset INTEGER,
    byte_length INTEGER NOT NULL DEFAULT 0,
    pod_uid TEXT,
    process_key TEXT,
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    preview_text TEXT,
    detail_json TEXT
) STRICT;

-- =============================================================================
-- 7. Language Runtimes & Resource Linkage (7 tables)
-- =============================================================================

CREATE TABLE code_units (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    target_id TEXT NOT NULL,
    unit_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    module_path TEXT,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    dialect TEXT,
    start_addr_be BLOB NOT NULL CHECK(length(start_addr_be) = 8),
    end_addr_be BLOB NOT NULL CHECK(length(end_addr_be) = 8),
    source_file TEXT,
    source_line INTEGER,
    status TEXT NOT NULL,
    cfg_closed INTEGER CHECK(cfg_closed IS NULL OR cfg_closed IN (0, 1)),
    detail_sha256 BLOB REFERENCES content_blobs(sha256),
    PRIMARY KEY (node_id, target_id, unit_id)
) STRICT;

CREATE TABLE code_edges (
    node_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    caller_unit_id TEXT NOT NULL,
    call_index INTEGER NOT NULL CHECK(call_index >= 0),
    pc_be BLOB NOT NULL CHECK(length(pc_be) = 8),
    callee_unit_id TEXT,
    callee_name TEXT,
    callee_addr_be BLOB CHECK(callee_addr_be IS NULL OR length(callee_addr_be) = 8),
    edge_kind TEXT NOT NULL,
    target_status TEXT NOT NULL,
    tail INTEGER NOT NULL DEFAULT 0 CHECK(tail IN (0, 1)),
    PRIMARY KEY (node_id, target_id, caller_unit_id, call_index),
    FOREIGN KEY (node_id, target_id, caller_unit_id)
        REFERENCES code_units(node_id, target_id, unit_id) ON DELETE CASCADE
) STRICT;

CREATE TABLE goroutines (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    target_id TEXT NOT NULL,
    goid INTEGER NOT NULL,
    g_addr_be BLOB CHECK(g_addr_be IS NULL OR length(g_addr_be) = 8),
    tid INTEGER,
    atomicstatus INTEGER,
    status_label TEXT,
    waitreason TEXT,
    top_func_name TEXT,
    top_pc_be BLOB CHECK(top_pc_be IS NULL OR length(top_pc_be) = 8),
    stack_lo_be BLOB CHECK(stack_lo_be IS NULL OR length(stack_lo_be) = 8),
    stack_hi_be BLOB CHECK(stack_hi_be IS NULL OR length(stack_hi_be) = 8),
    frame_count INTEGER NOT NULL DEFAULT 0,
    frames_json TEXT NOT NULL DEFAULT '[]'
) STRICT;

-- Distinguish runtime.g addresses while still accepting an addressless observation.
CREATE UNIQUE INDEX idx_goroutines_identity
ON goroutines(node_id, target_id, goid, COALESCE(g_addr_be, X''));

CREATE TABLE runtime_objects (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    target_id TEXT NOT NULL,
    object_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    addr_be BLOB CHECK(addr_be IS NULL OR length(addr_be) = 8),
    type_name TEXT NOT NULL,
    object_kind TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'general',
    is_boilerplate INTEGER NOT NULL DEFAULT 0 CHECK(is_boilerplate IN (0, 1)),
    status TEXT NOT NULL,
    summary_text TEXT,
    fields_json TEXT,
    PRIMARY KEY (node_id, target_id, object_id)
) STRICT;

CREATE TABLE runtime_roots (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    target_id TEXT NOT NULL,
    root_id TEXT NOT NULL,
    input_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    root_name TEXT,
    goroutine_addr_be BLOB CHECK(goroutine_addr_be IS NULL OR length(goroutine_addr_be) = 8),
    frame_index INTEGER,
    slot_addr_be BLOB NOT NULL CHECK(length(slot_addr_be) = 8),
    value_addr_be BLOB CHECK(value_addr_be IS NULL OR length(value_addr_be) = 8),
    func_name TEXT,
    raw_pc_be BLOB CHECK(raw_pc_be IS NULL OR length(raw_pc_be) = 8),
    status TEXT NOT NULL,
    target_object_id TEXT,
    basis TEXT NOT NULL,
    PRIMARY KEY (node_id, target_id, root_id)
) STRICT;

CREATE TABLE runtime_links (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    target_id TEXT NOT NULL,
    link_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    relationship TEXT NOT NULL,
    member_name TEXT,
    element_index INTEGER,
    status TEXT NOT NULL,
    basis TEXT NOT NULL,
    PRIMARY KEY (node_id, target_id, link_id)
) STRICT;

CREATE TABLE resource_bindings (
    binding_id INTEGER PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    target_id TEXT NOT NULL,
    process_key TEXT,
    runtime_family TEXT NOT NULL,
    object_id TEXT NOT NULL,
    handle_type TEXT NOT NULL,
    binding_kind TEXT NOT NULL,
    fd INTEGER,
    resource_kind TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    sock_addr_be BLOB CHECK(sock_addr_be IS NULL OR length(sock_addr_be) = 8),
    file_path TEXT,
    local_endpoint TEXT,
    remote_endpoint TEXT,
    basis TEXT NOT NULL
) STRICT;

-- =============================================================================
-- 8. Kubernetes, Credentials, Sessions, Peer Relations & Drift (7 tables)
-- =============================================================================

CREATE TABLE pods (
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    pod_uid TEXT NOT NULL,
    pod_name TEXT,
    pod_namespace TEXT,
    pod_ip TEXT,
    state TEXT NOT NULL,
    netns_inum INTEGER,
    mntns_inum INTEGER,
    pause_pid INTEGER,
    confidence TEXT NOT NULL,
    live_proc_count INTEGER NOT NULL DEFAULT 0,
    dead_proc_count INTEGER NOT NULL DEFAULT 0,
    target_count INTEGER NOT NULL DEFAULT 0,
    open_socket_count INTEGER NOT NULL DEFAULT 0,
    secret_count INTEGER NOT NULL DEFAULT 0,
    drift_count INTEGER NOT NULL DEFAULT 0,
    activity_count INTEGER NOT NULL DEFAULT 0,
    containers_json TEXT NOT NULL DEFAULT '[]',
    sources_json TEXT NOT NULL DEFAULT '[]',
    basis_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (node_id, pod_uid)
) STRICT;

CREATE TABLE secrets (
    secret_id TEXT PRIMARY KEY,
    secret_kind TEXT NOT NULL,
    key_or_label TEXT NOT NULL,
    sha256_prefix TEXT NOT NULL,
    raw_value TEXT NOT NULL,
    jwt_namespace TEXT,
    jwt_service_account TEXT,
    jwt_pod_name TEXT,
    jwt_pod_uid TEXT,
    jwt_issuer TEXT,
    jwt_exp INTEGER,
    jwt_nbf INTEGER,
    origin_node_id TEXT REFERENCES capture_nodes(node_id) ON DELETE SET NULL,
    origin_pod_uid TEXT,
    origin_pod_name TEXT,
    sighting_count INTEGER NOT NULL DEFAULT 0,
    cross_pod_spread INTEGER NOT NULL DEFAULT 0 CHECK(cross_pod_spread IN (0, 1)),
    cross_node_spread INTEGER NOT NULL DEFAULT 0 CHECK(cross_node_spread IN (0, 1)),
    holder_mismatch INTEGER NOT NULL DEFAULT 0 CHECK(holder_mismatch IN (0, 1)),
    findings_json TEXT NOT NULL DEFAULT '[]',
    basis_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE secret_sightings (
    sighting_id INTEGER PRIMARY KEY,
    secret_id TEXT NOT NULL REFERENCES secrets(secret_id) ON DELETE CASCADE,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    process_key TEXT,
    host_pid INTEGER,
    comm TEXT,
    location_kind TEXT NOT NULL,
    address_or_path TEXT,
    is_origin_pod INTEGER NOT NULL DEFAULT 0 CHECK(is_origin_pod IN (0, 1)),
    claim_time_state TEXT,
    context_preview TEXT,
    findings_json TEXT NOT NULL DEFAULT '[]'
) STRICT;

CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    process_key TEXT,
    target_id TEXT,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    host_pid INTEGER,
    comm TEXT,
    source_kind TEXT NOT NULL,
    protocol TEXT NOT NULL,
    direction TEXT NOT NULL,
    temporal_state TEXT NOT NULL CHECK(temporal_state IN ('in_progress', 'retained', 'residual')),
    fd INTEGER,
    sock_addr_be BLOB CHECK(sock_addr_be IS NULL OR length(sock_addr_be) = 8),
    local_endpoint TEXT,
    remote_endpoint TEXT,
    method TEXT,
    host_header TEXT,
    path_or_uri TEXT,
    status_code INTEGER,
    tls_sni TEXT,
    tls_cipher TEXT,
    decrypted INTEGER NOT NULL DEFAULT 0 CHECK(decrypted IN (0, 1)),
    byte_length INTEGER NOT NULL DEFAULT 0,
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    preview_text TEXT,
    detail_json TEXT
) STRICT;

CREATE TABLE peer_relations (
    relation_id TEXT PRIMARY KEY,
    relation_kind TEXT NOT NULL,
    tier TEXT NOT NULL,
    flow_category TEXT NOT NULL DEFAULT 'workload',
    src_node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    src_pod_uid TEXT,
    src_pod_name TEXT,
    src_process_key TEXT,
    src_pid INTEGER,
    src_endpoint TEXT NOT NULL,
    dst_node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    dst_pod_uid TEXT,
    dst_pod_name TEXT,
    dst_process_key TEXT,
    dst_pid INTEGER,
    dst_endpoint TEXT NOT NULL,
    service_vip TEXT,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    state TEXT,
    observed_at TEXT,
    observed_clock_domain TEXT,
    confidence TEXT NOT NULL,
    basis_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE drift_files (
    drift_id TEXT PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    pod_uid TEXT,
    pod_name TEXT,
    pod_namespace TEXT,
    process_key TEXT,
    host_pid INTEGER,
    drift_kind TEXT NOT NULL,
    backing_source TEXT NOT NULL,
    file_id TEXT,
    path TEXT NOT NULL,
    fs_type TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    recovered_bytes INTEGER NOT NULL DEFAULT 0,
    unlinked INTEGER NOT NULL DEFAULT 0 CHECK(unlinked IN (0, 1)),
    sha256 TEXT,
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    decrypted_sha256 BLOB REFERENCES content_blobs(sha256),
    decrypt_basis TEXT,
    preview_text TEXT,
    basis_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE replica_differences (
    diff_id INTEGER PRIMARY KEY,
    workload_stem TEXT NOT NULL,
    baseline_node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    baseline_pod_uid TEXT NOT NULL,
    baseline_pod_name TEXT,
    candidate_node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    candidate_pod_uid TEXT NOT NULL,
    candidate_pod_name TEXT,
    diff_category TEXT NOT NULL CHECK(diff_category IN (
        'process', 'drift', 'network', 'runtime_object', 'goroutine', 'secret'
    )),
    severity TEXT NOT NULL,
    summary TEXT NOT NULL,
    detail_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

-- =============================================================================
-- 9. Indicators & Provenance Activities (3 tables)
-- =============================================================================

CREATE TABLE indicators (
    indicator_id INTEGER PRIMARY KEY,
    indicator_kind TEXT NOT NULL CHECK(indicator_kind IN ('ip', 'domain', 'url', 'sha256')),
    indicator_value TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    pod_uid TEXT,
    process_key TEXT,
    host_pid INTEGER,
    source_table TEXT NOT NULL,
    source_key TEXT NOT NULL,
    file_path TEXT,
    recovered_bytes INTEGER,
    size_bytes INTEGER,
    hash_coverage TEXT
) STRICT;

CREATE TABLE activities (
    activity_id INTEGER PRIMARY KEY,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    dst_node_id TEXT REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    subject_kind TEXT NOT NULL CHECK(subject_kind IN ('process', 'unknown')),
    subject_id TEXT NOT NULL,
    subject_label TEXT NOT NULL,
    subject_pod_uid TEXT,
    verb TEXT NOT NULL CHECK(verb IN (
        'start', 'close', 'clone',
        'open', 'exec', 'read', 'write',
        'send', 'receive'
    )),
    object_kind TEXT NOT NULL CHECK(object_kind IN (
        'process', 'pod', 'file', 'pipe', 'socket', 'endpoint', 'tty'
    )),
    object_id TEXT NOT NULL,
    object_label TEXT NOT NULL,
    object_pod_uid TEXT,
    temporal_state TEXT NOT NULL CHECK(temporal_state IN ('in_progress', 'retained', 'residual')),
    certainty TEXT NOT NULL CHECK(certainty IN ('observed', 'derived')),
    basis TEXT NOT NULL,
    order_ns INTEGER,
    time_basis TEXT,
    data_buffer_id INTEGER REFERENCES data_buffers(buffer_id) ON DELETE SET NULL,
    session_id TEXT REFERENCES sessions(session_id) ON DELETE SET NULL,
    content_sha256 BLOB REFERENCES content_blobs(sha256),
    data_bytes INTEGER,
    data_preview TEXT,
    detail_json TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE activity_evidence (
    activity_id INTEGER NOT NULL REFERENCES activities(activity_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL CHECK(ordinal >= 0),
    source_table TEXT NOT NULL,
    source_key TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES capture_nodes(node_id) ON DELETE CASCADE,
    input_id TEXT,
    address_be BLOB CHECK(address_be IS NULL OR length(address_be) = 8),
    file_offset INTEGER,
    byte_length INTEGER,
    PRIMARY KEY (activity_id, ordinal)
) STRICT;

-- =============================================================================
-- Covering & Query Indexes
-- =============================================================================

CREATE INDEX idx_inputs_target ON inputs(node_id, target_id) WHERE target_id IS NOT NULL;
CREATE INDEX idx_diagnostics_node ON diagnostics(node_id, severity);
CREATE INDEX idx_coverage_node ON coverage(node_id, subsystem);
CREATE INDEX idx_memory_regions_addr ON memory_regions(node_id, input_id, start_addr_be);
CREATE INDEX idx_memory_extents_sha ON memory_extents(content_sha256) WHERE content_sha256 IS NOT NULL;
CREATE INDEX idx_elf_threads_tid ON elf_threads(node_id, input_id, tid);
CREATE INDEX idx_kernel_structures_owner ON kernel_structures(node_id, owner_kind, owner_key);
CREATE INDEX idx_kernel_field_reads_ptr ON kernel_field_reads(node_id, pointer_target_be) WHERE pointer_target_be IS NOT NULL;
CREATE INDEX idx_processes_pid ON processes(node_id, host_pid);
CREATE INDEX idx_processes_pod ON processes(node_id, pod_uid) WHERE pod_uid IS NOT NULL;
CREATE INDEX idx_processes_target ON processes(node_id, target_id) WHERE target_id IS NOT NULL;
CREATE INDEX idx_processes_lifecycle ON processes(node_id, lifecycle);
CREATE INDEX idx_processes_parent ON processes(node_id, parent_process_key) WHERE parent_process_key IS NOT NULL;
CREATE INDEX idx_threads_syscall ON threads(node_id, syscall_name) WHERE syscall_name IS NOT NULL;
CREATE INDEX idx_vmas_exec ON vmas(node_id, process_key) WHERE is_exec = 1;
CREATE INDEX idx_code_anomalies_proc ON code_anomalies(node_id, process_key);
CREATE INDEX idx_open_files_sk ON open_files(node_id, sk_addr_be) WHERE sk_addr_be IS NOT NULL;
CREATE INDEX idx_open_files_pipe ON open_files(node_id, pipe_inode_addr_be) WHERE pipe_inode_addr_be IS NOT NULL;
CREATE INDEX idx_open_files_path ON open_files(node_id, path);
CREATE INDEX idx_files_path ON files(node_id, path);
CREATE INDEX idx_files_inode ON files(node_id, inode_addr_be) WHERE inode_addr_be IS NOT NULL;
CREATE INDEX idx_sockets_state ON sockets(node_id, protocol, state);
CREATE INDEX idx_sockets_endpoints ON sockets(node_id, src_ip, src_port, dst_ip, dst_port);
CREATE INDEX idx_sockets_peer ON sockets(node_id, peer_sk_addr_be) WHERE peer_sk_addr_be IS NOT NULL;
CREATE INDEX idx_socket_owners_proc ON socket_owners(node_id, process_key);
CREATE INDEX idx_socket_owners_pod ON socket_owners(node_id, pod_uid) WHERE pod_uid IS NOT NULL;
CREATE INDEX idx_data_buffers_proc ON data_buffers(node_id, process_key);
CREATE INDEX idx_data_buffers_sock ON data_buffers(node_id, sock_addr_be) WHERE sock_addr_be IS NOT NULL;
CREATE INDEX idx_data_buffers_pipe ON data_buffers(node_id, pipe_inode_addr_be) WHERE pipe_inode_addr_be IS NOT NULL;
CREATE INDEX idx_conntrack_orig ON conntrack(node_id, orig_src_ip, orig_src_port, orig_dst_ip, orig_dst_port);
CREATE INDEX idx_host_accesses_pod ON host_accesses(node_id, pod_uid);
CREATE INDEX idx_host_accesses_proc ON host_accesses(node_id, process_key);
CREATE INDEX idx_code_units_name ON code_units(node_id, target_id, name);
CREATE INDEX idx_code_units_addr ON code_units(node_id, target_id, start_addr_be);
CREATE INDEX idx_code_edges_callee ON code_edges(node_id, target_id, callee_unit_id) WHERE callee_unit_id IS NOT NULL;
CREATE INDEX idx_goroutines_status ON goroutines(node_id, target_id, status_label);
CREATE INDEX idx_runtime_objects_cat ON runtime_objects(node_id, target_id, is_boilerplate, category);
CREATE INDEX idx_runtime_objects_type ON runtime_objects(node_id, type_name);
CREATE INDEX idx_runtime_roots_obj ON runtime_roots(node_id, target_id, target_object_id) WHERE target_object_id IS NOT NULL;
CREATE INDEX idx_runtime_links_src ON runtime_links(node_id, target_id, source_id);
CREATE INDEX idx_runtime_links_dst ON runtime_links(node_id, target_id, dst_id);
CREATE INDEX idx_resource_bindings_proc ON resource_bindings(node_id, process_key);
CREATE INDEX idx_resource_bindings_obj ON resource_bindings(node_id, target_id, object_id);
CREATE INDEX idx_pods_name ON pods(pod_namespace, pod_name);
CREATE INDEX idx_pods_ip ON pods(pod_ip) WHERE pod_ip IS NOT NULL;
CREATE INDEX idx_secrets_kind ON secrets(secret_kind, holder_mismatch, cross_pod_spread);
CREATE INDEX idx_secret_sightings_secret ON secret_sightings(secret_id);
CREATE INDEX idx_secret_sightings_pod ON secret_sightings(node_id, pod_uid);
CREATE INDEX idx_sessions_proc ON sessions(node_id, process_key);
CREATE INDEX idx_sessions_pod ON sessions(node_id, pod_uid);
CREATE INDEX idx_sessions_proto ON sessions(protocol, direction);
CREATE INDEX idx_sessions_sock ON sessions(node_id, sock_addr_be) WHERE sock_addr_be IS NOT NULL;
CREATE INDEX idx_peer_relations_src ON peer_relations(src_node_id, src_pod_uid);
CREATE INDEX idx_peer_relations_dst ON peer_relations(dst_node_id, dst_pod_uid);
CREATE INDEX idx_drift_files_pod ON drift_files(node_id, pod_uid);
CREATE INDEX idx_drift_files_kind ON drift_files(node_id, drift_kind);
CREATE INDEX idx_replica_differences_stem ON replica_differences(workload_stem, candidate_pod_uid);
CREATE INDEX idx_indicators_kind_val ON indicators(indicator_kind, indicator_value);
CREATE INDEX idx_activities_node_verb ON activities(node_id, verb, temporal_state);
CREATE INDEX idx_activities_subject ON activities(node_id, subject_kind, subject_id);
CREATE INDEX idx_activities_object ON activities(object_kind, object_id);
CREATE INDEX idx_activities_pods ON activities(subject_pod_uid, object_pod_uid);
CREATE INDEX idx_activities_order ON activities(temporal_state, order_ns);
CREATE INDEX idx_activity_evidence_src ON activity_evidence(source_table, source_key);

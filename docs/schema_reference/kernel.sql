-- Kernel and file-recovery results in the same catalog as schema.sql.
PRAGMA foreign_keys = ON;
BEGIN;

CREATE TABLE kernel_context (
    capture_id INTEGER PRIMARY KEY REFERENCES capture,
    lime_input_id INTEGER NOT NULL REFERENCES source_input,
    isf_input_id INTEGER NOT NULL REFERENCES source_input,
    kernel_release TEXT,
    root_pgt_be BLOB CHECK (length(root_pgt_be) = 8),
    kaslr_slide_be BLOB CHECK (length(kaslr_slide_be) = 8),
    capture_policy TEXT,
    policy_json TEXT CHECK (json_type(policy_json) = 'object')
) STRICT;

CREATE TRIGGER kernel_context_inputs BEFORE INSERT ON kernel_context
WHEN NOT EXISTS (
    SELECT 1 FROM source_input d JOIN source_input s ON d.capture_id = s.capture_id
    WHERE d.input_id = NEW.lime_input_id AND s.input_id = NEW.isf_input_id
    AND d.capture_id = NEW.capture_id AND d.kind = 'lime' AND s.kind = 'isf'
)
BEGIN SELECT RAISE(ABORT, 'kernel context requires LiME and ISF in its capture'); END;

CREATE TABLE kernel_process_detail (
    obs_id INTEGER PRIMARY KEY REFERENCES process_observation,
    host_tgid INTEGER,
    task_address_be BLOB CHECK (length(task_address_be) = 8),
    state TEXT,
    exe_path TEXT,
    exe_unlinked INTEGER CHECK (exe_unlinked IN (0,1)),
    command_line TEXT,
    environment_json TEXT CHECK (json_type(environment_json) IN ('object','array')),
    credentials_json TEXT CHECK (json_type(credentials_json) = 'object'),
    core_input_id INTEGER REFERENCES source_input
) STRICT;

CREATE TABLE kernel_thread (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    process_obs_id INTEGER NOT NULL REFERENCES process_observation,
    tid INTEGER NOT NULL CHECK (tid > 0),
    state TEXT,
    task_address_be BLOB CHECK (length(task_address_be) = 8),
    registers_json TEXT CHECK (json_type(registers_json) = 'object'),
    UNIQUE (process_obs_id, tid)
) STRICT;

CREATE TABLE kernel_memory_range (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    process_obs_id INTEGER REFERENCES process_observation,
    range_kind TEXT NOT NULL,
    address_space TEXT NOT NULL,
    start_be BLOB NOT NULL CHECK (length(start_be) = 8),
    end_be BLOB NOT NULL CHECK (length(end_be) = 8 AND end_be > start_be),
    permissions TEXT,
    flags INTEGER,
    inode_obs_id INTEGER REFERENCES kernel_inode,
    file_path TEXT,
    path_basis TEXT,
    read_state TEXT
) STRICT;
CREATE INDEX kernel_range_owner ON kernel_memory_range(process_obs_id, start_be, obs_id);

CREATE TABLE kernel_thread_activity (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    thread_obs_id INTEGER NOT NULL REFERENCES kernel_thread,
    syscall_name TEXT,
    syscall_status TEXT,
    saved_pc_be BLOB CHECK (length(saved_pc_be) = 8),
    saved_sp_be BLOB CHECK (length(saved_sp_be) = 8),
    range_obs_id INTEGER REFERENCES kernel_memory_range,
    fd_obs_id INTEGER REFERENCES fd_observation,
    backing_status TEXT,
    arguments_json TEXT CHECK (json_type(arguments_json) IN ('object','array'))
) STRICT;
CREATE INDEX kernel_activity_thread ON kernel_thread_activity(thread_obs_id, obs_id);

CREATE TABLE kernel_syscall_buffer (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    activity_obs_id INTEGER NOT NULL REFERENCES kernel_thread_activity,
    role TEXT NOT NULL,
    argument_key TEXT,
    buffer_address_be BLOB CHECK (length(buffer_address_be) = 8),
    requested_bytes INTEGER CHECK (requested_bytes >= 0),
    recovered_bytes INTEGER CHECK (recovered_bytes >= 0),
    data_span_id INTEGER REFERENCES source_span,
    read_state TEXT NOT NULL
) STRICT;

CREATE TABLE kernel_inode (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    inode_address_be BLOB CHECK (length(inode_address_be) = 8),
    inode_number TEXT,
    fs_kind TEXT,
    filesystem_key TEXT,
    link_count INTEGER CHECK (link_count >= 0),
    size_bytes INTEGER CHECK (size_bytes >= 0),
    cached_pages INTEGER CHECK (cached_pages >= 0),
    vfs_state TEXT,
    is_elf INTEGER CHECK (is_elf IN (0,1))
) STRICT;
CREATE INDEX kernel_inode_address ON kernel_inode(inode_address_be, obs_id);

CREATE TABLE kernel_file (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    inode_obs_id INTEGER REFERENCES kernel_inode,
    file_key TEXT NOT NULL,
    dentry_address_be BLOB CHECK (length(dentry_address_be) = 8),
    file_address_be BLOB CHECK (length(file_address_be) = 8),
    path TEXT,
    backing_source TEXT,
    file_state TEXT,
    mode TEXT,
    detached INTEGER CHECK (detached IN (0,1))
) STRICT;
CREATE INDEX kernel_file_path ON kernel_file(path, obs_id);

-- Multiple recoveries of a file may cover different ranges or sources.
CREATE TABLE file_recovery (
    recovery_id INTEGER PRIMARY KEY,
    file_obs_id INTEGER REFERENCES kernel_file,
    source_obs_id INTEGER NOT NULL REFERENCES observation,
    recovery_kind TEXT NOT NULL,
    logical_size INTEGER CHECK (logical_size >= 0),
    recovered_size INTEGER NOT NULL CHECK (recovered_size >= 0),
    content_sha256 BLOB CHECK (length(content_sha256) = 32),
    hash_coverage TEXT NOT NULL CHECK (hash_coverage IN ('complete','partial','unavailable')),
    status TEXT NOT NULL,
    CHECK (recovered_size <= logical_size),
    CHECK ((content_sha256 IS NULL) = (hash_coverage = 'unavailable'))
) STRICT;
CREATE INDEX file_recovery_by_file ON file_recovery(file_obs_id, recovery_id);

CREATE TABLE file_recovery_extent (
    recovery_id INTEGER NOT NULL REFERENCES file_recovery,
    file_offset INTEGER NOT NULL CHECK (file_offset >= 0),
    extent_index INTEGER NOT NULL CHECK (extent_index >= 0),
    address_be BLOB CHECK (length(address_be) = 8),
    length_bytes INTEGER NOT NULL CHECK (length_bytes > 0),
    data_span_id INTEGER REFERENCES source_span,
    gap_reason TEXT,
    CHECK ((data_span_id IS NULL) <> (gap_reason IS NULL)),
    PRIMARY KEY (recovery_id, file_offset, extent_index)
) STRICT, WITHOUT ROWID;

CREATE TABLE file_drift (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    subject_obs_id INTEGER NOT NULL REFERENCES observation,
    file_obs_id INTEGER REFERENCES kernel_file,
    recovery_id INTEGER REFERENCES file_recovery,
    path TEXT NOT NULL,
    drift_kind TEXT NOT NULL,
    backing_source TEXT NOT NULL,
    executable INTEGER CHECK (executable IN (0,1)),
    elf_classification TEXT,
    reconstructed_unit_count INTEGER NOT NULL CHECK (reconstructed_unit_count >= 0),
    preview_text TEXT
) STRICT;
CREATE INDEX file_drift_subject ON file_drift(subject_obs_id, drift_kind, relation_id);
CREATE INDEX file_drift_path ON file_drift(path, relation_id);

CREATE TABLE kernel_conntrack (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    ct_address_be BLOB CHECK (length(ct_address_be) = 8),
    netns_key TEXT,
    protocol TEXT,
    zone INTEGER,
    status_bits INTEGER,
    original_source_id INTEGER REFERENCES endpoint_observation,
    original_destination_id INTEGER REFERENCES endpoint_observation,
    reply_source_id INTEGER REFERENCES endpoint_observation,
    reply_destination_id INTEGER REFERENCES endpoint_observation,
    socket_obs_id INTEGER REFERENCES socket_observation
) STRICT;
CREATE INDEX conntrack_original ON kernel_conntrack(original_source_id, original_destination_id, obs_id);
CREATE INDEX conntrack_reply ON kernel_conntrack(reply_source_id, reply_destination_id, obs_id);

CREATE TABLE kernel_socket_counters (
    obs_id INTEGER PRIMARY KEY REFERENCES socket_observation,
    receive_unread_bytes INTEGER,
    send_not_sent_bytes INTEGER,
    send_unacknowledged_bytes INTEGER,
    peer_receive_window_bytes INTEGER,
    queued_bytes INTEGER,
    copied_seq INTEGER,
    rcv_nxt INTEGER,
    write_seq INTEGER,
    snd_nxt INTEGER,
    snd_una INTEGER,
    snd_wnd INTEGER,
    packets_out INTEGER,
    payload_recovered_bytes INTEGER,
    payload_status TEXT
) STRICT;

CREATE TABLE kernel_socket_queue_piece (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    socket_obs_id INTEGER NOT NULL REFERENCES socket_observation,
    direction TEXT NOT NULL,
    piece_index INTEGER NOT NULL CHECK (piece_index >= 0),
    sequence INTEGER,
    data_span_id INTEGER REFERENCES source_span,
    status TEXT NOT NULL,
    UNIQUE (socket_obs_id, direction, piece_index)
) STRICT;

CREATE TABLE kernel_time_wait (
    obs_id INTEGER PRIMARY KEY REFERENCES socket_observation,
    substate INTEGER,
    receive_next INTEGER,
    send_next INTEGER
) STRICT;

CREATE TABLE kernel_neighbor (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    endpoint_obs_id INTEGER NOT NULL REFERENCES endpoint_observation,
    mac_address TEXT,
    interface TEXT,
    nud_state TEXT,
    neighbor_address_be BLOB CHECK (length(neighbor_address_be) = 8),
    net_device_address_be BLOB CHECK (length(net_device_address_be) = 8)
) STRICT;

CREATE TABLE kernel_printk (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    sequence INTEGER,
    level INTEGER,
    facility INTEGER,
    message TEXT NOT NULL
) STRICT;

CREATE TABLE kernel_residual_task (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    task_address_be BLOB NOT NULL CHECK (length(task_address_be) = 8),
    host_pid INTEGER,
    host_tgid INTEGER,
    start_boottime_ns INTEGER,
    comm TEXT,
    state TEXT,
    exit_code INTEGER,
    parent_comm TEXT,
    cgroup_path TEXT,
    spoofed_kthread INTEGER CHECK (spoofed_kthread IN (0,1))
) STRICT;

CREATE TABLE kernel_residual_namespace (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    nsproxy_address_be BLOB NOT NULL CHECK (length(nsproxy_address_be) = 8),
    nodename TEXT,
    netns_inum INTEGER,
    mntns_inum INTEGER,
    state TEXT
) STRICT;

CREATE TABLE kernel_code_anomaly (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    process_obs_id INTEGER NOT NULL REFERENCES process_observation,
    range_obs_id INTEGER REFERENCES kernel_memory_range,
    anomaly_kind TEXT NOT NULL,
    modified_pages INTEGER CHECK (modified_pages >= 0),
    sample_span_id INTEGER REFERENCES source_span
) STRICT;

CREATE TABLE kernel_tty (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    tty_address_be BLOB CHECK (length(tty_address_be) = 8),
    tty_name TEXT NOT NULL,
    driver_name TEXT,
    index_number INTEGER,
    process_group_pid INTEGER,
    session_pid INTEGER,
    recovered_bytes INTEGER CHECK (recovered_bytes >= 0)
) STRICT;

CREATE TABLE kernel_tty_buffer (
    tty_obs_id INTEGER NOT NULL REFERENCES kernel_tty,
    buffer_kind TEXT NOT NULL,
    data_span_id INTEGER REFERENCES source_span,
    text_value TEXT,
    state TEXT NOT NULL,
    PRIMARY KEY (tty_obs_id, buffer_kind)
) STRICT, WITHOUT ROWID;

CREATE TABLE kernel_carved_record (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    artifact_kind TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    path_or_address TEXT,
    text_preview TEXT,
    payload_span_id INTEGER REFERENCES source_span
) STRICT;
CREATE INDEX kernel_carved_kind ON kernel_carved_record(artifact_kind, obs_id);

CREATE TABLE kernel_layout (
    layout_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL REFERENCES kernel_context,
    type_key TEXT NOT NULL,
    abi TEXT NOT NULL,
    layout_digest BLOB NOT NULL CHECK (length(layout_digest) = 32),
    bit_size INTEGER CHECK (bit_size >= 0),
    byte_order TEXT NOT NULL CHECK (byte_order IN ('little','big')),
    UNIQUE (capture_id, type_key, abi, layout_digest)
) STRICT;

CREATE TABLE kernel_layout_member (
    layout_id INTEGER NOT NULL REFERENCES kernel_layout,
    member_key TEXT NOT NULL,
    type_name TEXT NOT NULL,
    bit_offset INTEGER CHECK (bit_offset >= 0),
    bit_width INTEGER CHECK (bit_width >= 0),
    PRIMARY KEY (layout_id, member_key)
) STRICT, WITHOUT ROWID;

CREATE TABLE kernel_structure (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    layout_id INTEGER NOT NULL REFERENCES kernel_layout,
    address_space TEXT NOT NULL,
    owner_key TEXT NOT NULL,
    address_be BLOB NOT NULL CHECK (length(address_be) = 8),
    available_bytes INTEGER NOT NULL CHECK (available_bytes >= 0),
    UNIQUE (obs_id, layout_id)
) STRICT;
CREATE INDEX kernel_structure_lookup ON kernel_structure(address_be, layout_id, owner_key);

CREATE TABLE kernel_member_value (
    structure_obs_id INTEGER NOT NULL,
    layout_id INTEGER NOT NULL,
    member_key TEXT NOT NULL,
    element_path TEXT NOT NULL DEFAULT '',
    value_json TEXT CHECK (json_valid(value_json)),
    value_bytes BLOB,
    data_span_id INTEGER REFERENCES source_span,
    missing_reason TEXT,
    CHECK ((value_json IS NOT NULL) + (value_bytes IS NOT NULL) + (missing_reason IS NOT NULL) = 1),
    CHECK (missing_reason IS NOT NULL OR data_span_id IS NOT NULL),
    PRIMARY KEY (structure_obs_id, member_key, element_path),
    FOREIGN KEY (structure_obs_id, layout_id) REFERENCES kernel_structure(obs_id, layout_id),
    FOREIGN KEY (layout_id, member_key) REFERENCES kernel_layout_member(layout_id, member_key)
) STRICT, WITHOUT ROWID;

COMMIT;

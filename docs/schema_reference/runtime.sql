-- Install after schema.sql in the same analysis.db. All rows are written by analyze.
BEGIN;

CREATE UNIQUE INDEX runtime_observation_snapshot_key ON runtime_observation(obs_id, runtime_snapshot_id, kind);
CREATE INDEX runtime_observation_by_address ON runtime_observation(runtime_snapshot_id, kind, address_be, obs_id);

CREATE TABLE runtime_analysis (
    runtime_snapshot_id INTEGER PRIMARY KEY REFERENCES runtime_snapshot,
    target_key TEXT NOT NULL,
    identity_status TEXT NOT NULL,
    analysis_status TEXT NOT NULL,
    profile_key TEXT,
    identity_span_id INTEGER REFERENCES source_span
) STRICT;
CREATE INDEX runtime_analysis_by_target ON runtime_analysis(target_key, runtime_snapshot_id);

CREATE TABLE runtime_capability (
    runtime_snapshot_id INTEGER NOT NULL REFERENCES runtime_snapshot,
    feature TEXT NOT NULL,
    status TEXT NOT NULL,
    reason_code TEXT,
    PRIMARY KEY (runtime_snapshot_id, feature)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_issue (
    issue_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL REFERENCES runtime_snapshot,
    code TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    span_id INTEGER REFERENCES source_span
) STRICT;
CREATE INDEX runtime_issue_by_snapshot ON runtime_issue(runtime_snapshot_id, issue_id);

-- For runtime events and specialized records without their own columns, retain the decoded
-- object in observation_detail and the original byte ranges in observation_evidence.
CREATE TABLE runtime_record (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'runtime_record' CHECK (kind = 'runtime_record'),
    runtime_snapshot_id INTEGER NOT NULL REFERENCES runtime_snapshot,
    record_key TEXT NOT NULL,
    record_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    FOREIGN KEY (obs_id, kind) REFERENCES observation(obs_id, kind),
    UNIQUE (obs_id, runtime_snapshot_id),
    UNIQUE (runtime_snapshot_id, record_key)
) STRICT;
CREATE INDEX runtime_record_by_kind ON runtime_record(runtime_snapshot_id, record_kind, obs_id);

CREATE TABLE runtime_section (
    runtime_snapshot_id INTEGER NOT NULL REFERENCES runtime_snapshot,
    section TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    record_obs_id INTEGER,
    status TEXT NOT NULL,
    FOREIGN KEY (record_obs_id, runtime_snapshot_id) REFERENCES runtime_record(obs_id, runtime_snapshot_id),
    PRIMARY KEY (runtime_snapshot_id, section, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_process_arg (
    runtime_snapshot_id INTEGER NOT NULL REFERENCES runtime_snapshot,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    value_text TEXT,
    value_span_id INTEGER REFERENCES source_span,
    status TEXT NOT NULL,
    PRIMARY KEY (runtime_snapshot_id, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_environment (
    runtime_snapshot_id INTEGER NOT NULL REFERENCES runtime_snapshot,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    name TEXT NOT NULL,
    value_text TEXT,
    value_span_id INTEGER REFERENCES source_span,
    status TEXT NOT NULL,
    PRIMARY KEY (runtime_snapshot_id, ordinal)
) STRICT, WITHOUT ROWID;
CREATE INDEX runtime_environment_by_name ON runtime_environment(runtime_snapshot_id, name, ordinal);

CREATE TABLE runtime_mapping (
    mapping_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL REFERENCES runtime_snapshot,
    address_start_be BLOB NOT NULL CHECK (length(address_start_be) = 8),
    address_end_be BLOB NOT NULL CHECK (length(address_end_be) = 8 AND address_end_be > address_start_be),
    path TEXT,
    permissions TEXT,
    backing_offset INTEGER CHECK (backing_offset >= 0),
    source_span_id INTEGER REFERENCES source_span,
    status TEXT NOT NULL
) STRICT;
CREATE INDEX runtime_mapping_by_address ON runtime_mapping(runtime_snapshot_id, address_start_be, address_end_be);

CREATE TABLE runtime_thread_context (
    obs_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL,
    thread_id INTEGER CHECK (thread_id > 0),
    note_ordinal INTEGER CHECK (note_ordinal >= 0),
    architecture TEXT NOT NULL,
    pc_be BLOB CHECK (length(pc_be) = 8),
    sp_be BLOB CHECK (length(sp_be) = 8),
    status TEXT NOT NULL,
    FOREIGN KEY (obs_id, runtime_snapshot_id) REFERENCES runtime_record(obs_id, runtime_snapshot_id),
    UNIQUE (obs_id, runtime_snapshot_id)
) STRICT;
CREATE INDEX runtime_thread_by_id ON runtime_thread_context(runtime_snapshot_id, thread_id, obs_id);

CREATE TABLE runtime_register (
    thread_obs_id INTEGER NOT NULL REFERENCES runtime_thread_context,
    register_name TEXT NOT NULL,
    value_be BLOB CHECK (length(value_be) > 0),
    value_span_id INTEGER REFERENCES source_span,
    status TEXT NOT NULL,
    PRIMARY KEY (thread_obs_id, register_name)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_goroutine (
    obs_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'goroutine' CHECK (kind = 'goroutine'),
    goid TEXT,
    numeric_status INTEGER,
    status_label TEXT,
    wait_reason TEXT,
    top_function TEXT,
    top_pc_be BLOB CHECK (length(top_pc_be) = 8),
    stack_lo_be BLOB CHECK (length(stack_lo_be) = 8),
    stack_hi_be BLOB CHECK (length(stack_hi_be) = 8 AND stack_hi_be >= stack_lo_be),
    frame_count INTEGER NOT NULL CHECK (frame_count >= 0),
    FOREIGN KEY (obs_id, runtime_snapshot_id, kind) REFERENCES runtime_observation(obs_id, runtime_snapshot_id, kind),
    UNIQUE (obs_id, runtime_snapshot_id)
) STRICT;
CREATE INDEX runtime_goroutine_by_id ON runtime_goroutine(runtime_snapshot_id, goid, obs_id);
CREATE INDEX runtime_goroutine_by_state ON runtime_goroutine(runtime_snapshot_id, status_label, obs_id);

CREATE TABLE runtime_stack_frame (
    obs_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'stack_frame' CHECK (kind = 'stack_frame'),
    goroutine_obs_id INTEGER,
    thread_obs_id INTEGER,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    function_name TEXT,
    pc_be BLOB CHECK (length(pc_be) = 8),
    sp_be BLOB CHECK (length(sp_be) = 8),
    source_file TEXT,
    source_line INTEGER CHECK (source_line > 0),
    status TEXT NOT NULL,
    FOREIGN KEY (obs_id, runtime_snapshot_id, kind) REFERENCES runtime_observation(obs_id, runtime_snapshot_id, kind),
    FOREIGN KEY (goroutine_obs_id, runtime_snapshot_id) REFERENCES runtime_goroutine(obs_id, runtime_snapshot_id),
    FOREIGN KEY (thread_obs_id, runtime_snapshot_id) REFERENCES runtime_thread_context(obs_id, runtime_snapshot_id),
    CHECK (goroutine_obs_id IS NOT NULL OR thread_obs_id IS NOT NULL),
    UNIQUE (obs_id, runtime_snapshot_id),
    UNIQUE (goroutine_obs_id, ordinal),
    UNIQUE (thread_obs_id, ordinal)
) STRICT;

CREATE TABLE runtime_object (
    obs_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'runtime_object' CHECK (kind = 'runtime_object'),
    object_kind TEXT NOT NULL,
    category TEXT,
    is_boilerplate INTEGER NOT NULL CHECK (is_boilerplate IN (0,1)),
    status TEXT NOT NULL,
    summary_text TEXT,
    FOREIGN KEY (obs_id, runtime_snapshot_id, kind) REFERENCES runtime_observation(obs_id, runtime_snapshot_id, kind),
    UNIQUE (obs_id, runtime_snapshot_id)
) STRICT;
CREATE INDEX runtime_object_by_kind ON runtime_object(runtime_snapshot_id, object_kind, is_boilerplate, obs_id);

-- Search only retained text, preserving the original separately from its search form.
CREATE TABLE runtime_object_text (
    object_obs_id INTEGER NOT NULL REFERENCES runtime_object,
    role TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    original_text TEXT NOT NULL,
    search_text TEXT NOT NULL,
    span_id INTEGER REFERENCES source_span,
    PRIMARY KEY (object_obs_id, role, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_object_field (
    object_obs_id INTEGER NOT NULL REFERENCES runtime_object,
    field_path TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    value_kind TEXT NOT NULL CHECK (value_kind IN ('integer','unsigned','boolean','real','text','bytes','address','reference','null','unavailable')),
    integer_value INTEGER,
    unsigned_value_be BLOB CHECK (length(unsigned_value_be) = 8),
    real_value REAL,
    text_value TEXT,
    bytes_value BLOB,
    address_be BLOB CHECK (length(address_be) = 8),
    reference_obs_id INTEGER REFERENCES observation,
    span_id INTEGER REFERENCES source_span,
    CHECK ((value_kind IN ('integer','boolean')) = (integer_value IS NOT NULL)),
    CHECK (value_kind <> 'boolean' OR integer_value IN (0,1)),
    CHECK ((value_kind = 'unsigned') = (unsigned_value_be IS NOT NULL)),
    CHECK ((value_kind = 'real') = (real_value IS NOT NULL)),
    CHECK ((value_kind = 'text') = (text_value IS NOT NULL)),
    CHECK ((value_kind = 'bytes') = (bytes_value IS NOT NULL)),
    CHECK ((value_kind = 'address') = (address_be IS NOT NULL)),
    CHECK ((value_kind = 'reference') = (reference_obs_id IS NOT NULL)),
    PRIMARY KEY (object_obs_id, field_path, ordinal)
) STRICT, WITHOUT ROWID;
CREATE INDEX runtime_object_field_by_ref ON runtime_object_field(reference_obs_id, object_obs_id) WHERE reference_obs_id IS NOT NULL;

CREATE TABLE runtime_root (
    obs_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL,
    root_kind TEXT NOT NULL,
    root_name TEXT,
    frame_obs_id INTEGER,
    slot_addr_be BLOB NOT NULL CHECK (length(slot_addr_be) = 8),
    value_addr_be BLOB CHECK (length(value_addr_be) = 8),
    argument_addr_be BLOB CHECK (length(argument_addr_be) = 8),
    frame_identity TEXT,
    function_name TEXT,
    raw_pc_be BLOB CHECK (length(raw_pc_be) = 8),
    status TEXT NOT NULL,
    FOREIGN KEY (obs_id, runtime_snapshot_id) REFERENCES runtime_record(obs_id, runtime_snapshot_id),
    FOREIGN KEY (frame_obs_id, runtime_snapshot_id) REFERENCES runtime_stack_frame(obs_id, runtime_snapshot_id)
) STRICT;
CREATE INDEX runtime_root_by_frame ON runtime_root(frame_obs_id, obs_id);
CREATE INDEX runtime_root_by_value ON runtime_root(runtime_snapshot_id, value_addr_be, obs_id);

CREATE TABLE runtime_handle (
    obs_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL,
    object_obs_id INTEGER,
    handle_kind TEXT NOT NULL,
    fd_number INTEGER CHECK (fd_number >= 0),
    path TEXT,
    local_address TEXT,
    peer_address TEXT,
    status TEXT NOT NULL,
    is_complete INTEGER CHECK (is_complete IN (0,1)),
    FOREIGN KEY (obs_id, runtime_snapshot_id) REFERENCES runtime_record(obs_id, runtime_snapshot_id),
    FOREIGN KEY (object_obs_id, runtime_snapshot_id) REFERENCES runtime_object(obs_id, runtime_snapshot_id)
) STRICT;
CREATE INDEX runtime_handle_by_fd ON runtime_handle(runtime_snapshot_id, fd_number, obs_id);

CREATE TABLE runtime_artifact (
    obs_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL,
    object_obs_id INTEGER,
    artifact_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    is_complete INTEGER CHECK (is_complete IN (0,1)),
    value_summary TEXT,
    fd_number INTEGER CHECK (fd_number >= 0),
    local_address TEXT,
    peer_address TEXT,
    path TEXT,
    url TEXT,
    method TEXT,
    FOREIGN KEY (obs_id, runtime_snapshot_id) REFERENCES runtime_record(obs_id, runtime_snapshot_id),
    FOREIGN KEY (object_obs_id, runtime_snapshot_id) REFERENCES runtime_object(obs_id, runtime_snapshot_id)
) STRICT;
CREATE INDEX runtime_artifact_by_kind ON runtime_artifact(runtime_snapshot_id, artifact_kind, obs_id);
CREATE INDEX runtime_artifact_by_object ON runtime_artifact(object_obs_id, obs_id) WHERE object_obs_id IS NOT NULL;

CREATE TABLE runtime_request (
    obs_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL,
    object_obs_id INTEGER,
    protocol TEXT NOT NULL,
    role TEXT,
    method TEXT,
    authority TEXT,
    path_or_uri TEXT,
    stream_key TEXT,
    status TEXT NOT NULL,
    FOREIGN KEY (obs_id, runtime_snapshot_id) REFERENCES runtime_record(obs_id, runtime_snapshot_id),
    FOREIGN KEY (object_obs_id, runtime_snapshot_id) REFERENCES runtime_object(obs_id, runtime_snapshot_id)
) STRICT;
CREATE INDEX runtime_request_by_protocol ON runtime_request(runtime_snapshot_id, protocol, obs_id);
CREATE INDEX runtime_request_by_stream ON runtime_request(runtime_snapshot_id, stream_key, obs_id) WHERE stream_key IS NOT NULL;

-- Runtime links remain ordinary typed relations, with independent evidence for each hop.
INSERT INTO relation_kind VALUES
    ('runtime_core_process','one_capture'), ('runtime_root_object','one_capture'),
    ('runtime_object_reference','one_capture'), ('runtime_handle_fd','one_capture'),
    ('runtime_request_frame','one_capture'), ('runtime_request_handle','one_capture');
INSERT INTO relation_role VALUES
    ('runtime_core_process','runtime_identity','runtime_record',1,1), ('runtime_core_process','process','process',0,1),
    ('runtime_root_object','root','runtime_record',1,1), ('runtime_root_object','object','runtime_object',0,1),
    ('runtime_object_reference','source','runtime_object',1,1), ('runtime_object_reference','target','runtime_object',0,1),
    ('runtime_handle_fd','handle','runtime_record',1,1), ('runtime_handle_fd','fd','fd',0,1),
    ('runtime_request_frame','request','runtime_record',1,1), ('runtime_request_frame','frame','stack_frame',0,1),
    ('runtime_request_handle','request','runtime_record',1,1), ('runtime_request_handle','handle','runtime_record',0,1);

CREATE TABLE runtime_binding_detail (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    member_name TEXT,
    element_index INTEGER CHECK (element_index >= 0),
    binding_kind TEXT,
    detail_json TEXT CHECK (json_valid(detail_json) AND json_type(detail_json) = 'object')
) STRICT;

CREATE TABLE runtime_code_module (
    module_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL REFERENCES runtime_snapshot,
    module_key TEXT NOT NULL,
    image_path TEXT,
    build_id TEXT,
    source_span_id INTEGER REFERENCES source_span,
    UNIQUE (module_id, runtime_snapshot_id),
    UNIQUE (runtime_snapshot_id, module_key)
) STRICT;

CREATE TABLE runtime_code_unit (
    obs_id INTEGER PRIMARY KEY,
    runtime_snapshot_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'code_unit' CHECK (kind = 'code_unit'),
    module_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    unit_kind TEXT NOT NULL,
    language TEXT,
    source_file TEXT,
    source_line INTEGER CHECK (source_line > 0),
    FOREIGN KEY (obs_id, runtime_snapshot_id, kind) REFERENCES runtime_observation(obs_id, runtime_snapshot_id, kind),
    FOREIGN KEY (module_id, runtime_snapshot_id) REFERENCES runtime_code_module(module_id, runtime_snapshot_id),
    UNIQUE (obs_id, runtime_snapshot_id)
) STRICT;
CREATE INDEX runtime_code_by_name ON runtime_code_unit(runtime_snapshot_id, name, obs_id);

CREATE TABLE runtime_code_range (
    unit_obs_id INTEGER NOT NULL REFERENCES runtime_code_unit,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    address_space TEXT NOT NULL,
    start_addr_be BLOB NOT NULL CHECK (length(start_addr_be) = 8),
    end_addr_be BLOB NOT NULL CHECK (length(end_addr_be) = 8 AND end_addr_be >= start_addr_be),
    span_id INTEGER REFERENCES source_span,
    PRIMARY KEY (unit_obs_id, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_code_rendering (
    rendering_id INTEGER PRIMARY KEY,
    unit_obs_id INTEGER NOT NULL REFERENCES runtime_code_unit,
    rendering_kind TEXT NOT NULL,
    producer TEXT NOT NULL,
    producer_version TEXT NOT NULL,
    status TEXT NOT NULL,
    rendered_text TEXT,
    details_json TEXT CHECK (json_valid(details_json)),
    UNIQUE (unit_obs_id, rendering_kind, producer, producer_version)
) STRICT;

-- Static code paths and values inferred from code do not imply an observed call.
CREATE TABLE runtime_function_flow (
    unit_obs_id INTEGER PRIMARY KEY REFERENCES runtime_code_unit,
    status TEXT NOT NULL,
    cfg_closed INTEGER CHECK (cfg_closed IN (0,1)),
    issues_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(issues_json) AND json_type(issues_json) = 'array'),
    gaps_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(gaps_json) AND json_type(gaps_json) = 'array')
) STRICT;

CREATE TABLE runtime_instruction (
    unit_obs_id INTEGER NOT NULL REFERENCES runtime_function_flow,
    pc_be BLOB NOT NULL CHECK (length(pc_be) = 8),
    byte_length INTEGER NOT NULL CHECK (byte_length > 0),
    mnemonic TEXT NOT NULL,
    operand_text TEXT,
    span_id INTEGER NOT NULL REFERENCES source_span,
    PRIMARY KEY (unit_obs_id, pc_be)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_flow_block (
    unit_obs_id INTEGER NOT NULL REFERENCES runtime_function_flow,
    start_pc_be BLOB NOT NULL CHECK (length(start_pc_be) = 8),
    end_pc_be BLOB NOT NULL CHECK (length(end_pc_be) = 8 AND end_pc_be >= start_pc_be),
    instruction_count INTEGER NOT NULL CHECK (instruction_count >= 0),
    terminator TEXT NOT NULL,
    terminator_pc_be BLOB CHECK (length(terminator_pc_be) = 8),
    condition TEXT,
    PRIMARY KEY (unit_obs_id, start_pc_be)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_flow_edge (
    unit_obs_id INTEGER NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    source_pc_be BLOB NOT NULL CHECK (length(source_pc_be) = 8),
    target_pc_be BLOB CHECK (length(target_pc_be) = 8),
    edge_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    in_cycle INTEGER NOT NULL CHECK (in_cycle IN (0,1)),
    FOREIGN KEY (unit_obs_id, source_pc_be) REFERENCES runtime_flow_block(unit_obs_id, start_pc_be),
    PRIMARY KEY (unit_obs_id, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_call_site (
    call_id INTEGER PRIMARY KEY,
    unit_obs_id INTEGER NOT NULL REFERENCES runtime_function_flow,
    runtime_snapshot_id INTEGER NOT NULL,
    pc_be BLOB NOT NULL CHECK (length(pc_be) = 8),
    block_pc_be BLOB CHECK (length(block_pc_be) = 8),
    target_pc_be BLOB CHECK (length(target_pc_be) = 8),
    target_unit_obs_id INTEGER,
    target_name TEXT,
    target_slot TEXT,
    target_status TEXT NOT NULL,
    target_basis TEXT,
    call_kind TEXT NOT NULL,
    signature_basis TEXT,
    args_status TEXT NOT NULL,
    reachability TEXT NOT NULL,
    is_tail INTEGER NOT NULL CHECK (is_tail IN (0,1)),
    span_id INTEGER REFERENCES source_span,
    FOREIGN KEY (unit_obs_id, runtime_snapshot_id) REFERENCES runtime_code_unit(obs_id, runtime_snapshot_id),
    FOREIGN KEY (target_unit_obs_id, runtime_snapshot_id) REFERENCES runtime_code_unit(obs_id, runtime_snapshot_id),
    FOREIGN KEY (unit_obs_id, block_pc_be) REFERENCES runtime_flow_block(unit_obs_id, start_pc_be),
    UNIQUE (unit_obs_id, pc_be)
) STRICT;
CREATE INDEX runtime_call_by_target ON runtime_call_site(runtime_snapshot_id, target_name, unit_obs_id, pc_be);

CREATE TABLE runtime_call_argument (
    call_id INTEGER NOT NULL REFERENCES runtime_call_site,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    name TEXT NOT NULL,
    location TEXT NOT NULL,
    status TEXT NOT NULL,
    value_text TEXT,
    captured_text TEXT,
    value_class TEXT,
    length_value INTEGER CHECK (length_value >= 0),
    capacity_value INTEGER CHECK (capacity_value >= 0),
    width_bits INTEGER CHECK (width_bits > 0),
    whole_return INTEGER NOT NULL DEFAULT 0 CHECK (whole_return IN (0,1)),
    source_kind TEXT,
    source_name TEXT,
    source_ordinal INTEGER CHECK (source_ordinal >= 0),
    source_pc_be BLOB CHECK (length(source_pc_be) = 8),
    argv_index INTEGER CHECK (argv_index >= 0),
    forwarding_json TEXT CHECK (json_valid(forwarding_json) AND json_type(forwarding_json) = 'object'),
    PRIMARY KEY (call_id, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_call_argument_pc (
    call_id INTEGER NOT NULL,
    arg_ordinal INTEGER NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('value_origin','startup_proof')),
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    pc_be BLOB NOT NULL CHECK (length(pc_be) = 8),
    span_id INTEGER REFERENCES source_span,
    FOREIGN KEY (call_id, arg_ordinal) REFERENCES runtime_call_argument(call_id, ordinal),
    PRIMARY KEY (call_id, arg_ordinal, role, ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_flow_evidence (
    unit_obs_id INTEGER NOT NULL REFERENCES runtime_function_flow,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    evidence_kind TEXT NOT NULL,
    status TEXT NOT NULL,
    rendering_id INTEGER REFERENCES runtime_code_rendering,
    record_obs_id INTEGER REFERENCES runtime_record,
    span_id INTEGER REFERENCES source_span,
    PRIMARY KEY (unit_obs_id, ordinal)
) STRICT, WITHOUT ROWID;

-- Captured and decoded sessions share one query shape. A decode's output bytes live in chunks;
-- sources such as the input ciphertext and recovered material use observation/relation evidence.
CREATE TABLE runtime_session (
    session_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL REFERENCES capture,
    session_key TEXT NOT NULL,
    runtime_snapshot_id INTEGER REFERENCES runtime_snapshot,
    process_obs_id INTEGER REFERENCES process_observation,
    pod_obs_id INTEGER REFERENCES pod_observation,
    peer_pod_obs_id INTEGER REFERENCES pod_observation,
    request_obs_id INTEGER REFERENCES runtime_request,
    fd_obs_id INTEGER REFERENCES fd_observation,
    fd_number INTEGER CHECK (fd_number >= 0),
    socket_obs_id INTEGER REFERENCES socket_observation,
    source_obs_id INTEGER REFERENCES observation,
    relation_id INTEGER REFERENCES relation,
    protocol TEXT NOT NULL,
    direction TEXT,
    source_kind TEXT NOT NULL,
    local_endpoint TEXT,
    peer_endpoint TEXT,
    method_or_status TEXT,
    path_or_uri TEXT,
    host_header TEXT,
    original_location TEXT,
    byte_length INTEGER NOT NULL CHECK (byte_length >= 0),
    payload_state TEXT NOT NULL CHECK (payload_state IN ('full','partial','preview_only','unavailable')),
    preview_text TEXT,
    preview_bytes BLOB,
    payload_sha256 BLOB CHECK (length(payload_sha256) = 32),
    details_json TEXT CHECK (json_valid(details_json) AND json_type(details_json) = 'object'),
    CHECK (source_obs_id IS NOT NULL OR relation_id IS NOT NULL),
    UNIQUE (capture_id, session_key)
) STRICT;
CREATE INDEX runtime_session_by_pod ON runtime_session(pod_obs_id, protocol, session_id);
CREATE INDEX runtime_session_by_process ON runtime_session(process_obs_id, protocol, session_id);
CREATE INDEX runtime_session_by_capture ON runtime_session(capture_id, protocol, session_id);
CREATE INDEX runtime_session_by_source ON runtime_session(source_kind, protocol, session_id);
CREATE INDEX runtime_session_by_request ON runtime_session(request_obs_id, session_id) WHERE request_obs_id IS NOT NULL;

CREATE TABLE runtime_session_correlation (
    session_id INTEGER NOT NULL REFERENCES runtime_session,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    correlation_id TEXT NOT NULL,
    PRIMARY KEY (session_id, ordinal)
) STRICT, WITHOUT ROWID;
CREATE INDEX runtime_session_by_correlation ON runtime_session_correlation(correlation_id, session_id);

CREATE TABLE runtime_session_piece (
    session_id INTEGER NOT NULL REFERENCES runtime_session,
    payload_offset INTEGER NOT NULL CHECK (payload_offset >= 0),
    chunk_id INTEGER NOT NULL REFERENCES byte_chunk,
    chunk_offset INTEGER NOT NULL CHECK (chunk_offset >= 0),
    length_bytes INTEGER NOT NULL CHECK (length_bytes > 0),
    PRIMARY KEY (session_id, payload_offset)
) STRICT, WITHOUT ROWID;

CREATE TABLE runtime_session_decode (
    session_id INTEGER PRIMARY KEY REFERENCES runtime_session,
    decoder_family TEXT NOT NULL,
    decoder_version TEXT NOT NULL,
    algorithm TEXT,
    authentication_state TEXT NOT NULL CHECK (authentication_state IN ('verified','failed','not_verified','not_applicable')),
    tag_bits INTEGER CHECK (tag_bits > 0),
    key_material_obs_id INTEGER REFERENCES observation,
    ciphertext_span_id INTEGER REFERENCES source_span,
    detail_json TEXT CHECK (json_valid(detail_json) AND json_type(detail_json) = 'object'),
    CHECK (authentication_state <> 'verified' OR (tag_bits IS NOT NULL AND ciphertext_span_id IS NOT NULL))
) STRICT;

CREATE TRIGGER runtime_validate_publication BEFORE UPDATE OF state ON result
WHEN NEW.state IN ('ready','ready_partial') BEGIN
    SELECT RAISE(ABORT, 'runtime record crossed captures')
    WHERE EXISTS (
        SELECT 1 FROM runtime_record rr JOIN observation o ON o.obs_id = rr.obs_id
        JOIN runtime_snapshot s USING (runtime_snapshot_id)
        JOIN source_input i ON i.input_id = s.input_id WHERE i.capture_id <> o.capture_id
    );
    SELECT RAISE(ABORT, 'intra-runtime relation crossed snapshots')
    WHERE EXISTS (
        SELECT 1 FROM relation_member m
        LEFT JOIN runtime_observation ro ON ro.obs_id = m.obs_id
        LEFT JOIN runtime_record rr ON rr.obs_id = m.obs_id
        WHERE m.kind IN ('runtime_root_object','runtime_object_reference','runtime_request_frame','runtime_request_handle')
        GROUP BY m.relation_id
        HAVING min(coalesce(ro.runtime_snapshot_id, rr.runtime_snapshot_id)) <>
               max(coalesce(ro.runtime_snapshot_id, rr.runtime_snapshot_id))
    );
    SELECT RAISE(ABORT, 'confirmed runtime relation is missing a participant')
    WHERE EXISTS (
        SELECT 1 FROM relation r JOIN relation_role d USING (kind)
        WHERE r.kind IN ('runtime_core_process','runtime_root_object','runtime_object_reference','runtime_handle_fd','runtime_request_frame','runtime_request_handle')
          AND r.status = 'confirmed' AND NOT EXISTS (
              SELECT 1 FROM relation_member m WHERE m.relation_id = r.relation_id AND m.role = d.role
          )
    );
    SELECT RAISE(ABORT, 'runtime relation participant has the wrong detail type')
    WHERE EXISTS (
        SELECT 1 FROM relation_member m
        WHERE (m.kind = 'runtime_core_process' AND m.role = 'runtime_identity'
                AND NOT EXISTS (SELECT 1 FROM runtime_record a WHERE a.obs_id = m.obs_id))
           OR (m.kind = 'runtime_root_object' AND m.role = 'root'
                AND NOT EXISTS (SELECT 1 FROM runtime_root a WHERE a.obs_id = m.obs_id))
           OR (m.kind IN ('runtime_root_object','runtime_object_reference') AND m.obs_kind = 'runtime_object'
                AND NOT EXISTS (SELECT 1 FROM runtime_object a WHERE a.obs_id = m.obs_id))
           OR (m.kind IN ('runtime_handle_fd','runtime_request_handle') AND m.role = 'handle'
                AND NOT EXISTS (SELECT 1 FROM runtime_handle a WHERE a.obs_id = m.obs_id))
           OR (m.kind IN ('runtime_request_frame','runtime_request_handle') AND m.role = 'request'
                AND NOT EXISTS (SELECT 1 FROM runtime_request a WHERE a.obs_id = m.obs_id))
           OR (m.kind = 'runtime_request_frame' AND m.role = 'frame'
                AND NOT EXISTS (SELECT 1 FROM runtime_stack_frame a WHERE a.obs_id = m.obs_id))
    );
    SELECT RAISE(ABORT, 'function flow is not based on code')
    WHERE EXISTS (
        SELECT 1 FROM runtime_function_flow f JOIN observation o ON o.obs_id = f.unit_obs_id
        WHERE o.basis <> 'static_code'
    );
    SELECT RAISE(ABORT, 'runtime session local context crossed captures')
    WHERE EXISTS (
        SELECT 1 FROM runtime_session s JOIN observation o
        ON o.obs_id IN (s.process_obs_id, s.pod_obs_id, s.fd_obs_id, s.socket_obs_id, s.request_obs_id)
        WHERE o.capture_id <> s.capture_id
    ) OR EXISTS (
        SELECT 1 FROM runtime_session s JOIN runtime_snapshot rs USING (runtime_snapshot_id)
        JOIN source_input i ON i.input_id = rs.input_id WHERE i.capture_id <> s.capture_id
    );
    SELECT RAISE(ABORT, 'runtime session has mismatched FD owner')
    WHERE EXISTS (
        SELECT 1 FROM runtime_session s JOIN fd_observation f ON f.obs_id = s.fd_obs_id
        WHERE (s.fd_number IS NOT NULL AND f.fd_number <> s.fd_number)
        OR (s.process_obs_id IS NOT NULL AND f.process_obs_id <> s.process_obs_id)
    );
    SELECT RAISE(ABORT, 'runtime session bytes exceed stored bounds')
    WHERE EXISTS (
        SELECT 1 FROM runtime_session_piece p JOIN byte_chunk b USING (chunk_id)
        JOIN runtime_session s USING (session_id)
        WHERE p.length_bytes > s.byte_length - p.payload_offset
           OR p.length_bytes > b.raw_length - p.chunk_offset
    );
    SELECT RAISE(ABORT, 'runtime session byte ranges overlap')
    WHERE EXISTS (
        SELECT 1 FROM (
            SELECT payload_offset, lag(payload_offset + length_bytes) OVER (PARTITION BY session_id ORDER BY payload_offset) AS previous_end
            FROM runtime_session_piece
        ) WHERE payload_offset < previous_end
    );
    SELECT RAISE(ABORT, 'complete runtime session bytes are missing')
    WHERE EXISTS (
        SELECT 1 FROM runtime_session s WHERE s.payload_state = 'full' AND s.byte_length <>
            (SELECT coalesce(sum(length_bytes), 0) FROM runtime_session_piece p WHERE p.session_id = s.session_id)
    );
END;

COMMIT;

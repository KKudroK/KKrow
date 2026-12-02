-- Additional memory evidence families. Extraction support is recorded per feature and capture.
PRAGMA foreign_keys = ON;
BEGIN;

CREATE TABLE socket_capture_context (
    socket_obs_id INTEGER PRIMARY KEY REFERENCES socket_observation,
    address_family TEXT NOT NULL,
    socket_type TEXT,
    link_protocol TEXT,
    interface_index INTEGER CHECK (interface_index >= 0),
    interface_name TEXT,
    source_span_id INTEGER NOT NULL REFERENCES source_span
) STRICT;
CREATE INDEX socket_capture_family ON socket_capture_context(address_family, socket_type, socket_obs_id);

CREATE TABLE kernel_program_observation (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'kernel_program' CHECK (kind = 'kernel_program'),
    program_family TEXT NOT NULL CHECK (program_family IN ('classic_bpf','ebpf','bpf_unknown','other')),
    program_type TEXT,
    program_address_be BLOB CHECK (length(program_address_be) = 8),
    program_id INTEGER CHECK (program_id >= 0),
    kernel_tag BLOB,
    FOREIGN KEY (obs_id, kind) REFERENCES observation(obs_id, kind)
) STRICT;
CREATE INDEX kernel_program_lookup ON kernel_program_observation(program_family, program_type, obs_id);

CREATE TABLE kernel_program_representation (
    program_obs_id INTEGER NOT NULL REFERENCES kernel_program_observation,
    representation TEXT NOT NULL CHECK (representation IN ('classic_original','kernel_translated','native_jit','other')),
    instruction_count INTEGER CHECK (instruction_count >= 0),
    data_span_id INTEGER REFERENCES source_span,
    content_sha256 BLOB CHECK (length(content_sha256) = 32),
    recovery_status TEXT NOT NULL CHECK (recovery_status IN ('complete','partial','not_collected','read_failed','unsupported','unavailable')),
    CHECK (recovery_status NOT IN ('complete','partial') OR data_span_id IS NOT NULL),
    CHECK (content_sha256 IS NULL OR data_span_id IS NOT NULL),
    PRIMARY KEY (program_obs_id, representation)
) STRICT, WITHOUT ROWID;

CREATE TABLE kernel_program_attachment (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    program_obs_id INTEGER NOT NULL REFERENCES kernel_program_observation,
    attach_kind TEXT NOT NULL,
    socket_obs_id INTEGER REFERENCES socket_observation,
    other_target_obs_id INTEGER REFERENCES observation,
    CHECK ((socket_obs_id IS NOT NULL) <> (other_target_obs_id IS NOT NULL)),
    CHECK (attach_kind <> 'socket_filter' OR socket_obs_id IS NOT NULL)
) STRICT;
CREATE INDEX socket_filter_by_socket ON kernel_program_attachment(socket_obs_id, attach_kind, relation_id);
CREATE INDEX socket_filter_by_program ON kernel_program_attachment(program_obs_id, attach_kind, relation_id);

CREATE TABLE memory_physical_page (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    capture_id INTEGER NOT NULL REFERENCES capture,
    page_base_be BLOB NOT NULL CHECK (length(page_base_be) = 8),
    page_size INTEGER NOT NULL CHECK (page_size > 0),
    page_data_span_id INTEGER REFERENCES source_span,
    UNIQUE (capture_id, page_base_be, page_size)
) STRICT;

CREATE TABLE memory_page_mapping (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    range_obs_id INTEGER NOT NULL REFERENCES kernel_memory_range,
    page_obs_id INTEGER NOT NULL REFERENCES memory_physical_page,
    virtual_address_be BLOB NOT NULL CHECK (length(virtual_address_be) = 8),
    mapping_permissions TEXT,
    page_table_entry_span_id INTEGER NOT NULL REFERENCES source_span
) STRICT;
CREATE INDEX memory_page_mapping_by_range ON memory_page_mapping(range_obs_id, virtual_address_be, relation_id);
CREATE INDEX memory_page_mapping_by_page ON memory_page_mapping(page_obs_id, relation_id);

CREATE TABLE memory_reference (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    source_obs_id INTEGER NOT NULL REFERENCES observation,
    target_obs_id INTEGER REFERENCES observation,
    field_path TEXT NOT NULL,
    pointer_value_be BLOB CHECK (length(pointer_value_be) = 8),
    pointer_span_id INTEGER NOT NULL REFERENCES source_span,
    reference_kind TEXT NOT NULL
) STRICT;
CREATE INDEX memory_reference_out ON memory_reference(source_obs_id, field_path, relation_id);
CREATE INDEX memory_reference_in ON memory_reference(target_obs_id, relation_id) WHERE target_obs_id IS NOT NULL;

CREATE TABLE kernel_resource_observation (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    resource_kind TEXT NOT NULL,
    resource_address_be BLOB CHECK (length(resource_address_be) = 8),
    scope_key TEXT NOT NULL,
    resource_key TEXT NOT NULL,
    state TEXT
) STRICT;
CREATE INDEX kernel_resource_key ON kernel_resource_observation(scope_key, resource_kind, resource_key, obs_id);

CREATE TABLE kernel_resource_reference (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    owner_obs_id INTEGER NOT NULL REFERENCES observation,
    resource_obs_id INTEGER NOT NULL REFERENCES kernel_resource_observation,
    reference_kind TEXT NOT NULL,
    fd_obs_id INTEGER REFERENCES fd_observation,
    reference_span_id INTEGER REFERENCES source_span
) STRICT;
CREATE INDEX kernel_resource_reference_owner ON kernel_resource_reference(owner_obs_id, reference_kind, relation_id);
CREATE INDEX kernel_resource_reference_target ON kernel_resource_reference(resource_obs_id, reference_kind, relation_id);

COMMIT;

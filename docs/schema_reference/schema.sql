-- Reference schema for a new result file. Run with foreign keys enabled on every writer connection.
PRAGMA foreign_keys = ON;
BEGIN;

CREATE TABLE result (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    result_id TEXT NOT NULL UNIQUE,
    case_id TEXT NOT NULL,
    format_version INTEGER NOT NULL CHECK (format_version = 1),
    analyzer_build TEXT NOT NULL,
    config_digest BLOB NOT NULL CHECK (length(config_digest) = 32),
    analyzed_at_ms INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('building','ready','ready_partial'))
) STRICT;

CREATE TABLE capture (
    capture_id INTEGER PRIMARY KEY,
    cluster_key TEXT NOT NULL,
    node_name TEXT NOT NULL,
    node_uid TEXT,
    boot_id TEXT
) STRICT;

CREATE TABLE source_input (
    input_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL REFERENCES capture,
    kind TEXT NOT NULL CHECK (kind IN ('core','pod_manifest','lime','isf','kernel_manifest','kernel_ranges')),
    source_label TEXT NOT NULL,
    size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
    sha256 BLOB CHECK (length(sha256) = 32),
    hash_state TEXT NOT NULL CHECK (hash_state IN ('verified','recorded','unavailable')),
    build_id TEXT,
    clock_id TEXT,
    acquisition_start_ms INTEGER,
    acquisition_end_ms INTEGER,
    CHECK ((sha256 IS NULL) = (hash_state = 'unavailable')),
    CHECK ((clock_id IS NULL) = (acquisition_start_ms IS NULL AND acquisition_end_ms IS NULL)),
    CHECK (acquisition_start_ms <= acquisition_end_ms)
) STRICT;
CREATE INDEX source_by_capture_kind ON source_input(capture_id, kind, input_id);

CREATE TABLE coverage (
    capture_id INTEGER NOT NULL REFERENCES capture,
    feature TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('complete','partial','not_collected','read_failed','unsupported','not_applicable')),
    reason_code TEXT,
    PRIMARY KEY (capture_id, feature, scope_key),
    CHECK (state = 'complete' OR reason_code IS NOT NULL)
) STRICT, WITHOUT ROWID;

-- Store evidence in small independently readable chunks. Chunk offsets refer to decoded bytes.
CREATE TABLE byte_chunk (
    chunk_id INTEGER PRIMARY KEY,
    sha256 BLOB NOT NULL UNIQUE CHECK (length(sha256) = 32),
    codec TEXT NOT NULL CHECK (codec IN ('raw','zstd')),
    raw_length INTEGER NOT NULL CHECK (raw_length > 0),
    bytes BLOB NOT NULL CHECK (length(bytes) > 0),
    CHECK (codec <> 'raw' OR length(bytes) = raw_length)
) STRICT;

CREATE TABLE source_span (
    span_id INTEGER PRIMARY KEY,
    input_id INTEGER NOT NULL REFERENCES source_input,
    address_space TEXT NOT NULL CHECK (address_space IN ('input','kernel_virtual','physical','process_virtual','metadata')),
    address_be BLOB CHECK (length(address_be) = 8),
    file_offset INTEGER CHECK (file_offset >= 0),
    length_bytes INTEGER CHECK (length_bytes > 0),
    locator TEXT,
    CHECK (address_be IS NOT NULL OR file_offset IS NOT NULL OR locator IS NOT NULL)
) STRICT;

CREATE TABLE span_piece (
    span_id INTEGER NOT NULL REFERENCES source_span,
    span_offset INTEGER NOT NULL CHECK (span_offset >= 0),
    chunk_id INTEGER NOT NULL REFERENCES byte_chunk,
    chunk_offset INTEGER NOT NULL CHECK (chunk_offset >= 0),
    length_bytes INTEGER NOT NULL CHECK (length_bytes > 0),
    PRIMARY KEY (span_id, span_offset)
) STRICT, WITHOUT ROWID;

-- Observation IDs are local to result_id and shared by all record types.
CREATE TABLE observation (
    obs_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL REFERENCES capture,
    kind TEXT NOT NULL,
    basis TEXT NOT NULL CHECK (basis IN ('memory_state','recorded_event','static_code','source_metadata','residual')),
    primary_span_id INTEGER NOT NULL REFERENCES source_span,
    decoder_id TEXT NOT NULL,
    clock_id TEXT,
    time_min_ms INTEGER,
    time_max_ms INTEGER,
    CHECK ((clock_id IS NULL) = (time_min_ms IS NULL AND time_max_ms IS NULL)),
    CHECK (time_min_ms <= time_max_ms),
    UNIQUE (obs_id, kind),
    UNIQUE (obs_id, capture_id, kind)
) STRICT;
CREATE INDEX observation_by_scope ON observation(capture_id, kind, obs_id);

CREATE TABLE observation_evidence (
    obs_id INTEGER NOT NULL REFERENCES observation,
    span_id INTEGER NOT NULL REFERENCES source_span,
    role TEXT NOT NULL,
    PRIMARY KEY (obs_id, span_id, role)
) STRICT, WITHOUT ROWID;

CREATE TABLE observation_detail (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    detail_version INTEGER NOT NULL CHECK (detail_version > 0),
    fields_json TEXT NOT NULL CHECK (json_valid(fields_json) AND json_type(fields_json) = 'object')
) STRICT;

CREATE TABLE process_observation (
    obs_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'process' CHECK (kind = 'process'),
    input_task_key TEXT NOT NULL,
    host_pid INTEGER NOT NULL CHECK (host_pid > 0),
    start_ticks INTEGER CHECK (start_ticks >= 0),
    comm TEXT,
    FOREIGN KEY (obs_id, capture_id, kind) REFERENCES observation(obs_id, capture_id, kind),
    UNIQUE (capture_id, input_task_key)
) STRICT;
CREATE INDEX process_by_pid ON process_observation(capture_id, host_pid, start_ticks, obs_id);

CREATE TABLE pod_observation (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'pod' CHECK (kind = 'pod'),
    pod_uid TEXT,
    namespace TEXT,
    name TEXT,
    FOREIGN KEY (obs_id, kind) REFERENCES observation(obs_id, kind)
) STRICT;
CREATE INDEX pod_by_uid ON pod_observation(pod_uid, obs_id);
CREATE INDEX pod_by_name ON pod_observation(namespace, name, obs_id);

CREATE TABLE container_observation (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'container' CHECK (kind = 'container'),
    runtime TEXT NOT NULL,
    container_id TEXT NOT NULL,
    FOREIGN KEY (obs_id, kind) REFERENCES observation(obs_id, kind)
) STRICT;
CREATE INDEX container_by_runtime_id ON container_observation(runtime, container_id, obs_id);

CREATE TABLE fd_observation (
    obs_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'fd' CHECK (kind = 'fd'),
    process_obs_id INTEGER NOT NULL,
    process_kind TEXT NOT NULL DEFAULT 'process' CHECK (process_kind = 'process'),
    fd_number INTEGER NOT NULL CHECK (fd_number >= 0),
    FOREIGN KEY (obs_id, capture_id, kind) REFERENCES observation(obs_id, capture_id, kind),
    FOREIGN KEY (process_obs_id, capture_id, process_kind) REFERENCES observation(obs_id, capture_id, kind),
    UNIQUE (process_obs_id, fd_number)
) STRICT;

-- Addresses are in network byte order. NULL means the field was unavailable or not applicable.
CREATE TABLE socket_observation (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'socket' CHECK (kind = 'socket'),
    netns_key TEXT,
    socket_addr_be BLOB CHECK (length(socket_addr_be) = 8),
    protocol TEXT NOT NULL,
    local_ip BLOB CHECK (length(local_ip) IN (4,16)),
    local_port INTEGER CHECK (local_port BETWEEN 0 AND 65535),
    peer_ip BLOB CHECK (length(peer_ip) IN (4,16)),
    peer_port INTEGER CHECK (peer_port BETWEEN 0 AND 65535),
    socket_state TEXT,
    FOREIGN KEY (obs_id, kind) REFERENCES observation(obs_id, kind)
) STRICT;
CREATE INDEX socket_by_local ON socket_observation(protocol, local_ip, local_port, obs_id);
CREATE INDEX socket_by_peer ON socket_observation(protocol, peer_ip, peer_port, obs_id);

CREATE TABLE endpoint_observation (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'endpoint' CHECK (kind = 'endpoint'),
    protocol TEXT NOT NULL,
    ip BLOB NOT NULL CHECK (length(ip) IN (4,16)),
    port INTEGER CHECK (port BETWEEN 0 AND 65535),
    FOREIGN KEY (obs_id, kind) REFERENCES observation(obs_id, kind)
) STRICT;
CREATE INDEX endpoint_by_ip ON endpoint_observation(ip, protocol, port, obs_id);

CREATE TABLE runtime_snapshot (
    runtime_snapshot_id INTEGER PRIMARY KEY,
    input_id INTEGER NOT NULL REFERENCES source_input,
    runtime TEXT NOT NULL,
    runtime_version TEXT,
    executable_build_id TEXT,
    address_space_key TEXT NOT NULL,
    source_mode TEXT NOT NULL DEFAULT 'core' CHECK (source_mode IN ('core','resident_lime')),
    UNIQUE (input_id, address_space_key)
) STRICT;

CREATE TABLE runtime_observation (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('goroutine','runtime_object','stack_frame','code_unit','runtime_value')),
    runtime_snapshot_id INTEGER NOT NULL REFERENCES runtime_snapshot,
    local_key TEXT NOT NULL,
    type_name TEXT,
    address_be BLOB CHECK (length(address_be) = 8),
    FOREIGN KEY (obs_id, kind) REFERENCES observation(obs_id, kind),
    UNIQUE (runtime_snapshot_id, kind, local_key)
) STRICT;

-- Each rule defines named roles, count limits and the capture scopes it accepts.
CREATE TABLE relation_kind (
    kind TEXT PRIMARY KEY,
    scope_policy TEXT NOT NULL CHECK (scope_policy IN ('one_capture','cross_capture'))
) STRICT, WITHOUT ROWID;

CREATE TABLE relation_role (
    kind TEXT NOT NULL REFERENCES relation_kind,
    role TEXT NOT NULL,
    obs_kind TEXT NOT NULL,
    min_count INTEGER NOT NULL CHECK (min_count >= 0),
    max_count INTEGER NOT NULL CHECK (max_count >= min_count),
    PRIMARY KEY (kind, role),
    UNIQUE (kind, role, obs_kind)
) STRICT, WITHOUT ROWID;

CREATE TABLE relation (
    relation_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL REFERENCES relation_kind,
    instance_key TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('confirmed','candidate','ambiguous','unresolved','rejected')),
    time_order TEXT NOT NULL CHECK (time_order IN ('known','overlap','unknown','not_applicable')),
    reason_code TEXT NOT NULL,
    UNIQUE (kind, instance_key),
    UNIQUE (relation_id, kind)
) STRICT;

CREATE TABLE relation_member (
    relation_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    role TEXT NOT NULL,
    obs_id INTEGER NOT NULL,
    obs_kind TEXT NOT NULL,
    PRIMARY KEY (relation_id, role, obs_id),
    FOREIGN KEY (relation_id, kind) REFERENCES relation(relation_id, kind),
    FOREIGN KEY (kind, role, obs_kind) REFERENCES relation_role(kind, role, obs_kind),
    FOREIGN KEY (obs_id, obs_kind) REFERENCES observation(obs_id, kind)
) STRICT, WITHOUT ROWID;
CREATE INDEX relation_member_by_obs ON relation_member(obs_id, kind, role, relation_id);

CREATE TABLE relation_evidence (
    relation_id INTEGER NOT NULL REFERENCES relation,
    span_id INTEGER NOT NULL REFERENCES source_span,
    role TEXT NOT NULL CHECK (role IN ('support','counterevidence','context')),
    PRIMARY KEY (relation_id, span_id, role)
) STRICT, WITHOUT ROWID;
CREATE INDEX relation_evidence_by_span ON relation_evidence(span_id, relation_id);

CREATE TABLE relation_dependency (
    relation_id INTEGER NOT NULL REFERENCES relation,
    dependency_id INTEGER NOT NULL REFERENCES relation,
    PRIMARY KEY (relation_id, dependency_id),
    CHECK (dependency_id < relation_id)
) STRICT, WITHOUT ROWID;

-- A narrow result table for the hot process-to-peer question, backed by saved relations.
CREATE TABLE network_path (
    path_id INTEGER PRIMARY KEY,
    path_kind TEXT NOT NULL DEFAULT 'network_path' CHECK (path_kind = 'network_path'),
    local_process_id INTEGER NOT NULL REFERENCES process_observation,
    local_socket_id INTEGER REFERENCES socket_observation,
    remote_endpoint_id INTEGER REFERENCES endpoint_observation,
    service_obs_id INTEGER,
    service_kind TEXT NOT NULL DEFAULT 'service' CHECK (service_kind = 'service'),
    backend_pod_id INTEGER REFERENCES pod_observation,
    peer_process_id INTEGER REFERENCES process_observation,
    peer_socket_id INTEGER REFERENCES socket_observation,
    flow_basis TEXT NOT NULL CHECK (flow_basis IN ('configured','socket_state','conntrack','time_wait','recorded_exchange')),
    peer_state TEXT NOT NULL CHECK (peer_state IN ('confirmed','candidate','ambiguous','endpoint_only','unknown')),
    FOREIGN KEY (path_id, path_kind) REFERENCES relation(relation_id, kind),
    FOREIGN KEY (service_obs_id, service_kind) REFERENCES observation(obs_id, kind),
    CHECK ((peer_process_id IS NOT NULL) = (peer_state = 'confirmed')),
    CHECK (peer_state <> 'endpoint_only' OR remote_endpoint_id IS NOT NULL),
    CHECK (peer_state <> 'confirmed' OR (local_socket_id IS NOT NULL AND peer_socket_id IS NOT NULL AND flow_basis IN ('socket_state','conntrack','recorded_exchange')))
) STRICT;
CREATE INDEX network_path_by_local ON network_path(local_process_id, path_id);
CREATE INDEX network_path_by_peer ON network_path(peer_process_id, path_id) WHERE peer_process_id IS NOT NULL;
CREATE INDEX network_path_by_endpoint ON network_path(remote_endpoint_id, path_id) WHERE remote_endpoint_id IS NOT NULL;

CREATE TABLE network_path_step (
    path_id INTEGER NOT NULL REFERENCES network_path,
    step INTEGER NOT NULL CHECK (step >= 0),
    relation_id INTEGER NOT NULL REFERENCES relation,
    PRIMARY KEY (path_id, step),
    FOREIGN KEY (path_id, relation_id) REFERENCES relation_dependency(relation_id, dependency_id)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER result_starts_building BEFORE INSERT ON result
WHEN NEW.state <> 'building' BEGIN
    SELECT RAISE(ABORT, 'a result must start in building state');
END;

CREATE TRIGGER result_publish BEFORE UPDATE OF state ON result BEGIN
    SELECT RAISE(ABORT, 'invalid result state transition')
    WHERE OLD.state <> 'building' OR NEW.state = 'building';
    SELECT RAISE(ABORT, 'missing required input kind')
    WHERE NOT EXISTS (SELECT 1 FROM source_input WHERE kind = 'core')
    OR EXISTS (
        SELECT 1 FROM capture c
        WHERE NOT EXISTS (SELECT 1 FROM source_input i WHERE i.capture_id = c.capture_id AND i.kind = 'lime')
        OR NOT EXISTS (SELECT 1 FROM source_input i WHERE i.capture_id = c.capture_id AND i.kind = 'isf')
        OR EXISTS (SELECT 1 FROM source_input i WHERE i.capture_id = c.capture_id AND i.kind = 'core')
           <> EXISTS (SELECT 1 FROM source_input i WHERE i.capture_id = c.capture_id AND i.kind = 'pod_manifest')
    );
    SELECT RAISE(ABORT, 'missing capture coverage')
    WHERE EXISTS (SELECT 1 FROM capture c WHERE NOT EXISTS (SELECT 1 FROM coverage v WHERE v.capture_id = c.capture_id));
    SELECT RAISE(ABORT, 'primary evidence is from another capture')
    WHERE EXISTS (
        SELECT 1 FROM observation o JOIN source_span s ON s.span_id = o.primary_span_id JOIN source_input i ON i.input_id = s.input_id
        WHERE i.capture_id <> o.capture_id
    );
    SELECT RAISE(ABORT, 'invalid runtime input')
    WHERE EXISTS (
        SELECT 1 FROM runtime_snapshot x JOIN source_input i ON i.input_id = x.input_id
        WHERE i.kind <> CASE x.source_mode WHEN 'core' THEN 'core' WHEN 'resident_lime' THEN 'lime' END
    ) OR EXISTS (
        SELECT 1 FROM runtime_observation ro JOIN observation o ON o.obs_id = ro.obs_id
        JOIN runtime_snapshot x ON x.runtime_snapshot_id = ro.runtime_snapshot_id
        JOIN source_input i ON i.input_id = x.input_id WHERE i.capture_id <> o.capture_id
    );
    SELECT RAISE(ABORT, 'evidence bytes are out of bounds')
    WHERE EXISTS (
        SELECT 1 FROM source_span s JOIN source_input i ON i.input_id = s.input_id
        WHERE s.file_offset > i.size_bytes OR s.length_bytes > i.size_bytes - s.file_offset
    ) OR EXISTS (
        SELECT 1 FROM span_piece p JOIN source_span s ON s.span_id = p.span_id JOIN byte_chunk b ON b.chunk_id = p.chunk_id
        WHERE s.length_bytes IS NULL OR p.length_bytes > s.length_bytes - p.span_offset
        OR p.length_bytes > b.raw_length - p.chunk_offset
    );
    SELECT RAISE(ABORT, 'evidence pieces overlap')
    WHERE EXISTS (
        SELECT 1 FROM (
            SELECT span_offset, lag(span_offset + length_bytes) OVER (PARTITION BY span_id ORDER BY span_offset) AS previous_end
            FROM span_piece
        ) WHERE span_offset < previous_end
    );
    SELECT RAISE(ABORT, 'relation has missing or invalid participants')
    WHERE EXISTS (
        SELECT 1 FROM relation r
        WHERE NOT EXISTS (SELECT 1 FROM relation_member m WHERE m.relation_id = r.relation_id)
        OR EXISTS (
            SELECT 1 FROM relation_role rr
            WHERE rr.kind = r.kind AND (
                SELECT count(*) FROM relation_member m WHERE m.relation_id = r.relation_id AND m.role = rr.role
            ) NOT BETWEEN rr.min_count AND rr.max_count
        )
    );
    SELECT RAISE(ABORT, 'single-capture relation crossed captures')
    WHERE EXISTS (
        SELECT 1 FROM relation r JOIN relation_kind k ON k.kind = r.kind
        JOIN relation_member m ON m.relation_id = r.relation_id
        JOIN observation o ON o.obs_id = m.obs_id
        WHERE k.scope_policy = 'one_capture'
        GROUP BY r.relation_id HAVING min(o.capture_id) <> max(o.capture_id)
    );
    SELECT RAISE(ABORT, 'relation has no recorded basis')
    WHERE EXISTS (
        SELECT 1 FROM relation r
        WHERE NOT EXISTS (SELECT 1 FROM relation_evidence e WHERE e.relation_id = r.relation_id)
        AND NOT EXISTS (SELECT 1 FROM relation_dependency d WHERE d.relation_id = r.relation_id)
    );
    SELECT RAISE(ABORT, 'network path has no saved steps')
    WHERE EXISTS (
        SELECT 1 FROM network_path p
        WHERE NOT EXISTS (SELECT 1 FROM network_path_step s WHERE s.path_id = p.path_id)
    );
    SELECT RAISE(ABORT, 'network path step order has gaps')
    WHERE EXISTS (
        SELECT 1 FROM network_path_step GROUP BY path_id HAVING min(step) <> 0 OR max(step) <> count(*) - 1
    );
    SELECT RAISE(ABORT, 'network path does not match its saved relation')
    WHERE EXISTS (
        SELECT 1 FROM network_path p JOIN relation r ON r.relation_id = p.path_id
        WHERE EXISTS (
            SELECT 1 FROM (
                SELECT 'local_process' AS role, p.local_process_id AS obs_id
                UNION ALL SELECT 'local_socket', p.local_socket_id
                UNION ALL SELECT 'remote_endpoint', p.remote_endpoint_id
                UNION ALL SELECT 'service', p.service_obs_id
                UNION ALL SELECT 'backend_pod', p.backend_pod_id
                UNION ALL SELECT 'peer_process', p.peer_process_id
                UNION ALL SELECT 'peer_socket', p.peer_socket_id
            ) actual
            WHERE actual.obs_id IS NOT NULL AND NOT EXISTS (
                SELECT 1 FROM relation_member m WHERE m.relation_id = p.path_id AND m.role = actual.role AND m.obs_id = actual.obs_id
            )
        )
        OR (p.peer_state = 'confirmed' AND (
            r.status <> 'confirmed'
            OR EXISTS (
                SELECT 1 FROM network_path_step s JOIN relation step ON step.relation_id = s.relation_id
                WHERE s.path_id = p.path_id AND step.status <> 'confirmed'
            )
        ))
    );
    SELECT RAISE(ABORT, 'incomplete coverage requires ready_partial')
    WHERE NEW.state = 'ready' AND EXISTS (
        SELECT 1 FROM coverage WHERE state NOT IN ('complete','not_applicable')
    );
END;

COMMIT;

-- Complete versioned output records and run-level coverage for the same analysis.db.
PRAGMA foreign_keys = ON;
BEGIN;

CREATE TABLE source_input_detail (
    input_id INTEGER PRIMARY KEY REFERENCES source_input,
    input_role TEXT NOT NULL,
    paired_manifest_id INTEGER REFERENCES source_input,
    original_time_unit TEXT,
    original_clock_kind TEXT,
    original_start TEXT,
    original_end TEXT,
    recorded_metadata_json TEXT CHECK (json_type(recorded_metadata_json) = 'object')
) STRICT;

CREATE TABLE feature_contract (
    feature TEXT PRIMARY KEY,
    contract_version INTEGER NOT NULL CHECK (contract_version > 0),
    required INTEGER NOT NULL CHECK (required IN (0,1))
) STRICT, WITHOUT ROWID;

INSERT INTO feature_contract VALUES
    ('inputs_and_scope',1,1),('workload_inventory',1,1),('process_and_thread',1,1),
    ('memory_and_structures',1,1),('process_resources',1,1),('kernel_network',1,1),
    ('network_attribution',1,1),('runtime_identification',1,1),('runtime_state',1,1),
    ('recovered_code',1,1),('function_flow',1,1),('requests_and_sessions',1,1),
    ('control_socket_calls',1,1),('host_and_isolation',1,1),('file_and_content_recovery',1,1),
    ('kernel_residuals',1,1),('api_usage',1,1),('secrets_and_identity',1,1),
    ('account_chains',1,1),('image_flows',1,1),('forensic_chains',1,1),
    ('timeline',1,1),('pod_diff',1,1),('pod_dossier',1,1),
    ('indicators',1,1),('diagnostics_and_artifacts',1,1),('raw_inventory',1,1),
    ('memory_page_relations',1,0),('kernel_resource_graph',1,0),
    ('runtime_reference_graph',1,0),('socket_programs',1,0);

CREATE TABLE feature_result_state (
    feature TEXT NOT NULL REFERENCES feature_contract,
    scope_key TEXT NOT NULL,
    capture_id INTEGER REFERENCES capture,
    state TEXT NOT NULL CHECK (state IN ('complete','partial','not_collected','read_failed','unsupported','not_applicable','not_run')),
    result_count INTEGER CHECK (result_count >= 0),
    reason_code TEXT,
    CHECK (state <> 'complete' OR result_count IS NOT NULL),
    CHECK (state = 'complete' OR reason_code IS NOT NULL),
    CHECK (scope_key <> 'result' OR capture_id IS NULL),
    PRIMARY KEY (feature, scope_key)
) STRICT, WITHOUT ROWID;

-- The analyzer writes the full emitted object here when a Reader surface needs its
-- original nested shape. Indexed facts and joins still use observation and relation.
CREATE TABLE saved_record (
    record_id INTEGER PRIMARY KEY,
    feature TEXT NOT NULL REFERENCES feature_contract,
    record_kind TEXT NOT NULL,
    record_version INTEGER NOT NULL CHECK (record_version > 0),
    capture_id INTEGER REFERENCES capture,
    scope_key TEXT NOT NULL,
    record_key TEXT NOT NULL,
    obs_id INTEGER REFERENCES observation,
    relation_id INTEGER REFERENCES relation,
    payload_json TEXT NOT NULL CHECK (json_valid(payload_json)),
    UNIQUE (feature, record_kind, scope_key, record_key)
) STRICT;
CREATE INDEX saved_record_list ON saved_record(feature, record_kind, scope_key, record_id);
CREATE INDEX saved_record_observation ON saved_record(obs_id, record_id) WHERE obs_id IS NOT NULL;
CREATE INDEX saved_record_relation ON saved_record(relation_id, record_id) WHERE relation_id IS NOT NULL;

CREATE TABLE saved_record_evidence (
    record_id INTEGER NOT NULL REFERENCES saved_record,
    span_id INTEGER NOT NULL REFERENCES source_span,
    role TEXT NOT NULL,
    PRIMARY KEY (record_id, span_id, role)
) STRICT, WITHOUT ROWID;

CREATE TABLE result_artifact (
    artifact_id INTEGER PRIMARY KEY,
    feature TEXT NOT NULL REFERENCES feature_contract,
    capture_id INTEGER REFERENCES capture,
    logical_name TEXT NOT NULL,
    artifact_kind TEXT NOT NULL,
    original_record_id INTEGER REFERENCES saved_record,
    obs_id INTEGER REFERENCES observation,
    source_span_id INTEGER REFERENCES source_span,
    body_span_id INTEGER REFERENCES source_span,
    status TEXT NOT NULL,
    reason_code TEXT
) STRICT;
CREATE INDEX result_artifact_name ON result_artifact(capture_id, logical_name, artifact_id);

CREATE TABLE analysis_diagnostic (
    diagnostic_id INTEGER PRIMARY KEY,
    feature TEXT NOT NULL REFERENCES feature_contract,
    capture_id INTEGER REFERENCES capture,
    obs_id INTEGER REFERENCES observation,
    input_id INTEGER REFERENCES source_input,
    span_id INTEGER REFERENCES source_span,
    severity TEXT NOT NULL,
    code TEXT NOT NULL,
    subject_key TEXT,
    message TEXT NOT NULL,
    detail_json TEXT CHECK (json_type(detail_json) = 'object')
) STRICT;
CREATE INDEX diagnostic_scope ON analysis_diagnostic(capture_id, feature, severity, diagnostic_id);

CREATE TABLE indicator_evidence (
    indicator_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('ip','domain','url','sha256')),
    value TEXT NOT NULL,
    obs_id INTEGER REFERENCES observation,
    relation_id INTEGER REFERENCES relation,
    hash_coverage TEXT CHECK (hash_coverage IN ('complete','partial','unavailable')),
    CHECK ((obs_id IS NOT NULL) <> (relation_id IS NOT NULL)),
    CHECK ((kind = 'sha256') = (hash_coverage IS NOT NULL))
) STRICT;
CREATE INDEX indicator_lookup ON indicator_evidence(kind, value, indicator_id);

CREATE TRIGGER result_require_feature_status BEFORE UPDATE OF state ON result
WHEN NEW.state IN ('ready','ready_partial')
BEGIN
    SELECT RAISE(ABORT, 'required analysis feature has no result status')
    WHERE EXISTS (
        SELECT 1 FROM feature_contract f WHERE f.required = 1 AND NOT EXISTS (
            SELECT 1 FROM feature_result_state s WHERE s.feature = f.feature AND s.scope_key = 'result'
        )
    );
    SELECT RAISE(ABORT, 'incomplete required features require ready_partial')
    WHERE NEW.state = 'ready' AND EXISTS (
        SELECT 1 FROM feature_result_state s JOIN feature_contract f USING (feature)
        WHERE f.required = 1 AND s.state NOT IN ('complete','not_applicable')
    );
END;

COMMIT;

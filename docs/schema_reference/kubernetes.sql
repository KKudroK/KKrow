-- Load after schema.sql and runtime.sql into the same analysis.db.
PRAGMA foreign_keys = ON;
BEGIN;

-- Pod inventory is scoped by the parent observation. Contradictory reports stay separate.
CREATE TABLE pod_inventory_detail (
    pod_obs_id INTEGER PRIMARY KEY REFERENCES pod_observation,
    source_kind TEXT NOT NULL,
    state TEXT,
    pod_ip BLOB CHECK (length(pod_ip) IN (4,16)),
    netns_key TEXT,
    cgroup_path TEXT,
    sandbox_id TEXT,
    qos_class TEXT,
    service_account_name TEXT,
    host_network INTEGER CHECK (host_network IN (0,1)),
    host_pid INTEGER CHECK (host_pid IN (0,1)),
    host_ipc INTEGER CHECK (host_ipc IN (0,1)),
    privileged INTEGER CHECK (privileged IN (0,1))
) STRICT;
CREATE INDEX pod_inventory_by_ip ON pod_inventory_detail(pod_ip,pod_obs_id) WHERE pod_ip IS NOT NULL;

-- Owners, accounts, role bindings, volumes and other Kubernetes objects share this table.
CREATE TABLE k8s_object_observation (
    obs_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'k8s_object' CHECK (kind = 'k8s_object'),
    api_group TEXT,
    api_version TEXT,
    resource_kind TEXT NOT NULL,
    namespace TEXT,
    name TEXT,
    object_uid TEXT,
    resource_version TEXT,
    source_kind TEXT NOT NULL,
    object_span_id INTEGER REFERENCES source_span,
    FOREIGN KEY (obs_id,capture_id,kind) REFERENCES observation(obs_id,capture_id,kind)
) STRICT;
CREATE INDEX k8s_object_by_uid ON k8s_object_observation(object_uid,obs_id) WHERE object_uid IS NOT NULL;
CREATE INDEX k8s_object_by_name ON k8s_object_observation(capture_id,resource_kind,namespace,name,obs_id);

CREATE TABLE service_observation (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'service' CHECK (kind = 'service'),
    service_uid TEXT,
    namespace TEXT,
    name TEXT,
    service_type TEXT,
    proxy_mode TEXT,
    FOREIGN KEY (obs_id,kind) REFERENCES observation(obs_id,kind)
) STRICT;
CREATE INDEX service_by_uid ON service_observation(service_uid,obs_id) WHERE service_uid IS NOT NULL;
CREATE INDEX service_by_name ON service_observation(namespace,name,obs_id);

CREATE TABLE service_frontend (
    service_obs_id INTEGER NOT NULL REFERENCES service_observation,
    endpoint_obs_id INTEGER NOT NULL REFERENCES endpoint_observation,
    relation_id INTEGER NOT NULL,
    relation_kind TEXT NOT NULL DEFAULT 'k8s_service_frontend' CHECK (relation_kind = 'k8s_service_frontend'),
    port_name TEXT,
    frontend_kind TEXT NOT NULL,
    PRIMARY KEY (service_obs_id,endpoint_obs_id),
    FOREIGN KEY (relation_id,relation_kind) REFERENCES relation(relation_id,kind)
) STRICT, WITHOUT ROWID;
CREATE INDEX service_frontend_by_address ON service_frontend(endpoint_obs_id,service_obs_id);

-- Configured destinations remain independent of network_path's observed connection.
CREATE TABLE service_backend (
    relation_id INTEGER PRIMARY KEY,
    relation_kind TEXT NOT NULL DEFAULT 'k8s_service_backend' CHECK (relation_kind = 'k8s_service_backend'),
    service_obs_id INTEGER NOT NULL REFERENCES service_observation,
    frontend_obs_id INTEGER REFERENCES endpoint_observation,
    backend_obs_id INTEGER NOT NULL REFERENCES endpoint_observation,
    backend_pod_obs_id INTEGER REFERENCES pod_observation,
    readiness INTEGER CHECK (readiness IN (0,1)),
    serving INTEGER CHECK (serving IN (0,1)),
    terminating INTEGER CHECK (terminating IN (0,1)),
    configuration_source TEXT NOT NULL,
    FOREIGN KEY (relation_id,relation_kind) REFERENCES relation(relation_id,kind)
) STRICT;
CREATE INDEX service_backend_by_service ON service_backend(service_obs_id,frontend_obs_id,relation_id);
CREATE INDEX service_backend_by_endpoint ON service_backend(backend_obs_id,relation_id);

CREATE TABLE image_observation (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'image' CHECK (kind = 'image'),
    reference TEXT,
    digest_kind TEXT,
    digest TEXT,
    source_kind TEXT NOT NULL,
    CHECK ((digest_kind IS NULL) = (digest IS NULL)),
    FOREIGN KEY (obs_id,kind) REFERENCES observation(obs_id,kind)
) STRICT;
CREATE INDEX image_by_digest ON image_observation(digest_kind,digest,obs_id) WHERE digest IS NOT NULL;

CREATE TABLE cri_observation (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'cri' CHECK (kind = 'cri'),
    runtime TEXT,
    action TEXT,
    object_kind TEXT,
    container_id TEXT,
    sandbox_id TEXT,
    reported_pod_uid TEXT,
    reported_namespace TEXT,
    reported_name TEXT,
    source_kind TEXT NOT NULL,
    payload_span_id INTEGER REFERENCES source_span,
    FOREIGN KEY (obs_id,kind) REFERENCES observation(obs_id,kind)
) STRICT;
CREATE INDEX cri_by_container ON cri_observation(container_id,obs_id) WHERE container_id IS NOT NULL;
CREATE INDEX cri_by_pod ON cri_observation(reported_pod_uid,obs_id) WHERE reported_pod_uid IS NOT NULL;

-- The “same exchange” and the peer are relations. Each half or memory buffer remains readable alone.
CREATE TABLE application_message (
    obs_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'application_message' CHECK (kind = 'application_message'),
    runtime_session_id INTEGER REFERENCES runtime_session,
    protocol TEXT NOT NULL,
    message_kind TEXT NOT NULL,
    source_kind TEXT NOT NULL,
    direction TEXT,
    stream_id INTEGER CHECK (stream_id >= 0),
    sequence_key TEXT,
    method TEXT,
    status_code INTEGER,
    scheme TEXT,
    authority TEXT,
    path_or_uri TEXT,
    content_type TEXT,
    reported_length INTEGER CHECK (reported_length >= 0),
    recovered_length INTEGER CHECK (recovered_length >= 0),
    data_state TEXT NOT NULL CHECK (data_state IN ('complete','partial','not_collected','read_failed','unsupported','not_applicable')),
    FOREIGN KEY (obs_id,capture_id,kind) REFERENCES observation(obs_id,capture_id,kind)
) STRICT;
CREATE INDEX application_message_by_protocol ON application_message(capture_id,protocol,obs_id);
CREATE INDEX application_message_by_session ON application_message(runtime_session_id,obs_id) WHERE runtime_session_id IS NOT NULL;

-- Link a parsed field to an exact range. Runtime sessions own reassembled payload pieces.
CREATE TABLE application_message_field_span (
    message_obs_id INTEGER NOT NULL REFERENCES application_message,
    field_key TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    span_id INTEGER NOT NULL REFERENCES source_span,
    PRIMARY KEY (message_obs_id,field_key,ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE application_message_header (
    message_obs_id INTEGER NOT NULL REFERENCES application_message,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    normalized_name TEXT NOT NULL,
    original_name BLOB NOT NULL,
    original_value BLOB NOT NULL,
    source_span_id INTEGER REFERENCES source_span,
    PRIMARY KEY (message_obs_id,ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE application_message_correlation (
    message_obs_id INTEGER NOT NULL REFERENCES application_message,
    id_kind TEXT NOT NULL,
    id_value TEXT NOT NULL,
    PRIMARY KEY (message_obs_id,id_kind,id_value)
) STRICT, WITHOUT ROWID;
CREATE INDEX application_message_by_correlation ON application_message_correlation(id_kind,id_value,message_obs_id);

CREATE TABLE session_message_lookup (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    message_obs_id INTEGER NOT NULL REFERENCES application_message,
    pod_obs_id INTEGER REFERENCES pod_observation,
    process_obs_id INTEGER REFERENCES process_observation,
    fd_obs_id INTEGER REFERENCES fd_observation,
    socket_obs_id INTEGER REFERENCES socket_observation,
    network_path_id INTEGER REFERENCES network_path,
    endpoint_obs_id INTEGER REFERENCES endpoint_observation
) STRICT;
CREATE INDEX session_by_message ON session_message_lookup(message_obs_id,relation_id);
CREATE INDEX session_by_pod ON session_message_lookup(pod_obs_id,relation_id) WHERE pod_obs_id IS NOT NULL;
CREATE INDEX session_by_process ON session_message_lookup(process_obs_id,relation_id) WHERE process_obs_id IS NOT NULL;

CREATE TABLE k8s_api_request (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'k8s_api_request' CHECK (kind = 'k8s_api_request'),
    message_obs_id INTEGER REFERENCES application_message,
    endpoint_obs_id INTEGER REFERENCES endpoint_observation,
    method TEXT,
    request_uri TEXT,
    api_group TEXT,
    api_version TEXT,
    resource TEXT,
    subresource TEXT,
    namespace TEXT,
    object_name TEXT,
    object_uid TEXT,
    server_identity TEXT NOT NULL,
    FOREIGN KEY (obs_id,kind) REFERENCES observation(obs_id,kind)
) STRICT;
CREATE INDEX k8s_request_by_target ON k8s_api_request(resource,namespace,object_name,obs_id);

CREATE TABLE k8s_audit_observation (
    obs_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'k8s_audit' CHECK (kind = 'k8s_audit'),
    audit_id TEXT,
    stage TEXT,
    verb TEXT,
    request_uri TEXT,
    actor_name TEXT,
    actor_uid TEXT,
    impersonated_actor TEXT,
    resource TEXT,
    namespace TEXT,
    object_name TEXT,
    object_uid TEXT,
    response_status INTEGER CHECK (response_status BETWEEN 100 AND 599),
    record_span_id INTEGER REFERENCES source_span,
    FOREIGN KEY (obs_id,capture_id,kind) REFERENCES observation(obs_id,capture_id,kind)
) STRICT;
CREATE INDEX k8s_audit_by_id ON k8s_audit_observation(capture_id,audit_id,stage,obs_id) WHERE audit_id IS NOT NULL;
CREATE INDEX k8s_audit_by_object ON k8s_audit_observation(resource,namespace,object_name,obs_id);
CREATE INDEX k8s_audit_by_actor ON k8s_audit_observation(actor_name,obs_id) WHERE actor_name IS NOT NULL;

CREATE TABLE unix_socket_name (
    socket_obs_id INTEGER PRIMARY KEY REFERENCES socket_observation,
    name_kind TEXT NOT NULL CHECK (name_kind IN ('unnamed','unreadable','abstract','pathname')),
    name_raw BLOB,
    CHECK ((name_raw IS NOT NULL) = (name_kind IN ('abstract','pathname')))
) STRICT;
CREATE INDEX unix_socket_by_name ON unix_socket_name(name_kind,name_raw,socket_obs_id) WHERE name_raw IS NOT NULL;

CREATE TABLE control_connection (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    capture_id INTEGER NOT NULL REFERENCES capture,
    server_socket_obs_id INTEGER REFERENCES socket_observation,
    service_kind TEXT,
    candidate_path TEXT
) STRICT;
CREATE INDEX control_connection_by_service ON control_connection(capture_id,service_kind,relation_id);

CREATE TABLE control_call (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    connection_id INTEGER NOT NULL REFERENCES control_connection,
    stream_id INTEGER CHECK (stream_id >= 0),
    method TEXT,
    request_obs_id INTEGER REFERENCES application_message,
    response_obs_id INTEGER REFERENCES application_message,
    target_container_obs_id INTEGER REFERENCES container_observation,
    target_pod_obs_id INTEGER REFERENCES pod_observation,
    response_semantics TEXT,
    grpc_status INTEGER,
    exit_code INTEGER,
    FOREIGN KEY (relation_id,connection_id) REFERENCES relation_dependency(relation_id,dependency_id)
) STRICT;
CREATE INDEX control_call_by_connection ON control_call(connection_id,stream_id,relation_id);
CREATE INDEX control_call_by_pod ON control_call(target_pod_obs_id,relation_id) WHERE target_pod_obs_id IS NOT NULL;

-- Credentials are grouped by verified full fingerprints. Occurrence and use are separate relations.
CREATE TABLE credential_value (
    credential_id INTEGER PRIMARY KEY,
    credential_kind TEXT NOT NULL,
    fingerprint BLOB NOT NULL CHECK (length(fingerprint) = 32),
    raw_span_id INTEGER REFERENCES source_span,
    raw_chunk_id INTEGER REFERENCES byte_chunk,
    UNIQUE (credential_kind,fingerprint)
) STRICT;

CREATE TABLE credential_sighting (
    obs_id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL DEFAULT 'credential_sighting' CHECK (kind = 'credential_sighting'),
    credential_id INTEGER NOT NULL REFERENCES credential_value,
    location_kind TEXT NOT NULL,
    key_or_label TEXT,
    address_or_path TEXT,
    FOREIGN KEY (obs_id,kind) REFERENCES observation(obs_id,kind)
) STRICT;
CREATE INDEX credential_sighting_by_value ON credential_sighting(credential_id,obs_id);

CREATE TABLE credential_claim (
    sighting_obs_id INTEGER PRIMARY KEY REFERENCES credential_sighting,
    issuer TEXT,
    namespace TEXT,
    service_account TEXT,
    pod_name TEXT,
    pod_uid TEXT,
    expires_at_ms INTEGER,
    verification_state TEXT NOT NULL
) STRICT;
CREATE INDEX credential_claim_by_account ON credential_claim(namespace,service_account,sighting_obs_id);

CREATE TABLE credential_holder_lookup (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    sighting_obs_id INTEGER NOT NULL REFERENCES credential_sighting,
    pod_obs_id INTEGER REFERENCES pod_observation,
    process_obs_id INTEGER REFERENCES process_observation,
    request_obs_id INTEGER REFERENCES k8s_api_request,
    attribution_kind TEXT NOT NULL,
    mismatch_code TEXT
) STRICT;
CREATE INDEX credential_holder_by_sighting ON credential_holder_lookup(sighting_obs_id,relation_id);
CREATE INDEX credential_holder_by_pod ON credential_holder_lookup(pod_obs_id,relation_id) WHERE pod_obs_id IS NOT NULL;
CREATE INDEX credential_holder_by_request ON credential_holder_lookup(request_obs_id,relation_id) WHERE request_obs_id IS NOT NULL;

CREATE TABLE credential_lineage (
    credential_id INTEGER PRIMARY KEY REFERENCES credential_value,
    origin_relation_id INTEGER REFERENCES relation,
    sighting_count INTEGER NOT NULL CHECK (sighting_count >= 0),
    cross_pod_spread INTEGER NOT NULL CHECK (cross_pod_spread IN (0,1)),
    cross_node_spread INTEGER NOT NULL CHECK (cross_node_spread IN (0,1))
) STRICT;
CREATE INDEX credential_lineage_by_spread ON credential_lineage(cross_node_spread,cross_pod_spread,credential_id);

CREATE TABLE api_usage_summary (
    capture_id INTEGER NOT NULL REFERENCES capture,
    feature TEXT NOT NULL DEFAULT 'api_usage' CHECK (feature = 'api_usage'),
    scope_key TEXT NOT NULL,
    token_count INTEGER NOT NULL CHECK (token_count >= 0),
    request_count INTEGER NOT NULL CHECK (request_count >= 0),
    PRIMARY KEY (capture_id,scope_key),
    FOREIGN KEY (capture_id,feature,scope_key) REFERENCES coverage(capture_id,feature,scope_key)
) STRICT, WITHOUT ROWID;

CREATE TABLE namespace_observation (
    obs_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'namespace' CHECK (kind = 'namespace'),
    namespace_kind TEXT NOT NULL,
    address_be BLOB CHECK (length(address_be) = 8),
    inode_number INTEGER CHECK (inode_number >= 0),
    owner_userns_address_be BLOB CHECK (length(owner_userns_address_be) = 8),
    FOREIGN KEY (obs_id,capture_id,kind) REFERENCES observation(obs_id,capture_id,kind)
) STRICT;
CREATE INDEX namespace_by_identity ON namespace_observation(capture_id,namespace_kind,inode_number,obs_id);

CREATE TABLE task_isolation_observation (
    obs_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'task_isolation' CHECK (kind = 'task_isolation'),
    host_tid INTEGER CHECK (host_tid > 0),
    host_tgid INTEGER CHECK (host_tgid > 0),
    task_addr_be BLOB CHECK (length(task_addr_be) = 8),
    user_namespace_obs_id INTEGER REFERENCES namespace_observation,
    root_mount_addr_be BLOB CHECK (length(root_mount_addr_be) = 8),
    root_dentry_addr_be BLOB CHECK (length(root_dentry_addr_be) = 8),
    uid INTEGER CHECK (uid BETWEEN 0 AND 4294967295),
    euid INTEGER CHECK (euid BETWEEN 0 AND 4294967295),
    gid INTEGER CHECK (gid BETWEEN 0 AND 4294967295),
    egid INTEGER CHECK (egid BETWEEN 0 AND 4294967295),
    effective_capabilities_be BLOB CHECK (length(effective_capabilities_be) = 8),
    seccomp_mode INTEGER CHECK (seccomp_mode >= 0),
    no_new_privs INTEGER CHECK (no_new_privs IN (0,1)),
    FOREIGN KEY (obs_id,capture_id,kind) REFERENCES observation(obs_id,capture_id,kind)
) STRICT;
CREATE INDEX task_isolation_by_tid ON task_isolation_observation(capture_id,host_tgid,host_tid,obs_id);

CREATE TABLE mount_observation (
    obs_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL,
    kind TEXT NOT NULL DEFAULT 'mount' CHECK (kind = 'mount'),
    namespace_obs_id INTEGER REFERENCES namespace_observation,
    address_be BLOB CHECK (length(address_be) = 8),
    root_dentry_be BLOB CHECK (length(root_dentry_be) = 8),
    superblock_addr_be BLOB CHECK (length(superblock_addr_be) = 8),
    container_path TEXT,
    filesystem TEXT,
    flags_be BLOB CHECK (length(flags_be) = 8),
    superblock_flags_be BLOB CHECK (length(superblock_flags_be) = 8),
    FOREIGN KEY (obs_id,capture_id,kind) REFERENCES observation(obs_id,capture_id,kind)
) STRICT;
CREATE INDEX mount_by_path ON mount_observation(capture_id,container_path,obs_id);
CREATE INDEX mount_by_namespace ON mount_observation(namespace_obs_id,obs_id) WHERE namespace_obs_id IS NOT NULL;

CREATE TABLE host_access (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    source_process_obs_id INTEGER REFERENCES process_observation,
    source_isolation_obs_id INTEGER REFERENCES task_isolation_observation,
    source_pod_obs_id INTEGER REFERENCES pod_observation,
    mount_obs_id INTEGER REFERENCES mount_observation,
    target_namespace_obs_id INTEGER REFERENCES namespace_observation,
    target_resource_obs_id INTEGER REFERENCES observation,
    fd_obs_id INTEGER REFERENCES fd_observation,
    access_kind TEXT NOT NULL,
    access_basis TEXT NOT NULL CHECK (access_basis IN ('configured','shared_scope','open_handle','inflight','recorded_event','residual')),
    host_path TEXT,
    container_path TEXT,
    CHECK (source_process_obs_id IS NOT NULL OR source_isolation_obs_id IS NOT NULL OR source_pod_obs_id IS NOT NULL)
) STRICT;
CREATE INDEX host_access_by_pod ON host_access(source_pod_obs_id,access_kind,relation_id) WHERE source_pod_obs_id IS NOT NULL;
CREATE INDEX host_access_by_process ON host_access(source_process_obs_id,relation_id) WHERE source_process_obs_id IS NOT NULL;
CREATE INDEX host_access_by_path ON host_access(host_path,relation_id) WHERE host_path IS NOT NULL;

CREATE TABLE forensic_chain (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    chain_kind TEXT NOT NULL,
    source_pod_obs_id INTEGER REFERENCES pod_observation,
    target_pod_obs_id INTEGER REFERENCES pod_observation,
    title TEXT NOT NULL
) STRICT;
CREATE INDEX forensic_chain_by_kind ON forensic_chain(chain_kind,relation_id);
CREATE INDEX forensic_chain_by_source ON forensic_chain(source_pod_obs_id,chain_kind,relation_id) WHERE source_pod_obs_id IS NOT NULL;
CREATE INDEX forensic_chain_by_target ON forensic_chain(target_pod_obs_id,chain_kind,relation_id) WHERE target_pod_obs_id IS NOT NULL;

CREATE TABLE forensic_chain_stage (
    chain_id INTEGER NOT NULL REFERENCES forensic_chain,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    stage_role TEXT NOT NULL,
    step_relation_id INTEGER NOT NULL REFERENCES relation,
    PRIMARY KEY (chain_id,ordinal),
    FOREIGN KEY (chain_id,step_relation_id) REFERENCES relation_dependency(relation_id,dependency_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE service_account_chain (
    chain_id INTEGER PRIMARY KEY REFERENCES forensic_chain,
    namespace TEXT NOT NULL,
    source_account TEXT NOT NULL,
    target_account_candidate TEXT NOT NULL,
    source_request_obs_id INTEGER NOT NULL REFERENCES k8s_api_request,
    target_request_obs_id INTEGER NOT NULL REFERENCES k8s_api_request,
    workload_reference_obs_id INTEGER REFERENCES observation,
    account_creation_state TEXT NOT NULL
) STRICT;
CREATE INDEX service_account_chain_by_source ON service_account_chain(namespace,source_account,chain_id);
CREATE INDEX service_account_chain_by_target ON service_account_chain(namespace,target_account_candidate,chain_id);

CREATE TABLE workload_image_flow (
    chain_id INTEGER PRIMARY KEY REFERENCES forensic_chain,
    event_marker TEXT NOT NULL,
    workload_session_id INTEGER NOT NULL REFERENCES runtime_session,
    workload_post_session_id INTEGER REFERENCES runtime_session,
    receiver_session_id INTEGER NOT NULL REFERENCES runtime_session,
    image_obs_id INTEGER REFERENCES image_observation
) STRICT;
CREATE INDEX workload_image_flow_by_marker ON workload_image_flow(event_marker,chain_id);

CREATE TABLE workload_image_candidate (
    chain_id INTEGER NOT NULL REFERENCES workload_image_flow,
    candidate_relation_id INTEGER NOT NULL REFERENCES relation,
    image_obs_id INTEGER NOT NULL REFERENCES image_observation,
    PRIMARY KEY (chain_id,candidate_relation_id,image_obs_id),
    FOREIGN KEY (chain_id,candidate_relation_id) REFERENCES relation_dependency(relation_id,dependency_id)
) STRICT, WITHOUT ROWID;

-- Rule outcomes can point to saved observations, related judgments, and supporting or contrary ranges.
CREATE TABLE forensic_finding (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    finding_kind TEXT NOT NULL,
    severity TEXT,
    subject_obs_id INTEGER REFERENCES observation,
    title TEXT NOT NULL
) STRICT;
CREATE INDEX forensic_finding_by_subject ON forensic_finding(subject_obs_id,finding_kind,relation_id) WHERE subject_obs_id IS NOT NULL;
CREATE INDEX forensic_finding_by_kind ON forensic_finding(finding_kind,relation_id);

CREATE TABLE forensic_finding_check (
    finding_id INTEGER NOT NULL REFERENCES forensic_finding,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    check_key TEXT NOT NULL,
    outcome TEXT NOT NULL CHECK (outcome IN ('met','not_met','unknown','not_applicable')),
    reason_code TEXT NOT NULL,
    span_id INTEGER REFERENCES source_span,
    input_obs_id INTEGER REFERENCES observation,
    step_relation_id INTEGER REFERENCES relation,
    PRIMARY KEY (finding_id,ordinal),
    FOREIGN KEY (finding_id,step_relation_id) REFERENCES relation_dependency(relation_id,dependency_id),
    CHECK (outcome NOT IN ('met','not_met') OR span_id IS NOT NULL OR input_obs_id IS NOT NULL OR step_relation_id IS NOT NULL)
) STRICT, WITHOUT ROWID;

CREATE TABLE timeline_entry (
    entry_id INTEGER PRIMARY KEY,
    capture_id INTEGER NOT NULL REFERENCES capture,
    pod_obs_id INTEGER REFERENCES pod_observation,
    process_obs_id INTEGER REFERENCES process_observation,
    evidence_obs_id INTEGER REFERENCES observation,
    evidence_relation_id INTEGER REFERENCES relation,
    event_kind TEXT NOT NULL,
    time_basis TEXT NOT NULL,
    clock_id TEXT,
    time_min_ms INTEGER,
    time_max_ms INTEGER,
    source_time_text TEXT,
    visibility_scope TEXT NOT NULL,
    summary TEXT NOT NULL,
    CHECK ((evidence_obs_id IS NULL) <> (evidence_relation_id IS NULL)),
    CHECK ((clock_id IS NULL) = (time_min_ms IS NULL AND time_max_ms IS NULL)),
    CHECK (time_min_ms <= time_max_ms)
) STRICT;
CREATE INDEX timeline_by_capture ON timeline_entry(capture_id,clock_id,time_min_ms,entry_id);
CREATE INDEX timeline_by_pod ON timeline_entry(pod_obs_id,clock_id,time_min_ms,entry_id) WHERE pod_obs_id IS NOT NULL;
CREATE INDEX timeline_by_kind ON timeline_entry(event_kind,clock_id,time_min_ms,entry_id);

CREATE TABLE pod_dossier_item (
    pod_obs_id INTEGER NOT NULL REFERENCES pod_observation,
    section TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    obs_id INTEGER REFERENCES observation,
    relation_id INTEGER REFERENCES relation,
    PRIMARY KEY (pod_obs_id,section,ordinal),
    CHECK ((obs_id IS NULL) <> (relation_id IS NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE pod_dossier_gap (
    pod_obs_id INTEGER NOT NULL REFERENCES pod_observation,
    capture_id INTEGER NOT NULL REFERENCES capture,
    section TEXT NOT NULL,
    feature TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    PRIMARY KEY (pod_obs_id,section,capture_id,feature,scope_key),
    FOREIGN KEY (capture_id,feature,scope_key) REFERENCES coverage(capture_id,feature,scope_key)
) STRICT, WITHOUT ROWID;

-- Per-Pod comparable items support any pair by selecting saved keys and canonical values.
-- A stored pair can additionally hold classifications computed during analyze.
CREATE TABLE pod_diff_profile (
    pod_obs_id INTEGER PRIMARY KEY REFERENCES pod_observation,
    workload_key TEXT,
    ranking_rule TEXT NOT NULL,
    anomaly_score INTEGER NOT NULL CHECK (anomaly_score >= 0)
) STRICT;
CREATE INDEX pod_diff_profile_by_workload ON pod_diff_profile(workload_key,anomaly_score,pod_obs_id);

CREATE TABLE pod_diff_item (
    pod_obs_id INTEGER NOT NULL REFERENCES pod_diff_profile,
    item_kind TEXT NOT NULL,
    item_key TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    canonical_value BLOB NOT NULL,
    obs_id INTEGER REFERENCES observation,
    relation_id INTEGER REFERENCES relation,
    PRIMARY KEY (pod_obs_id,item_kind,item_key,ordinal),
    CHECK ((obs_id IS NULL) <> (relation_id IS NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE pod_comparison (
    relation_id INTEGER PRIMARY KEY REFERENCES relation,
    baseline_pod_obs_id INTEGER NOT NULL REFERENCES pod_diff_profile,
    target_pod_obs_id INTEGER NOT NULL REFERENCES pod_diff_profile,
    comparison_kind TEXT NOT NULL,
    UNIQUE (baseline_pod_obs_id,target_pod_obs_id,comparison_kind)
) STRICT;
CREATE INDEX pod_comparison_by_target ON pod_comparison(target_pod_obs_id,baseline_pod_obs_id,relation_id);

CREATE TABLE pod_comparison_item (
    comparison_id INTEGER NOT NULL REFERENCES pod_comparison,
    item_kind TEXT NOT NULL,
    item_key TEXT NOT NULL,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    difference_kind TEXT NOT NULL,
    side TEXT NOT NULL CHECK (side IN ('baseline','target','both')),
    evidence_relation_id INTEGER NOT NULL REFERENCES relation,
    PRIMARY KEY (comparison_id,item_kind,item_key,ordinal),
    FOREIGN KEY (comparison_id,evidence_relation_id) REFERENCES relation_dependency(relation_id,dependency_id)
) STRICT, WITHOUT ROWID;

INSERT INTO relation_kind(kind,scope_policy) VALUES
    ('k8s_process_container','one_capture'),
    ('k8s_pod_container','cross_capture'),
    ('k8s_object_owner','cross_capture'),
    ('k8s_pod_owner','cross_capture'),
    ('k8s_service_frontend','one_capture'),
    ('k8s_service_backend','cross_capture'),
    ('k8s_audit_request_match','cross_capture'),
    ('k8s_credential_request','one_capture'),
    ('k8s_image_container','cross_capture'),
    ('isolation_namespace_match','one_capture');

INSERT INTO relation_role(kind,role,obs_kind,min_count,max_count) VALUES
    ('k8s_process_container','process','process',1,1),
    ('k8s_process_container','container','container',1,1),
    ('k8s_pod_container','pod','pod',1,1),
    ('k8s_pod_container','container','container',1,1),
    ('k8s_object_owner','owner','k8s_object',1,1),
    ('k8s_object_owner','dependent','k8s_object',1,1),
    ('k8s_pod_owner','owner','k8s_object',1,1),
    ('k8s_pod_owner','pod','pod',1,1),
    ('k8s_service_frontend','service','service',1,1),
    ('k8s_service_frontend','frontend','endpoint',1,1),
    ('k8s_service_backend','service','service',1,1),
    ('k8s_service_backend','frontend','endpoint',0,1),
    ('k8s_service_backend','backend','endpoint',1,1),
    ('k8s_service_backend','backend_pod','pod',0,1),
    ('k8s_audit_request_match','request','k8s_api_request',1,1),
    ('k8s_audit_request_match','audit','k8s_audit',1,1),
    ('k8s_credential_request','credential','credential_sighting',1,1),
    ('k8s_credential_request','request','k8s_api_request',1,1),
    ('k8s_image_container','image','image',1,1),
    ('k8s_image_container','container','container',1,1),
    ('isolation_namespace_match','task','namespace',1,1),
    ('isolation_namespace_match','reference','namespace',1,1);

CREATE TRIGGER kubernetes_publish BEFORE UPDATE OF state ON result
WHEN OLD.state = 'building' AND NEW.state IN ('ready','ready_partial')
BEGIN
    SELECT RAISE(ABORT, 'forensic chain must have ordered, contiguous steps')
    WHERE EXISTS (
        SELECT 1 FROM forensic_chain c
        LEFT JOIN forensic_chain_stage s ON s.chain_id = c.relation_id
        GROUP BY c.relation_id
        HAVING count(s.ordinal) = 0 OR min(s.ordinal) <> 0 OR max(s.ordinal) <> count(s.ordinal) - 1
    );
    SELECT RAISE(ABORT, 'timeline observation is from another capture')
    WHERE EXISTS (
        SELECT 1 FROM timeline_entry e JOIN observation o ON o.obs_id = e.evidence_obs_id
        WHERE e.capture_id <> o.capture_id
    );
    SELECT RAISE(ABORT, 'parsed session is from another capture')
    WHERE EXISTS (
        SELECT 1 FROM application_message m JOIN runtime_session s ON s.session_id = m.runtime_session_id
        WHERE m.capture_id <> s.capture_id
    );
    SELECT RAISE(ABORT, 'isolation namespace is from another capture')
    WHERE EXISTS (
        SELECT 1 FROM namespace_observation n JOIN mount_observation m ON m.namespace_obs_id = n.obs_id
        WHERE m.capture_id <> n.capture_id
    ) OR EXISTS (
        SELECT 1 FROM namespace_observation n JOIN task_isolation_observation t ON t.user_namespace_obs_id = n.obs_id
        WHERE t.capture_id <> n.capture_id
    );
    SELECT RAISE(ABORT, 'service backend does not match its saved relation')
    WHERE EXISTS (
        SELECT 1 FROM service_backend b
        WHERE EXISTS (
            SELECT 1 FROM (
                SELECT 'service' AS role, b.service_obs_id AS obs_id
                UNION ALL SELECT 'frontend', b.frontend_obs_id
                UNION ALL SELECT 'backend', b.backend_obs_id
                UNION ALL SELECT 'backend_pod', b.backend_pod_obs_id
            ) actual
            WHERE (
                actual.obs_id IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1 FROM relation_member m
                    WHERE m.relation_id = b.relation_id AND m.role = actual.role AND m.obs_id = actual.obs_id
                )
            ) OR (
                actual.obs_id IS NULL
                AND EXISTS (
                    SELECT 1 FROM relation_member m WHERE m.relation_id = b.relation_id AND m.role = actual.role
                )
            )
        )
    );
    SELECT RAISE(ABORT, 'service frontend does not match its saved relation')
    WHERE EXISTS (
        SELECT 1 FROM service_frontend f
        WHERE NOT EXISTS (
            SELECT 1 FROM relation_member m
            WHERE m.relation_id = f.relation_id AND m.role = 'service' AND m.obs_id = f.service_obs_id
        ) OR NOT EXISTS (
            SELECT 1 FROM relation_member m
            WHERE m.relation_id = f.relation_id AND m.role = 'frontend' AND m.obs_id = f.endpoint_obs_id
        )
    );
    SELECT RAISE(ABORT, 'credential bytes do not match their fingerprint')
    WHERE EXISTS (
        SELECT 1 FROM credential_value v JOIN byte_chunk b ON b.chunk_id = v.raw_chunk_id
        WHERE b.sha256 <> v.fingerprint
    );
END;

COMMIT;

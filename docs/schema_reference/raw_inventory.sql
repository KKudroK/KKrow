-- Directly queryable observations for extractors with or without a dedicated result table.
PRAGMA foreign_keys = ON;
BEGIN;

CREATE TABLE raw_extractor (
    extractor_id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    data_family TEXT NOT NULL,
    UNIQUE (name, version)
) STRICT;

CREATE TABLE raw_scan_scope (
    scan_id INTEGER PRIMARY KEY,
    extractor_id INTEGER NOT NULL REFERENCES raw_extractor,
    input_id INTEGER NOT NULL REFERENCES source_input,
    scope_key TEXT NOT NULL,
    address_space TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('complete','partial','not_collected','read_failed','unsupported','budget_skipped')),
    records_read INTEGER NOT NULL CHECK (records_read >= 0),
    reason_code TEXT,
    CHECK (state = 'complete' OR reason_code IS NOT NULL),
    UNIQUE (extractor_id, input_id, scope_key)
) STRICT;
CREATE INDEX raw_scan_by_input ON raw_scan_scope(input_id, extractor_id, scan_id);

CREATE TABLE raw_scan_extent (
    scan_id INTEGER NOT NULL REFERENCES raw_scan_scope,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    span_id INTEGER NOT NULL REFERENCES source_span,
    state TEXT NOT NULL CHECK (state IN ('retained','read_only','not_collected','read_failed','budget_skipped')),
    reason_code TEXT,
    CHECK (state IN ('retained','read_only') OR reason_code IS NOT NULL),
    PRIMARY KEY (scan_id, ordinal)
) STRICT, WITHOUT ROWID;

-- Layouts are scoped to the exact ISF layout or runtime profile used to decode them.
CREATE TABLE raw_layout (
    layout_id INTEGER PRIMARY KEY,
    extractor_id INTEGER NOT NULL REFERENCES raw_extractor,
    type_name TEXT NOT NULL,
    layout_key TEXT NOT NULL,
    byte_order TEXT CHECK (byte_order IN ('little','big')),
    kernel_layout_id INTEGER REFERENCES kernel_layout,
    profile_input_id INTEGER REFERENCES source_input,
    UNIQUE (extractor_id, type_name, layout_key)
) STRICT;

CREATE TABLE raw_layout_field (
    layout_id INTEGER NOT NULL REFERENCES raw_layout,
    field_path TEXT NOT NULL,
    declared_type TEXT,
    bit_offset INTEGER CHECK (bit_offset >= 0),
    bit_width INTEGER CHECK (bit_width > 0),
    PRIMARY KEY (layout_id, field_path)
) STRICT, WITHOUT ROWID;

CREATE TABLE raw_record (
    obs_id INTEGER PRIMARY KEY REFERENCES observation,
    scan_id INTEGER NOT NULL REFERENCES raw_scan_scope,
    record_type TEXT NOT NULL,
    record_key TEXT NOT NULL,
    layout_id INTEGER REFERENCES raw_layout,
    address_be BLOB CHECK (length(address_be) = 8),
    read_state TEXT NOT NULL CHECK (read_state IN ('complete','partial','byte_only')),
    UNIQUE (scan_id, record_key)
) STRICT;
CREATE INDEX raw_record_type ON raw_record(record_type, scan_id, obs_id);
CREATE INDEX raw_record_address ON raw_record(scan_id, address_be, obs_id);

-- A readable zero, empty string, unparsed bytes, and a missing field are distinct states.
CREATE TABLE raw_field_value (
    obs_id INTEGER NOT NULL REFERENCES raw_record,
    field_path TEXT NOT NULL,
    element_key TEXT NOT NULL DEFAULT '',
    encoding TEXT NOT NULL CHECK (encoding IN ('integer','real','text','bool','u64_be','address_be','byte_span','unavailable')),
    value_integer INTEGER,
    value_real REAL,
    value_text TEXT,
    value_be BLOB CHECK (length(value_be) = 8),
    span_id INTEGER REFERENCES source_span,
    missing_reason TEXT CHECK (missing_reason IN ('not_collected','read_failed','decode_failed','unsupported','budget_skipped','not_applicable')),
    CHECK (CASE encoding
        WHEN 'integer' THEN value_integer IS NOT NULL
        WHEN 'real' THEN value_real IS NOT NULL
        WHEN 'text' THEN value_text IS NOT NULL
        WHEN 'bool' THEN value_integer IS NOT NULL AND value_integer IN (0,1)
        WHEN 'u64_be' THEN value_be IS NOT NULL
        WHEN 'address_be' THEN value_be IS NOT NULL
        WHEN 'byte_span' THEN span_id IS NOT NULL
        WHEN 'unavailable' THEN missing_reason IS NOT NULL
    END),
    CHECK ((value_integer IS NOT NULL) + (value_real IS NOT NULL) + (value_text IS NOT NULL)
           + (value_be IS NOT NULL) + (encoding = 'byte_span') + (missing_reason IS NOT NULL) = 1),
    CHECK (encoding = 'unavailable' OR span_id IS NOT NULL),
    PRIMARY KEY (obs_id, field_path, element_key)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER raw_inventory_publication BEFORE UPDATE OF state ON result
WHEN NEW.state IN ('ready','ready_partial')
BEGIN
    SELECT RAISE(ABORT, 'raw record is outside its scan scope')
    WHERE EXISTS (
        SELECT 1 FROM raw_record r JOIN observation o USING (obs_id)
        JOIN raw_scan_scope s USING (scan_id) JOIN source_input i ON i.input_id = s.input_id
        JOIN source_span sp ON sp.span_id = o.primary_span_id
        LEFT JOIN raw_layout l ON l.layout_id = r.layout_id
        WHERE o.capture_id <> i.capture_id OR sp.input_id <> s.input_id
        OR (r.layout_id IS NOT NULL AND l.extractor_id <> s.extractor_id)
    );
    SELECT RAISE(ABORT, 'raw scan extent belongs to another input')
    WHERE EXISTS (
        SELECT 1 FROM raw_scan_extent e JOIN raw_scan_scope s USING (scan_id)
        JOIN source_span p USING (span_id) WHERE p.input_id <> s.input_id
    );
    SELECT RAISE(ABORT, 'retained raw extent has no saved bytes')
    WHERE EXISTS (
        SELECT 1 FROM raw_scan_extent e JOIN source_span s USING (span_id) WHERE e.state = 'retained'
        AND (s.length_bytes IS NULL OR s.length_bytes <> (
            SELECT coalesce(sum(p.length_bytes), 0) FROM span_piece p WHERE p.span_id = e.span_id
        ))
    );
    SELECT RAISE(ABORT, 'raw field bytes are from another capture')
    WHERE EXISTS (
        SELECT 1 FROM raw_field_value f JOIN observation o USING (obs_id)
        JOIN source_span s USING (span_id) JOIN source_input i ON i.input_id = s.input_id
        WHERE o.capture_id <> i.capture_id
    );
    SELECT RAISE(ABORT, 'raw byte value has no saved bytes')
    WHERE EXISTS (
        SELECT 1 FROM raw_field_value f JOIN source_span s USING (span_id) WHERE f.encoding = 'byte_span'
        AND (s.length_bytes IS NULL OR s.length_bytes <> (
            SELECT coalesce(sum(p.length_bytes), 0) FROM span_piece p WHERE p.span_id = f.span_id
        ))
    );
END;

COMMIT;

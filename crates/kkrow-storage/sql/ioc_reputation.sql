CREATE TABLE ioc_reputation (
    indicator_kind      TEXT    NOT NULL CHECK (indicator_kind IN ('ip', 'domain')),
    normalized_value    TEXT    NOT NULL CHECK (length(normalized_value) > 0),
    last_analysis_stats TEXT    NOT NULL CHECK (
        CASE WHEN json_valid(last_analysis_stats)
             THEN json_type(last_analysis_stats) = 'object'
             ELSE 0 END
    ),
    last_analysis_date  INTEGER,
    fetched_at          INTEGER NOT NULL,
    PRIMARY KEY (indicator_kind, normalized_value)
) STRICT;

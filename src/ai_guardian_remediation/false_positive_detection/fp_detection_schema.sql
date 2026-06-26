-- fp_detection
-- Stores scan findings and their LLM-determined false-positive verdicts.
-- One row per finding. SAST for V1; extensible to SCA later via scan_type
-- (and future columns such as package/version).
-- Child of fp_analysis (track_id FK) -- create fp_analysis FIRST (fp_analysis_schema.sql).

CREATE TABLE IF NOT EXISTS fp_detection (
    finding_id      VARCHAR      PRIMARY KEY,                 -- unique per finding (scanner id or generated hash)
    track_id        VARCHAR      NOT NULL,                    -- unique tracking id of the FP run this finding belongs to
    scan_type       VARCHAR      NOT NULL DEFAULT 'sast',     -- sast now; sca/others later
    rule_name       VARCHAR      NOT NULL,                    -- rule that produced the finding
    rule_message    TEXT         NOT NULL,                    -- description of what the rule detected
    file_path       TEXT         NOT NULL,                    -- source file path
    line            INTEGER      NOT NULL,                    -- line number in the file
    cwe             JSONB,                                    -- array of CWE identifiers
    false_positive  BOOLEAN,                                  -- verdict: NULL=not judged, true=FP, false=TP
    fp_reasoning    TEXT,                                     -- explanation for the verdict
    fp_confidence   VARCHAR,                                  -- agent confidence (e.g. high/medium/low)
    metadata        JSONB,                                    -- catch-all for other scanner fields (severity, owasp, state, tool, fix, ...)
    created_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),      -- row creation time
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now(),      -- last update time (set on verdict write)
    CONSTRAINT fk_fpd_track FOREIGN KEY (track_id) REFERENCES fp_analysis (track_id)
);

-- Findings are queried/grouped per run.
CREATE INDEX IF NOT EXISTS ix_fp_detection_track_id
    ON fp_detection (track_id);

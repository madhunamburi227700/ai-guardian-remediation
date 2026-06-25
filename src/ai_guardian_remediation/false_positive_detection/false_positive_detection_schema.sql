-- false_positive_detection
-- Stores scan findings and their LLM-determined false-positive verdicts.
-- One row per finding. SAST for V1; extensible to SCA later via scan_type
-- (and future columns such as package/version).

CREATE TABLE IF NOT EXISTS false_positive_detection (
    finding_id      VARCHAR      PRIMARY KEY,                 -- unique per finding (scanner id or generated hash)
    scan_id         VARCHAR      NOT NULL,                    -- which scan this finding belongs to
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
    updated_at      TIMESTAMPTZ  NOT NULL DEFAULT now()       -- last update time (set on verdict write)
);

-- Findings are queried/grouped per scan.
CREATE INDEX IF NOT EXISTS ix_false_positive_detection_scan_id
    ON false_positive_detection (scan_id);

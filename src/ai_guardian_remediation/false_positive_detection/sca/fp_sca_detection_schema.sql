-- fp_sca_detection
-- Stores SCA dependency findings and their LLM-determined false-positive
-- verdicts. One row per (component, CVE). Child of fp_analysis (track_id FK) --
-- create fp_analysis FIRST (fp_analysis_schema.sql).
-- The SCA counterpart of fp_detection (which is SAST/file-based).

CREATE TABLE IF NOT EXISTS fp_sca_detection (
    detection_id            VARCHAR      PRIMARY KEY,                 -- hash(track_id, component, cve)
    track_id                VARCHAR      NOT NULL,                    -- FP run this detection belongs to
    scan_type               VARCHAR      NOT NULL DEFAULT 'sca',
    component               VARCHAR      NOT NULL,                    -- package name
    ecosystem               VARCHAR,                                  -- maven / pypi / golang / npm
    installed_version       VARCHAR,
    fixed_version           JSONB,                                    -- list of fix versions (branch fixes)
    cve                     VARCHAR      NOT NULL,                    -- CVE / GHSA id
    title                   TEXT,                                     -- advisory summary (vulnerable-unit source)
    severity                VARCHAR,
    cwe                     JSONB,                                    -- array of CWE identifiers
    false_positive          BOOLEAN,                                  -- NULL=not judged, true=FP, false=TP
    fp_reason               VARCHAR,                                  -- criterion a / b / c
    fp_reasoning            TEXT,                                     -- explanation for the verdict
    fp_confidence           VARCHAR,                                  -- high / medium / low
    exploitation_evidence   TEXT,                                     -- TP: attack chain; FP: not-exploitable line
    app_source              JSONB,                                    -- file:line evidence the agent cited
    metadata                JSONB,                                    -- cvss/epss/priority/purl/artifact/references
    created_at              TIMESTAMPTZ  NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT fk_fpsca_track FOREIGN KEY (track_id) REFERENCES fp_analysis (track_id)
);

-- Detections are queried/grouped per run.
CREATE INDEX IF NOT EXISTS ix_fp_sca_detection_track_id
    ON fp_sca_detection (track_id);

-- fp_analysis
-- One row per false-positive run, keyed by track_id (the unique tracking id from
-- the trigger payload). Parent of fp_detection (which references
-- track_id). Drives the GET status endpoint (?trackID=).
-- Run this BEFORE fp_detection (it is the FK target).

CREATE TABLE IF NOT EXISTS fp_analysis (
    track_id            VARCHAR      PRIMARY KEY,                -- unique tracking id of the run (payload trackID)
    repository_url      VARCHAR,                                 -- repo analyzed (payload repositoryUrl)
    branch              VARCHAR,                                 -- branch (payload branch)
    commit_sha          VARCHAR,                                 -- commit analyzed (payload commit)
    findings_file_path  TEXT,                                    -- S3 key of the findings JSON (payload filePath)
    scan_type           VARCHAR      NOT NULL DEFAULT 'sast',    -- sast now; sca/others later
    tool                VARCHAR,                                 -- scanner: opengrep / semgrep
    status              VARCHAR      NOT NULL DEFAULT 'pending', -- pending / in_progress / completed / failed
    total_findings      INTEGER,                                 -- number of findings in the file
    error_message       TEXT,                                    -- failure detail when status = failed
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT now(),     -- when the trigger was received
    started_at          TIMESTAMPTZ,                             -- when analysis began
    completed_at        TIMESTAMPTZ,                             -- when analysis finished
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT now()      -- last update
);

-- NOTE: AWS credentials and S3 endpoint from the payload are intentionally NOT stored.

"""False-positive analysis service.

Orchestrates one run (one trackID):
  create fp_analysis row -> clone repo -> download findings from S3/MinIO ->
  group by file -> insert into fp_detection -> agent classifies each file ->
  write verdicts -> mark fp_analysis completed.

Triggered async; progress is polled via the status endpoint.
"""
from __future__ import annotations

import copy
import io
import json
import logging
import os
import tempfile
from datetime import datetime, timezone
from enum import Enum, StrEnum
from typing import Any, Optional

import boto3

from ai_guardian_remediation.config import settings
from ai_guardian_remediation.common.git_manager import GitRepoManager
from ai_guardian_remediation.core.agents.false_positive.factory import (
    get_false_positive_agent,
)
from ai_guardian_remediation.false_positive_detection.group_findings_by_file import (
    base_key_parts,
    group_findings_by_file,
    make_finding_id,
)
from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.fp_analysis import SQLFPAnalysis
from ai_guardian_remediation.storage.db.false_positive_detection import (
    SQLFalsePositiveDetection,
)

logger = logging.getLogger(__name__)

_CORE_FIELDS = {"finding_id", "rule_name", "rule_message", "location", "cwe"}


class RunStatus(StrEnum):
    """Canonical run states — single source of truth for the API and service."""
    CREATED = "created"
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    FAILED = "failed"
    COMPLETED = "completed"


class CreateResult(Enum):
    """Outcome of create_run(), so the API can map it to distinct HTTP codes."""
    OK = "ok"
    ALREADY_EXISTS = "already_exists"
    CREATE_FAILED = "create_failed"


def _detect_tool(file_path: str) -> str:
    low = (file_path or "").lower()
    if "opengrep" in low:
        return "opengrep"
    if "semgrep" in low:
        return "semgrep"
    return "unknown"


def _split_s3_path(file_path: str) -> tuple[str, str]:
    """Split 's3-style' path 'bucket/key/parts...' into (bucket, key)."""
    parts = file_path.lstrip("/").split("/", 1)
    if len(parts) != 2:
        raise ValueError(f"Cannot derive bucket/key from filePath: {file_path}")
    return parts[0], parts[1]


def _safe_error_message(exc: Exception) -> str:
    """Message stored in fp_analysis.error_message (surfaced via /status).

    Our own raised errors carry curated, non-sensitive messages — keep them. For
    anything else (e.g. boto3/botocore SDK errors that may embed endpoint/bucket/
    credential context), store a generic message and rely on logs for the detail."""
    if isinstance(exc, (ValueError, RuntimeError)):
        return str(exc)
    return f"{type(exc).__name__} during analysis (see service logs for details)"


class FalsePositiveService:
    def __init__(
        self,
        track_id: str,
        repository_url: str,
        branch: str,
        commit: Optional[str],
        token: Optional[str],
        aws_access_key_id: str,
        aws_secret_access_key: str,
        s3_endpoint_url: str,
        file_path: str,
        scan_type: str = "sast",
    ):
        self.track_id = track_id
        self.repository_url = repository_url
        self.branch = branch
        self.commit = commit
        self.token = token
        self.aws_access_key_id = aws_access_key_id
        self.aws_secret_access_key = aws_secret_access_key
        self.s3_endpoint_url = s3_endpoint_url
        self.file_path = file_path
        self.scan_type = scan_type
        self.tool = _detect_tool(file_path)
        self.clone_path = os.path.join(tempfile.gettempdir(), "fp-analysis", track_id)

    def __repr__(self) -> str:
        # Never expose token / AWS credentials via repr()/str() — e.g. if the object
        # or a local-variable snapshot is captured by a logger or APM tool.
        return (
            f"FalsePositiveService(track_id={self.track_id!r}, "
            f"repository_url={self.repository_url!r}, branch={self.branch!r}, "
            f"scan_type={self.scan_type!r})"
        )

    __str__ = __repr__

    # ── called synchronously by the API before scheduling run() ───────────────
    def create_run(self) -> CreateResult:
        """Insert the fp_analysis row (status=pending) so status polls work immediately.

        Returns OK on insert, ALREADY_EXISTS if the trackID row already exists, and
        CREATE_FAILED on an infra error — so the API returns 409 vs 500 distinctly
        instead of collapsing a transient failure into a conflict."""
        if Session is None:
            raise RuntimeError("Database is not configured (set DATABASE_URL)")
        db = Session()
        try:
            ok = SQLFPAnalysis(db).create(
                track_id=self.track_id,
                repository_url=self.repository_url,
                branch=self.branch,
                commit_sha=self.commit,
                findings_file_path=self.file_path,
                scan_type=self.scan_type,
                tool=self.tool,
                status=RunStatus.PENDING,
            )
            return CreateResult.OK if ok else CreateResult.ALREADY_EXISTS
        except Exception:
            logger.exception("Failed to create FP run %s", self.track_id)
            return CreateResult.CREATE_FAILED
        finally:
            db.close()

    def mark_failed(self, error_message: str) -> None:
        """Best-effort: force this run's status to failed. Used by the API guard if
        run() crashes before its own error handling can set the status, so /status
        never hangs in pending/in_progress."""
        if Session is None:
            return
        db = Session()
        try:
            SQLFPAnalysis(db).update_status(
                self.track_id, RunStatus.FAILED, error_message=error_message,
                completed_at=datetime.now(timezone.utc),
            )
        except Exception:
            logger.exception("Could not mark FP run %s failed", self.track_id)
        finally:
            db.close()

    # ── the async pipeline ────────────────────────────────────────────────────
    async def run(self) -> None:
        db = Session()
        sql_analysis = SQLFPAnalysis(db)
        sql_findings = SQLFalsePositiveDetection(db)
        git_manager = GitRepoManager(
            repo_url=self.repository_url, clone_path=self.clone_path,
            branch=self.branch, token=self.token, commit=self.commit,
        )
        try:
            sql_analysis.update_status(
                self.track_id, RunStatus.IN_PROGRESS,
                started_at=datetime.now(timezone.utc),
            )

            # 1. source code
            if not git_manager.clone_repo():
                raise RuntimeError(f"Failed to clone {self.repository_url}")

            # 2. findings file from S3/MinIO
            report = self._download_findings()
            grouped = group_findings_by_file(report, track_id=self.track_id)
            total = sum(g["total_findings"] for g in grouped["files"])
            sql_analysis.update_status(
                self.track_id, RunStatus.IN_PROGRESS, total_findings=total, tool=self.tool,
            )

            # 3. persist findings (verdicts NULL)
            all_rows = [
                self._to_detection_row(f)
                for g in grouped["files"]
                for f in g["findings"]
            ]
            sql_findings.insert_findings(
                track_id=self.track_id, findings=all_rows, scan_type=self.scan_type,
            )

            # 4. classify each file, write verdicts (and collect them for write-back)
            agent = get_false_positive_agent(
                provider=settings.REMEDIATION_AGENT, source_path=self.clone_path,
            )
            verdict_by_id: dict[str, dict[str, Any]] = {}
            for g in grouped["files"]:
                verdicts = await agent.analyze_file(g["file_path"], g["findings"])
                for v in verdicts:
                    verdict_by_id[v["finding_id"]] = v
                    sql_findings.update_verdict(
                        finding_id=v["finding_id"],
                        false_positive=v.get("false_positive"),
                        fp_reasoning=v.get("fp_reasoning"),
                        fp_confidence=v.get("fp_confidence"),
                    )

            # 5. enrich the original findings.json and push it back to MinIO
            self._write_back(report, verdict_by_id)

            sql_analysis.update_status(
                self.track_id, RunStatus.COMPLETED,
                completed_at=datetime.now(timezone.utc),
            )
            logger.info("FP analysis completed for track %s (%d findings)", self.track_id, total)
        except Exception as exc:
            logger.error("FP analysis failed for track %s: %s", self.track_id, exc, exc_info=True)
            sql_analysis.update_status(
                self.track_id, RunStatus.FAILED,
                error_message=_safe_error_message(exc),
                completed_at=datetime.now(timezone.utc),
            )
        finally:
            git_manager.cleanup_repo()
            db.close()

    def _s3_client(self):
        return boto3.client(
            "s3",
            endpoint_url=self.s3_endpoint_url,
            aws_access_key_id=self.aws_access_key_id,
            aws_secret_access_key=self.aws_secret_access_key,
        )

    def _download_findings(self) -> dict[str, Any]:
        bucket, key = _split_s3_path(self.file_path)
        buf = io.BytesIO()
        self._s3_client().download_fileobj(bucket, key, buf)
        return json.loads(buf.getvalue().decode("utf-8"))

    def _write_back(
        self, report: dict[str, Any], verdict_by_id: dict[str, dict[str, Any]]
    ) -> None:
        """Enrich each finding with the verdict fields, verify nothing changed
        except the new fields, then push the enriched file back to MinIO (replacing
        the original)."""
        original = copy.deepcopy(report)
        enriched = copy.deepcopy(report)

        # add verdict fields per finding, matched by recomputed finding_id
        occurrences: dict[str, int] = {}
        for f in enriched.get("findings", []):
            base_key = "|".join(base_key_parts(self.track_id, f))
            occ = occurrences.get(base_key, 0)
            occurrences[base_key] = occ + 1
            finding_id = make_finding_id(self.track_id, f, occ)
            verdict = verdict_by_id.get(finding_id)
            if verdict is None:
                raise RuntimeError(
                    f"Missing FP verdict for finding_id {finding_id}; "
                    "enriched file not uploaded."
                )

            fp = verdict.get("false_positive")
            if not isinstance(fp, bool):
                raise RuntimeError(
                    f"Invalid FP verdict for finding_id {finding_id}; "
                    "false_positive must be boolean. Enriched file not uploaded."
                )

            reasoning = verdict.get("fp_reasoning")
            if not isinstance(reasoning, str) or not reasoning.strip():
                raise RuntimeError(
                    f"Missing FP reasoning for finding_id {finding_id}; "
                    "enriched file not uploaded."
                )

            # UI contract (per Junaid): output field is "affects", the INVERSE of
            # false_positive -> affects=false means it IS a false positive,
            # affects=true means a real issue.
            f["affects"] = not fp
            f["reasoning"] = reasoning

        # integrity check: enriched must equal original except for the verdict fields.
        # Strip the verdict fields from BOTH sides so re-processing an already-enriched
        # file (e.g. a re-scan of the same object) still validates against its findings.
        def _strip(rep):
            r = copy.deepcopy(rep)
            for f in r.get("findings", []):
                for k in ("affects", "reasoning"):
                    f.pop(k, None)
            return r

        if _strip(enriched) != _strip(original):
            # Fail loudly: the enriched report changed beyond the verdict fields, so
            # the enriched artifact was NOT written back. Raising marks the run failed
            # instead of reporting "completed" while silently skipping one of the two
            # outputs (the enriched findings file).
            raise RuntimeError(
                f"Enriched findings differ from the original beyond the verdict "
                f"fields for track {self.track_id}; enriched file not uploaded."
            )

        bucket, key = _split_s3_path(self.file_path)
        body = json.dumps(enriched, indent=2).encode("utf-8")
        self._s3_client().put_object(Bucket=bucket, Key=key, Body=body)
        logger.info("Uploaded enriched findings to s3://%s/%s", bucket, key)

    @staticmethod
    def _to_detection_row(finding: dict[str, Any]) -> dict[str, Any]:
        """Shape a grouped finding into an fp_detection insert row."""
        metadata = {k: v for k, v in finding.items() if k not in _CORE_FIELDS}
        return {
            "finding_id": finding["finding_id"],
            "rule_name": finding.get("rule_name"),
            "rule_message": finding.get("rule_message"),
            "location": finding.get("location") or {},
            "cwe": finding.get("cwe"),
            "metadata": metadata or None,
        }


def get_status(track_id: str) -> Optional[dict[str, Any]]:
    """Return run status + computed progress counts for the status endpoint."""
    if Session is None:
        return None
    db = Session()
    try:
        run = SQLFPAnalysis(db).get(track_id)
        if not run:
            return None
        findings = SQLFalsePositiveDetection(db).get_by_track(track_id)
        analyzed = sum(1 for f in findings if f["false_positive"] is not None)
        false_positives = sum(1 for f in findings if f["false_positive"] is True)
        run["analyzed_count"] = analyzed
        run["false_positive_count"] = false_positives
        return run
    finally:
        db.close()

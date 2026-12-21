"""False-positive analysis service.

Orchestrates one run (one trackID):
  create fp_analysis row -> clone repo -> download findings from S3/MinIO ->
  group by file -> insert into fp_detection -> agent classifies each file ->
  write verdicts -> mark fp_analysis completed.

Triggered async; progress is polled via the status endpoint.
"""
from __future__ import annotations

import asyncio
import time
import copy
import io
import json
import logging
import os
import tempfile
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional

import boto3

from ai_guardian_remediation.config import settings
from ai_guardian_remediation.common.git_manager import GitRepoManager
from ai_guardian_remediation.core.agents.false_positive.factory import (
    get_false_positive_agent,
    get_sca_false_positive_agent,
)
from ai_guardian_remediation.false_positive_detection.sast.group_findings_by_file import (
    base_key_parts,
    group_findings_by_file,
    make_finding_id,
)
from ai_guardian_remediation.false_positive_detection.sca.group_vulnerabilities_by_component import (
    _unwrap,
    adapt_component_wise,
    group_vulnerabilities_by_component,
    is_component_wise,
)
from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.v1.fp_analysis import SQLFPAnalysis
from ai_guardian_remediation.storage.db.v1.false_positive_detection import (
    SQLFalsePositiveDetection,
)
from ai_guardian_remediation.storage.db.v1.fp_sca_detection import SQLFPScaDetection
from ai_guardian_remediation.storage.db.v1.run_status import RunStatus

logger = logging.getLogger(__name__)

# One fan-out concurrency gate for the WHOLE service, not per run. Created at
# import so every run — SAST or SCA — shares the same FP_MAX_CONCURRENCY slots.
# If each run made its own semaphore, N concurrent /trigger runs would multiply
# into N × cap Claude subprocesses — exactly the rate-limit burst the cap exists
# to prevent. Since Python 3.10 an asyncio primitive is not bound to an event
# loop at creation, so a module-level semaphore is safe to build here.
_FP_SEMAPHORE = asyncio.Semaphore(settings.FP_MAX_CONCURRENCY)

_CORE_FIELDS = {"finding_id", "rule_name", "rule_message", "location", "cwe"}
# Original-row fields that map to dedicated fp_sca_detection columns; everything
# else on the row is preserved in the JSONB metadata blob.
_SCA_CORE_FIELDS = {
    "component", "installedVersion", "fixedVersion", "vulnerability", "title",
    "severity", "cweList",
}
# Verdict fields the SCA write-back appends to each original flat row.
_SCA_VERDICT_FIELDS = (
    "affects", "confidence", "reasoning", "exploitation_evidence",
)


def _sca_is_analyzed(vuln: dict[str, Any]) -> bool:
    """True if a vulnerability already carries a verdict from a prior run.

    Presence of ``affects`` (the UI verdict field) marks it as already analyzed.
    Such entries are skipped on re-analysis so re-sending the same file only
    classifies newly-added components/vulnerabilities (idempotent re-runs)."""
    return isinstance(vuln, dict) and "affects" in vuln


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
        git_manager = GitRepoManager(
            repo_url=self.repository_url, clone_path=self.clone_path,
            branch=self.branch, token=self.token, commit=self.commit,
        )
        started = time.monotonic()
        logger.info(
            "FP analysis started",
            extra={
                "agent": "FP", "scan_type": self.scan_type, "tool": self.tool,
                "repository": self.repository_url, "branch": self.branch,
            },
        )
        try:
            sql_analysis.update_status(
                self.track_id, RunStatus.IN_PROGRESS,
                started_at=datetime.now(timezone.utc),
            )

            # 1. source code (both SAST and SCA need the repo for reachability)
            clone_started = time.monotonic()
            is_cloned = git_manager.clone_repo()
            logger.log(
                logging.INFO if is_cloned else logging.WARNING,
                "Repository clone %s",
                "succeeded" if is_cloned else "failed",
                extra={
                    "provider": "git",
                    "outcome": "success" if is_cloned else "failure",
                    "duration_ms": int((time.monotonic() - clone_started) * 1000),
                },
            )
            if not is_cloned:
                raise RuntimeError(f"Failed to clone {self.repository_url}")

            # 2. dispatch by scan type
            if self.scan_type == "sca":
                total = await self._run_sca_pipeline(db, sql_analysis)
            else:
                total = await self._run_sast_pipeline(db, sql_analysis)

            sql_analysis.update_status(
                self.track_id, RunStatus.COMPLETED,
                completed_at=datetime.now(timezone.utc),
            )
            logger.info(
                "FP analysis (%s) completed for track %s (%d findings)",
                self.scan_type, self.track_id, total,
                extra={
                    "agent": "FP", "outcome": "success", "findings": total,
                    "duration_ms": int((time.monotonic() - started) * 1000),
                },
            )
        except Exception as exc:
            logger.error(
                "FP analysis failed for track %s: %s", self.track_id, exc,
                exc_info=True,
                extra={
                    "agent": "FP", "outcome": "failure",
                    "duration_ms": int((time.monotonic() - started) * 1000),
                },
            )
            sql_analysis.update_status(
                self.track_id, RunStatus.FAILED,
                error_message=_safe_error_message(exc),
                completed_at=datetime.now(timezone.utc),
            )
        finally:
            git_manager.cleanup_repo()
            db.close()

    async def _run_sast_pipeline(self, db, sql_analysis) -> int:
        """SAST: group findings by file, classify each file, enrich findings.json."""
        sql_findings = SQLFalsePositiveDetection(db)

        report = self._download_findings()
        grouped = group_findings_by_file(report, track_id=self.track_id)
        total = sum(g["total_findings"] for g in grouped["files"])
        sql_analysis.update_status(
            self.track_id, RunStatus.IN_PROGRESS, total_findings=total, tool=self.tool,
        )

        all_rows = [
            self._to_detection_row(f)
            for g in grouped["files"]
            for f in g["findings"]
        ]
        sql_findings.insert_findings(
            track_id=self.track_id, findings=all_rows, scan_type=self.scan_type,
        )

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

        self._write_back(report, verdict_by_id)
        return total

    async def _run_sca_pipeline(self, db, sql_analysis) -> int:
        """SCA: normalize+group the flat report by component, classify each
        component, then enrich the ORIGINAL flat report and push it back.

        The component-wise grouping is transient (LLM batching only); verdicts are
        written back to the original flat rows, matched by (component, cve)."""
        sql_det = SQLFPScaDetection(db)

        # Downloaded before the try: if we can't even read the file we must not
        # overwrite it with an (empty) error envelope — leave the original alone.
        report = self._download_findings_list()
        try:
            # The report may arrive already grouped by component or as a flat list.
            # Only flat input needs grouping; either way the verdicts are written
            # back in the SAME shape we received.
            already_grouped = is_component_wise(report)
            if already_grouped:
                grouped = adapt_component_wise(report, track_id=self.track_id)
            else:
                grouped = group_vulnerabilities_by_component(report, track_id=self.track_id)
            total = grouped["totalFindings"]
            sql_analysis.update_status(
                self.track_id, RunStatus.IN_PROGRESS, total_findings=total, tool=self.tool,
            )

            # Reuse verdicts saved by a PRIOR run of the same findings file AT THE
            # SAME COMMIT. A re-trigger (e.g. a rescan after an AIError) re-sends the
            # same filePath with a new track_id; scoping to the commit keeps each
            # verdict tied to the exact code it was made on (a verdict from another
            # commit may no longer hold). With no commit on the request we cannot
            # prove the code is unchanged, so we skip reuse and analyze everything.
            prior_verdicts: dict[tuple, dict[str, Any]] = {}
            if self.commit:
                prior_verdicts = sql_det.get_verdicts_by_file(
                    self.file_path, commit_sha=self.commit,
                    exclude_track_id=self.track_id,
                )
            if prior_verdicts:
                logger.info(
                    "SCA FP: reusing %d saved verdict(s) from a prior run of %s "
                    "at commit %s for track %s",
                    len(prior_verdicts), self.file_path, self.commit, self.track_id,
                )

            # Partition the findings: those already enriched in the FILE by a prior
            # successful run are skipped (kept as-is in the write-back); those
            # reusable from the DB are NOT re-analyzed but still recorded for THIS
            # run (so /status counts the full report); the rest are analyzed.
            reused_units: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
            pending_by_comp: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
            for comp in grouped["components"]:
                pend: list[dict[str, Any]] = []
                for v in comp["vulnerabilities"]:
                    if _sca_is_analyzed(v):
                        continue
                    cve = v.get("vulnerability") or v.get("cve")
                    prior = prior_verdicts.get((comp["component"], cve))
                    if prior is not None:
                        reused_units.append((comp, v, prior))
                    else:
                        pend.append(v)
                if pend:
                    pending_by_comp.append((comp, pend))

            pending_total = sum(len(pend) for _, pend in pending_by_comp)
            if pending_total < total:
                logger.info(
                    "SCA FP: %d/%d finding(s) already judged (%d reused from a prior "
                    "run); classifying %d new one(s) for track %s",
                    total - pending_total, total, len(reused_units), pending_total,
                    self.track_id,
                )

            # Persist a detection row for EVERY finding this run owns — the ones to be
            # analyzed (verdict NULL) and the reused ones (verdict carried over) — so
            # each run's rows describe the full report and /status counts are correct.
            # The reused verdicts go straight into the insert values, so the whole
            # set is one statement rather than an insert plus a per-row update.
            pending_rows = [
                self._to_sca_detection_row(comp, vuln)
                for comp, pend in pending_by_comp
                for vuln in pend
            ]
            reused_rows = [
                {
                    **self._to_sca_detection_row(comp, vuln),
                    "false_positive": prior.get("false_positive"),
                    "fp_reason": prior.get("fp_reason"),
                    "fp_reasoning": prior.get("fp_reasoning"),
                    "fp_confidence": prior.get("fp_confidence"),
                    "exploitation_evidence": prior.get("exploitation_evidence"),
                    "app_source": prior.get("app_source"),
                }
                for comp, vuln, prior in reused_units
            ]
            all_dets = pending_rows + reused_rows
            if all_dets:
                sql_det.insert_detections(
                    track_id=self.track_id, detections=all_dets, scan_type=self.scan_type,
                )

            # classify one component per agent call (pending vulnerabilities only)
            agent = get_sca_false_positive_agent(
                provider=settings.REMEDIATION_AGENT, source_path=self.clone_path,
            )
            # Fan out up to FP_MAX_CONCURRENCY component analyses at a time instead
            # of one-at-a-time. Each unit is independent (no cross-component data),
            # so the run time drops from Σ(per-component) to roughly the slowest
            # component when the cap allows. FP_MAX_CONCURRENCY=1 restores the exact
            # sequential behavior.
            #
            # Write-back semantics (per Amrish): all-or-nothing is split in two —
            #   (1) DB: each unit's verdicts are written AS SOON AS that unit finishes,
            #       on the run's single `db` session. The write loop below has no
            #       await, so the event loop can never switch tasks mid-write and no
            #       two units ever touch the session at once. Partial results from a
            #       failed run are kept, so a retry of the same commit can reuse them.
            #   (2) S3 report (what the UI shows): built and written ONLY after EVERY
            #       unit succeeds. On any failure the outer handler writes the original
            #       rows + aiError instead, so the user never sees partial results.
            # The concurrency gate is the service-wide _FP_SEMAPHORE (module level),
            # so concurrent runs share one FP_MAX_CONCURRENCY budget.
            async def _analyze(comp, pend):
                async with _FP_SEMAPHORE:
                    try:
                        # Per-component timeout: a stalled tool/model call for one
                        # component must not hang the whole run. wait_for cancels the
                        # coroutine on timeout; analyze_component's `async with
                        # ClaudeSDKClient(...)` tears the subprocess down on cancel.
                        verdicts = await asyncio.wait_for(
                            agent.analyze_component(
                                comp["component"], comp.get("installedVersion"),
                                comp.get("ecosystem"), pend,
                            ),
                            timeout=settings.FP_SCA_COMPONENT_TIMEOUT_S,
                        )
                    except asyncio.TimeoutError as exc:
                        # Convert the hang into a normal failure so TaskGroup tears
                        # down the in-flight siblings and the run ends FAILED (the
                        # outer handler writes aiError, /status resolves to 500).
                        raise RuntimeError(
                            f"SCA FP component {_unwrap(comp['component'])} timed out "
                            f"after {settings.FP_SCA_COMPONENT_TIMEOUT_S}s"
                        ) from exc
                    # Persist this unit's verdicts immediately. Safe on the shared
                    # session: this loop has no await, so no other task can run in the
                    # middle of it.
                    for v in verdicts:
                        if sql_det.update_verdict(
                            detection_id=v["detection_id"],
                            false_positive=v.get("false_positive"),
                            fp_reason=v.get("fp_reason"),
                            fp_reasoning=v.get("fp_reasoning"),
                            fp_confidence=v.get("fp_confidence"),
                            exploitation_evidence=v.get("exploitation_evidence"),
                            app_source=v.get("app_source"),
                        ) is None:
                            logger.warning(
                                "SCA FP: verdict not persisted for detection %s "
                                "(component %s, track %s)",
                                v["detection_id"], comp["component"], self.track_id,
                            )
                    return comp, verdicts

            # The first exception/timeout cancels the in-flight siblings and
            # propagates; units that already finished keep their DB verdicts.
            try:
                async with asyncio.TaskGroup() as tg:
                    tasks = [
                        tg.create_task(_analyze(comp, pend))
                        for comp, pend in pending_by_comp
                    ]
            except* Exception as eg:
                # Log EVERY failure — under parallel load a burst (e.g. rate-limit
                # errors) is exactly what we need to diagnose — then re-raise the
                # first so the outer FAILED handler sees a plain exception, not a group.
                for sub in eg.exceptions:
                    logger.error(
                        "SCA FP unit failed for track %s", self.track_id, exc_info=sub,
                    )
                raise eg.exceptions[0]

            # Reached only when EVERY fanned-out unit succeeded — build the write-back
            # map keyed by (component, cve) so order does not matter. Seed it with the
            # reused verdicts so the skipped-but-judged components are enriched into
            # the report too, then layer this run's fresh verdicts on top.
            verdict_by_key: dict[tuple, dict[str, Any]] = {
                (comp["component"], (vuln.get("vulnerability") or vuln.get("cve"))): prior
                for comp, vuln, prior in reused_units
            }
            for task in tasks:
                comp, verdicts = task.result()
                for v in verdicts:
                    verdict_by_key[(comp["component"], v["cve"])] = v

            # enrich the ORIGINAL report in place (same shape we received) and push back
            if already_grouped:
                self._write_back_sca_component_wise(report, verdict_by_key)
            else:
                self._write_back_sca(report, verdict_by_key)
            return total
        except Exception as exc:
            # The UI parses the enriched file, not the API response — so on failure
            # still write the file with the original components (untouched) and the
            # error in aiError, then re-raise so the run is marked FAILED (API 500).
            ai_error = (
                f"scan failed for trackID {self.track_id}: {_safe_error_message(exc)}"
            )
            try:
                self._upload_sca_envelope(report, ai_error=ai_error)
            except Exception:
                logger.exception(
                    "Could not write SCA error envelope for track %s", self.track_id
                )
            raise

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

    def _download_findings_list(self) -> list[dict[str, Any]]:
        """Download the SCA vulnerability report and return the list of findings.

        Accepts two input shapes:
          * a bare top-level JSON list ``[ ... ]``, or
          * an object wrapping the list under ``components`` — ``{"components": [ ... ]}``
            (the same envelope shape SSD/the UI use). This may also already carry
            ``aiEnabled``/``aiError`` from a previous run; only ``components`` is read.
        """
        bucket, key = _split_s3_path(self.file_path)
        buf = io.BytesIO()
        self._s3_client().download_fileobj(bucket, key, buf)
        data = json.loads(buf.getvalue().decode("utf-8"))
        if isinstance(data, dict) and isinstance(data.get("components"), list):
            return data["components"]
        if isinstance(data, list):
            return data
        raise ValueError(
            "SCA report must be a top-level JSON list, or an object with a "
            "'components' list"
        )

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

    @staticmethod
    def _to_sca_detection_row(
        component: dict[str, Any], vuln: dict[str, Any]
    ) -> dict[str, Any]:
        """Shape a grouped (component, vuln) pair into an fp_sca_detection row."""
        # Everything on the vuln that isn't a dedicated column goes to metadata,
        # plus component-level artifact context.
        metadata = {
            k: v for k, v in vuln.items()
            if k not in _SCA_CORE_FIELDS
            and k not in ("detection_id", "fixedVersion", "vulnerability")
        }
        for k in ("Artifacts", "ArtifactSha", "Tool"):
            if component.get(k) is not None:
                metadata[k] = component.get(k)
        return {
            "detection_id": vuln["detection_id"],
            "component": component.get("component"),
            "ecosystem": component.get("ecosystem"),
            "installed_version": component.get("installedVersion"),
            "fixed_version": vuln.get("fixedVersion"),
            "cve": vuln.get("vulnerability"),
            "title": vuln.get("title"),
            "severity": vuln.get("severity"),
            "cwe": vuln.get("cweList"),
            "metadata": metadata or None,
        }

    def _upload_sca_envelope(
        self, components: list[dict[str, Any]], ai_error: Optional[str]
    ) -> None:
        """Write the SCA report to S3 wrapped in the UI envelope.

        The SCA output is an object (not a bare array) so an AI error has a place
        to live in the file itself — the UI parses the file, not the API response.

            success: {"aiEnabled": true, "components": [...]}
            failure: {"aiEnabled": true, "aiError": <reason>, "components": [...]}

        On success ``ai_error`` is None and ``components`` are enriched, and the
        ``aiError`` key is omitted entirely (per UI contract). On failure
        ``ai_error`` carries the reason and ``components`` are the original rows,
        untouched (no verdict fields)."""
        envelope: dict[str, Any] = {"aiEnabled": True}
        if ai_error is not None:
            envelope["aiError"] = ai_error
        envelope["components"] = components
        bucket, key = _split_s3_path(self.file_path)
        body = json.dumps(envelope, indent=2).encode("utf-8")
        self._s3_client().put_object(Bucket=bucket, Key=key, Body=body)
        logger.info(
            "Uploaded SCA report to s3://%s/%s (aiError=%s, %d components)",
            bucket, key, bool(ai_error), len(components),
        )

    def _write_back_sca(
        self, report: list[dict[str, Any]], verdict_by_key: dict[tuple, dict[str, Any]]
    ) -> None:
        """Enrich each original flat row with the verdict fields, verify nothing
        changed except the new fields, then push the enriched report back to S3
        (replacing the original). Verdicts matched by (component, cve)."""
        original = copy.deepcopy(report)
        enriched = copy.deepcopy(report)

        for row in enriched:
            component = _unwrap(row.get("component"))
            cve = row.get("vulnerability")
            verdict = verdict_by_key.get((component, cve))
            if verdict is None:
                # Already analyzed in a prior run — keep its existing verdict as-is.
                if _sca_is_analyzed(row):
                    continue
                raise RuntimeError(
                    f"Missing SCA verdict for ({component}, {cve}); "
                    "enriched file not uploaded."
                )

            fp = verdict.get("false_positive")
            if not isinstance(fp, bool):
                raise RuntimeError(
                    f"Invalid SCA verdict for ({component}, {cve}); false_positive "
                    "must be boolean. Enriched file not uploaded."
                )
            reasoning = verdict.get("fp_reasoning")
            if not isinstance(reasoning, str) or not reasoning.strip():
                raise RuntimeError(
                    f"Missing SCA reasoning for ({component}, {cve}); "
                    "enriched file not uploaded."
                )

            # affects = INVERSE of false_positive (UI contract, same as SAST).
            row["affects"] = not fp
            row["confidence"] = verdict.get("fp_confidence")
            row["reasoning"] = reasoning
            row["exploitation_evidence"] = verdict.get("exploitation_evidence")

        # integrity check: enriched must equal original except the verdict fields.
        def _strip(rep: list[dict[str, Any]]) -> list[dict[str, Any]]:
            r = copy.deepcopy(rep)
            for row in r:
                for k in _SCA_VERDICT_FIELDS:
                    row.pop(k, None)
            return r

        if _strip(enriched) != _strip(original):
            raise RuntimeError(
                f"Enriched SCA report differs from the original beyond the verdict "
                f"fields for track {self.track_id}; enriched file not uploaded."
            )

        self._upload_sca_envelope(enriched, ai_error=None)

    def _write_back_sca_component_wise(
        self, report: list[dict[str, Any]], verdict_by_key: dict[tuple, dict[str, Any]]
    ) -> None:
        """Enrich an ALREADY component-wise report: add the verdict fields to each
        nested vulnerability, verify nothing else changed, then push it back to S3
        in the same component-wise shape. Verdicts matched by (component, cve)."""
        original = copy.deepcopy(report)
        enriched = copy.deepcopy(report)

        for comp in enriched:
            component = _unwrap(comp.get("component"))
            for v in comp.get("vulnerabilities") or []:
                cve = v.get("vulnerability")
                verdict = verdict_by_key.get((component, cve))
                if verdict is None:
                    # Already analyzed in a prior run — keep its existing verdict as-is.
                    if _sca_is_analyzed(v):
                        continue
                    raise RuntimeError(
                        f"Missing SCA verdict for ({component}, {cve}); "
                        "enriched file not uploaded."
                    )

                fp = verdict.get("false_positive")
                if not isinstance(fp, bool):
                    raise RuntimeError(
                        f"Invalid SCA verdict for ({component}, {cve}); false_positive "
                        "must be boolean. Enriched file not uploaded."
                    )
                reasoning = verdict.get("fp_reasoning")
                if not isinstance(reasoning, str) or not reasoning.strip():
                    raise RuntimeError(
                        f"Missing SCA reasoning for ({component}, {cve}); "
                        "enriched file not uploaded."
                    )

                v["affects"] = not fp
                v["confidence"] = verdict.get("fp_confidence")
                v["reasoning"] = reasoning
                v["exploitation_evidence"] = verdict.get("exploitation_evidence")

        # integrity check: enriched must equal original except the verdict fields.
        def _strip(rep: list[dict[str, Any]]) -> list[dict[str, Any]]:
            r = copy.deepcopy(rep)
            for comp in r:
                for v in comp.get("vulnerabilities") or []:
                    for k in _SCA_VERDICT_FIELDS:
                        v.pop(k, None)
            return r

        if _strip(enriched) != _strip(original):
            raise RuntimeError(
                f"Enriched SCA report differs from the original beyond the verdict "
                f"fields for track {self.track_id}; enriched file not uploaded."
            )

        self._upload_sca_envelope(enriched, ai_error=None)


def get_status(track_id: str) -> Optional[dict[str, Any]]:
    """Return run status + computed progress counts for the status endpoint."""
    if Session is None:
        return None
    db = Session()
    try:
        run = SQLFPAnalysis(db).get(track_id)
        if not run:
            return None
        # Read from the detection table matching the run's scan type.
        if run.get("scan_type") == "sca":
            findings = SQLFPScaDetection(db).get_by_track(track_id)
        else:
            findings = SQLFalsePositiveDetection(db).get_by_track(track_id)
        analyzed = sum(1 for f in findings if f["false_positive"] is not None)
        false_positives = sum(1 for f in findings if f["false_positive"] is True)
        run["analyzed_count"] = analyzed
        run["false_positive_count"] = false_positives
        return run
    finally:
        db.close()

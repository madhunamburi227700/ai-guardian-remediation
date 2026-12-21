import re
import hashlib
from ai_guardian_remediation.telemetry.run_context import bind_track_id
import logging
from enum import Enum
from urllib.parse import urlsplit, parse_qs, unquote
from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse
from fastapi.exceptions import HTTPException
from typing import Annotated, List, Optional, Literal

from ai_guardian_remediation.services.v1.cbom_remediation import (
    CBOMRemediationService,
)
from pydantic import BaseModel, field_validator, model_validator

logger = logging.getLogger(__name__)


class ModeFix(str, Enum):
    generate = "generate"
    apply = "apply"


# Line-number anchor across git sources:
#   GitHub        …/blob/<branch>/<path>#L68
#   Bitbucket     …/src/<sha>/<path>#lines-68
#   Azure DevOps  …/_git/<repo>?path=/<path>&version=GB<branch>&line=68
_LOCATION_LINE_RE = re.compile(r"(?:#(?:lines-|L)?|[?&]line=)(\d+)")


def _parse_location(url: str, branch: Optional[str] = None):
    """Return (file_path, line_no) parsed from a source-code URL.

    GitHub/Bitbucket put <ref>/<path> in the URL path after a blob|src|raw marker.
    The ref may be a branch (which can contain '/') or a commit sha. When `branch`
    is supplied we strip it LITERALLY, so slashed branch names (e.g. feat/x,
    release/1.0) don't leak into the path; otherwise we drop a single-segment ref
    (a commit sha). Azure DevOps instead carries the file path in a `path=` query
    parameter, so it is read (and url-decoded) from the query. file_path/line_no
    sent directly by SSD take precedence (this is the fallback).
    """
    if not url:
        return None, None
    parts = urlsplit(url)
    lm = _LOCATION_LINE_RE.search(url)
    line = int(lm.group(1)) if lm else None

    # Azure DevOps: the file path is a `path=` query parameter, not the URL path.
    if (
        "_git/" in parts.path
        or "dev.azure.com" in parts.netloc
        or "visualstudio.com" in parts.netloc
    ):
        q = parse_qs(parts.query)
        if q.get("path"):
            return (unquote(q["path"][0]).lstrip("/") or None), line

    # GitHub / Bitbucket — the only path-style hosts we support, so owner/repo are
    # always the first two path segments and the blob|src|raw marker is always the
    # third. Index by position rather than searching for the marker, so an owner or
    # repo literally named "src"/"blob"/"raw" can't be mistaken for it. Decode
    # percent-escapes so encoded file paths ("My%20F.java") and encoded slashed
    # branches ("feat%2Fx") resolve against the literal branch strip below.
    segs = parts.path.lstrip("/").split("/", 3)  # [owner, repo, marker, "<ref>/<path>"]
    if len(segs) == 4 and segs[2] in ("blob", "src", "raw"):
        after = unquote(segs[3])  # "<ref>/<file...>"
        b = (branch or "").strip("/")
        if b and after.startswith(b + "/"):
            # Known branch — strip it literally (handles '/' in the branch name).
            return (after[len(b) + 1:].lstrip("/") or None), line
        # Fallback: ref is a single segment (e.g. a commit sha).
        seg = after.split("/", 1)
        if len(seg) == 2:
            return (seg[1] or None), line
    return None, line


class CBOMFixRequest(BaseModel):
    # --- Tracking / ownership (shared with the other remediation agents) ---
    id: Optional[str] = None                       # remediation id (auto-generated if absent)
    # CBOM finding id. The CBOM finding the UI holds has no id of its own, so
    # this is optional — when absent it is derived deterministically from the
    # finding's own fields (see derive_ids), so the same finding always yields
    # the same id across generate/apply/followup and re-scans.
    vulnerability_id: Optional[str] = None
    team_id: str
    session_id: Optional[str] = None
    scan_id: str
    scan_type: Optional[str] = None
    project_id: str
    project_name: str
    severity: Optional[str] = None                 # e.g. mapped from quantum_risk_severity
    vulnerability_description: Optional[str] = None
    context_type: Optional[str] = None
    started_by: Optional[str] = None
    integrator_account_id: Optional[str] = None

    # --- Repository / SCM coordinates ---
    token: str
    platform: str
    organization: str
    azure_organization: Optional[str] = None
    repository: str
    branch: str

    # --- Cryptographic finding (from the CBOM cbomData[] item) ---
    asset_name: str                                # "3DES", "MD5", "RSA", "SHA1withRSA"
    asset_type: Optional[str] = None               # "algorithm" | "related-crypto-material"
    primitive: Optional[str] = None                # "block-cipher" | "hash" | "signature" | ...
    description: Optional[str] = None              # e.g. "Triple DES. Disallowed for encryption after 2023."

    # Location. A single CBOM finding (one bom-ref) can occur at several code
    # sites, so `location` is the finding's full metadata.location[] array of blob
    # URLs. file_path/line_no are still accepted for back-compat; the primary site
    # (used for the vuln record) is the first entry.
    location: Optional[List[str]] = None           # all blob URLs for this finding
    file_path: Optional[str] = None
    line_no: Optional[int] = None

    mode: Optional[str] = None                     # "ECB" | "CBC" | "GCM"
    padding: Optional[str] = None                  # e.g. "PKCS5Padding"
    oid: Optional[str] = None
    classical_security_level: Optional[int] = None
    nist_status: Optional[str] = None              # "approved" | "deprecated" | "disallowed"
    quantum_safe: Optional[bool] = None            # remediation gate — see endpoint
    compliance: Optional[str] = None               # "quantum-safe" | "quantum-vulnerable" | "quantum-weakened"
    quantum_risk_status: Optional[str] = None      # e.g. "quantum-vulnerable"
    quantum_risk_severity: Optional[str] = None    # "critical" | "high" | ...
    quantum_risk_rationale: Optional[str] = None   # why it's flagged / migration hint
    technique: Optional[str] = None                # "shor" | "grover"

    # --- Migration target (optional; agent derives one if absent) ---
    target_algorithm: Optional[str] = None         # recommended replacement, if SSD/KB supplies it
    remediation_guidance: Optional[str] = None     # free-text migration guidance

    # --- Conversation control ---
    message_type: Literal["start_generate", "start_apply", "followup"]
    user_message: Optional[str] = None
    user_email: Optional[str] = None

    @field_validator("session_id")
    def empty_string_to_none(cls, v):
        if v == "":
            return None
        return v

    @model_validator(mode="after")
    def derive_ids(self):
        """Resolve file_path / line_no from `location`, then derive a stable
        vulnerability_id from the finding's own fields when the UI didn't send one."""
        # 1) Resolve the primary source location — explicit `location`, else the
        # first entry of `locations[]`. Treat an empty file_path or non-positive
        # line_no as "not supplied" and derive from it (SSD always serializes
        # file_path/line_no, so a CBOM request arrives with "" and 0).
        primary = self.location[0] if self.location else None
        if primary:
            fp, ln = _parse_location(primary, self.branch)
            if not self.line_no:
                self.line_no = ln
            if not self.file_path:
                self.file_path = fp
        if not self.file_path or not self.line_no:
            raise ValueError(
                "file_path and line_no are required (send them directly, or as a "
                "parseable `location` / `locations[]` URL)"
            )

        # 2) Finding id: prefer the scanner-provided id (the CBOM bom-ref, sent as
        # vulnerability_id). Only when it's absent do we derive one — from the
        # NON-CHANGING asset parts (repo + asset + oid + primitive). We deliberately
        # exclude scan_id (changes every scan), branch, file_path, and line_no (all
        # move across history), so the same crypto asset keeps a stable id over time.
        if not self.vulnerability_id:
            key = "|".join(
                str(part)
                for part in (
                    self.organization,
                    self.repository,
                    self.asset_name,
                    self.oid or "",
                    self.primitive or "",
                )
            )
            digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
            self.vulnerability_id = f"cbom-{digest}"
        return self

    def occurrence_sites(self) -> List[str]:
        """All code sites of this finding as 'path:line' strings, primary first."""
        urls = list(self.location) if self.location else []
        sites = []
        for u in urls:
            fp, ln = _parse_location(u, self.branch)
            if fp:
                sites.append(f"{fp}:{ln if ln else '?'}")
        # Ensure the resolved primary is present even if only file_path/line_no came in.
        primary = f"{self.file_path}:{self.line_no}"
        if primary not in sites:
            sites.insert(0, primary)
        return sites

    def algorithm_context(self) -> dict:
        """Collect the crypto-asset metadata into the dict the agent renders into its prompt."""
        sites = self.occurrence_sites()
        return {
            "description": self.description,
            # List every site so the single remediation fixes them all in one PR.
            "all_occurrences": ", ".join(sites) if len(sites) > 1 else None,
            "mode": self.mode,
            "padding": self.padding,
            "oid": self.oid,
            "classical_security_level": self.classical_security_level,
            "nist_status": self.nist_status,
            "quantum_safe": self.quantum_safe,
            "compliance": self.compliance or self.quantum_risk_status,
            "quantum_risk_severity": self.quantum_risk_severity,
            "quantum_risk_rationale": self.quantum_risk_rationale,
            "technique": self.technique,
        }


router = APIRouter(prefix="/cbom-remediation", tags=["cbom-remediation"])


@router.post("/v1/fix")
async def fix_cbom_remediation(
    input: CBOMFixRequest, mode: Annotated[ModeFix, Query()]
):
    bind_track_id(input.vulnerability_id)
    logger.info(
        "Received request to remediate a CBOM finding %s in repo %s",
        input.asset_name,
        input.repository,
    )

    # Remediation gate: only quantum-vulnerable assets are remediated. If the
    # asset is quantum-safe there is nothing to migrate, so reject rather than
    # spend a clone + agent run on it.
    if input.quantum_safe is True:
        raise HTTPException(
            status_code=400,
            detail=(
                f"'{input.asset_name}' is quantum-safe (quantum_safe=true); "
                "CBOM remediation only runs for quantum-vulnerable assets "
                "(quantum_safe=false)."
            ),
        )

    try:
        service = CBOMRemediationService(
            platform=input.platform,
            organization=input.organization,
            repository=input.repository,
            branch=input.branch,
            asset_name=input.asset_name,
            file_path=input.file_path,
            line_no=input.line_no,
            git_token=input.token,
            vulnerability_id=input.vulnerability_id,
            asset_type=input.asset_type,
            primitive=input.primitive,
            algorithm_context=input.algorithm_context(),
            target_algorithm=input.target_algorithm,
            remediation_guidance=input.remediation_guidance
            or input.quantum_risk_rationale,
            remediation_id=input.id,
            team_id=input.team_id,
            user_email=input.user_email,
            azure_organization=input.azure_organization,
            scan_id=input.scan_id,
            scan_type=input.scan_type,
            project_id=input.project_id,
            project_name=input.project_name,
            severity=input.severity or input.quantum_risk_severity,
            vulnerability_description=input.vulnerability_description or input.description,
            context_type=input.context_type,
            started_by=input.started_by,
            integrator_account_id=input.integrator_account_id,
        )

        match mode:
            case ModeFix.generate:
                return StreamingResponse(
                    service.generate_fix(
                        session_id=input.session_id,
                        message_type=input.message_type,
                        user_message=input.user_message,
                    ),
                    media_type="text/event-stream",
                )
            case ModeFix.apply:
                return StreamingResponse(
                    service.process_approval(session_id=input.session_id), media_type="text/event-stream"
                )
    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Request failed")
        raise HTTPException(status_code=500, detail=str(e))

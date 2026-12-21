from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse
from fastapi.exceptions import HTTPException
from typing import Annotated, List, Optional, Literal

from ai_guardian_remediation.services.v1.cve_remediation import (
    CVERemediationService,
    CVEBulkRemediationService,
)

from pydantic import BaseModel, field_validator, Field, ConfigDict, AliasChoices
from enum import Enum
import logging
from ai_guardian_remediation.telemetry.run_context import bind_track_id

logger = logging.getLogger(__name__)


class FixRequest(BaseModel):
    id: Optional[str] = None
    vulnerability_id: str
    team_id: str
    session_id: Optional[str] = None
    scan_id: str
    scan_type: Optional[str] = None
    project_id: str
    project_name: str
    severity: Optional[str] = None
    vulnerability_description: Optional[str] = None
    context_type: Optional[str] = None
    started_by: Optional[str] = None
    integrator_account_id: Optional[str] = None
    token: str
    platform: str
    organization: str
    azure_organization: Optional[str] = None
    repository: str
    cve_id: str
    package: str
    branch: Optional[str] = None
    message_type: Literal["start_generate", "start_apply", "followup"]
    user_message: Optional[str] = None
    user_email: Optional[str] = None

    @field_validator("session_id")
    def empty_string_to_none(cls, v):
        if v == "":
            return None
        return v


class BulkFixRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    id: Optional[str] = None
    # Required: db_manager.save_vulnerability / save_remediation short-circuit
    # with "Vulnerability ID is not defined skipping DB op." when this is falsy,
    # so a bulk request without it persists nothing at all.
    vulnerability_id: str
    team_id: str = Field(
        validation_alias=AliasChoices("team_id", "teamId"),
    )
    session_id: Optional[str] = None
    scan_id: Optional[str] = None
    scan_type: Optional[str] = None
    project_id: Optional[str] = None
    project_name: Optional[str] = None
    severity: Optional[str] = None
    vulnerability_description: Optional[str] = None
    context_type: Optional[str] = None
    started_by: Optional[str] = None
    integrator_account_id: Optional[str] = None
    token: str
    platform: str
    organization: str
    azure_organization: Optional[str] = None
    repository: str
    cve_ids: List[str]
    package: str
    branch: Optional[str] = None
    message_type: Literal["start_generate", "start_apply", "followup"]
    user_message: Optional[str] = None
    user_email: Optional[str] = None

    @field_validator("session_id")
    def empty_string_to_none(cls, v):
        if v == "":
            return None
        return v

    @field_validator("cve_ids")
    @classmethod
    def validate_and_normalize_cve_ids(cls, v):
        """Strip, drop blank entries, and de-duplicate (case-insensitive, first occurrence wins)."""
        seen = set()
        unique = []
        blank_count = 0
        duplicates = []
        for raw in v:
            cve = raw.strip()
            if not cve:
                blank_count += 1
                continue
            key = cve.casefold()
            if key in seen:
                duplicates.append(cve)
                continue
            seen.add(key)
            unique.append(cve)

        if blank_count or duplicates:
            logger.warning(
                "cve_ids normalized: dropped %d blank entries and %d duplicates %s (kept %d of %d)",
                blank_count,
                len(duplicates),
                duplicates,
                len(unique),
                len(v),
            )

        if not unique:
            raise ValueError("cve_ids must contain at least one CVE/GHSA ID")
        return unique


class ModeFix(str, Enum):
    generate = "generate"
    apply = "apply"


router = APIRouter(prefix="/cve-remediation", tags=["cve-remediation"])


@router.post("/v1/fix")
async def fix(
    input: FixRequest,
    mode: Annotated[ModeFix, Query()],
):
    bind_track_id(input.vulnerability_id)
    logger.info(
        "Received request to remediate CVE %s in package %s in repo at %s using mode %s",
        input.cve_id,
        input.package,
        input.repository,
        input.message_type,
    )

    try:
        remediation_service = CVERemediationService(
            cve_id=input.cve_id,
            package=input.package,
            git_token=input.token,
            platform=input.platform,
            organization=input.organization,
            repository=input.repository,
            branch=input.branch,
            vulnerability_id=input.vulnerability_id,
            remediation_id=input.id,
            team_id=input.team_id,
            user_email=input.user_email,
            azure_organization=input.azure_organization,
            scan_id=input.scan_id,
            scan_type=input.scan_type,
            project_id=input.project_id,
            project_name=input.project_name,
            severity=input.severity,
            vulnerability_description=input.vulnerability_description,
            context_type=input.context_type,
            started_by=input.started_by,
            integrator_account_id=input.integrator_account_id,
        )

        match mode:
            case ModeFix.generate:
                return StreamingResponse(
                    remediation_service.generate_fix(
                        input.session_id,
                        input.message_type,
                        input.user_message,
                    ),
                    media_type="text/event-stream",
                )

            case ModeFix.apply:
                return StreamingResponse(
                    remediation_service.apply_fix(session_id=input.session_id),
                    media_type="text/event-stream",
                )

    except Exception as e:
        logger.exception("Request failed")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/v1/fix-bulk")
async def fix_bulk(
    input: BulkFixRequest,
    mode: Annotated[ModeFix, Query()],
):
    bind_track_id(input.vulnerability_id)
    logger.info(
        "Received request to remediate CVEs %s in package %s in repo at %s using mode %s",
        input.cve_ids,
        input.package,
        input.repository,
        input.message_type,
    )

    try:
        
        remediation_service = CVEBulkRemediationService(
            cve_ids=input.cve_ids,
            package=input.package,
            git_token=input.token,
            platform=input.platform,
            organization=input.organization,
            repository=input.repository,
            branch=input.branch,
            vulnerability_id=input.vulnerability_id,
            remediation_id=input.id,
            team_id=input.team_id,
            user_email=input.user_email,
            azure_organization=input.azure_organization,
            scan_id=input.scan_id,
            scan_type=input.scan_type,
            project_id=input.project_id,
            project_name=input.project_name,
            severity=input.severity,
            vulnerability_description=input.vulnerability_description,
            context_type=input.context_type,
            started_by=input.started_by,
            integrator_account_id=input.integrator_account_id,
        )

        match mode:
            case ModeFix.generate:
                return StreamingResponse(
                    remediation_service.generate_fix(
                        input.session_id,
                        input.message_type,
                        input.user_message,
                    ),
                    media_type="text/event-stream",
                )

            case ModeFix.apply:
                return StreamingResponse(
                    remediation_service.apply_fix(session_id=input.session_id),
                    media_type="text/event-stream",
                )

    except HTTPException:
        raise
    except Exception as e:
        logger.exception("Request failed")
        raise HTTPException(status_code=500, detail=str(e))

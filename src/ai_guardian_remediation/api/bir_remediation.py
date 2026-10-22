from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse
from fastapi.exceptions import HTTPException
from typing import Optional, Literal, List

from ai_guardian_remediation.services.bir_remediation import (
    BIRRemediationService,
)

from pydantic import BaseModel, field_validator
from enum import Enum
import logging
from ai_guardian_remediation.telemetry.run_context import bind_track_id
from pydantic import BaseModel, field_validator, ConfigDict

logger = logging.getLogger(__name__)


class FixRequest(BaseModel):
    id: Optional[str] = None
    vulnerability_id: str
    team_id: str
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
    artifact_tag: Optional[str] = None
    artifact_sha: Optional[str] = None
    artifact_name: Optional[str] = None
    repository: Optional[str] = None
    dockerfile: str
    component: str
    version: str
    purl: str
    category: str
    in_dockerfile: bool = True
    line_number: Optional[int] = None
    docker_instruction: Optional[str] = None
    vulnerabilities: List[dict]
    message_type: Literal["start_generate", "start_apply", "followup"]
    user_message: Optional[str] = None
    user_email: Optional[str] = None

    @field_validator("session_id")
    def empty_string_to_none(cls, v):
        if v == "":
            return None
        return v


class ModeFix(str, Enum):
    generate = "generate"


router = APIRouter(prefix="/bir-remediation", tags=["bir-remediation"])


@router.post("/v1/fix")
async def fix(
    input: FixRequest,
    mode: ModeFix = Query(ModeFix.generate),
):
    bind_track_id(input.vulnerability_id)
    logger.info(
        "Received request to remediate BIR using mode %s",
        input.message_type,
    )

    try:
        remediation_service = BIRRemediationService(
            dockerfile=input.dockerfile,
            component=input.component,
            version=input.version,
            purl=input.purl,
            category=input.category,
            in_dockerfile=input.in_dockerfile,
            line_number=input.line_number,
            docker_instruction=input.docker_instruction,
            vulnerabilities=input.vulnerabilities,
            vulnerability_id=input.vulnerability_id,
            remediation_id=input.id,
            team_id=input.team_id,
            user_email=input.user_email,
            scan_id=input.scan_id,
            scan_type=input.scan_type,
            project_id=input.project_id,
            project_name=input.project_name,
            severity=input.severity,
            vulnerability_description=input.vulnerability_description,
            context_type=input.context_type,
            started_by=input.started_by,
            integrator_account_id=input.integrator_account_id,
            artifact_tag=input.artifact_tag,
            artifact_sha=input.artifact_sha,
            artifact_name=input.artifact_name,
            repository=input.repository,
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

    except Exception as e:
        logger.exception("Request failed")
        raise HTTPException(status_code=500, detail=str(e))

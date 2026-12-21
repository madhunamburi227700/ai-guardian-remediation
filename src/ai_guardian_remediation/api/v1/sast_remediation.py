from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse
from fastapi.exceptions import HTTPException
from typing import Annotated, Optional, Literal

from ai_guardian_remediation.services.v1.sast_remediation import (
    SASTRemediationService,
)
from pydantic import BaseModel, field_validator, ConfigDict
from enum import Enum
import logging
from ai_guardian_remediation.telemetry.run_context import bind_track_id

logger = logging.getLogger(__name__)


class ModeFix(str, Enum):
    generate = "generate"
    apply = "apply"


class SASTFixRequest(BaseModel):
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
    branch: str
    rule: str
    rule_message: str
    file_path: str
    line_no: int
    message_type: Literal["start_generate", "start_apply", "followup"]
    user_message: Optional[str] = None
    user_email: Optional[str] = None

    @field_validator("session_id")
    def empty_string_to_none(cls, v):
        if v == "":
            return None
        return v


router = APIRouter(prefix="/sast-remediation", tags=["sast-remediation"])


@router.post("/v1/fix")
async def fix_sast_remediation(
    input: SASTFixRequest, mode: Annotated[ModeFix, Query()]
):
    bind_track_id(input.vulnerability_id)
    logger.info(
        "Received request to remediate a SAST finding %s in repo %s",
        input.rule,
        input.repository,
    )

    try:
        service = SASTRemediationService(
            platform=input.platform,
            organization=input.organization,
            repository=input.repository,
            branch=input.branch,
            rule=input.rule,
            rule_message=input.rule_message,
            file_path=input.file_path,
            line_no=input.line_no,
            git_token=input.token,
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
    except Exception as e:
        logger.exception("Request failed")
        raise HTTPException(status_code=500, detail=str(e))

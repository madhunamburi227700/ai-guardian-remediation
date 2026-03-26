import logging
from typing import Optional, Literal

from fastapi import APIRouter
from fastapi.exceptions import HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, field_validator

from ai_guardian_remediation.config import settings
from ai_guardian_remediation.services.cspm_remediation import CSPMRemediationService

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/cspm-remediation", tags=["cspm-remediation"])


class CSPMRemediationRequest(BaseModel):

    id: Optional[str] = None
    vulnerability_id: Optional[str] = None
    session_id: Optional[str] = None
    token: str
    platform: str
    organization: str
    repository: str
    branch: str
    rule: str
    rule_message: str
    file_path: str
    line_no: int
    message_type: Literal["start_generate", "start_apply", "followup"] = "start_generate"
    user_message: Optional[str] = None
    user_email: Optional[str] = None
    artifact_sha: str
    commit_sha: str

    @field_validator("session_id")
    def empty_string_to_none(cls, v):
        if v == "":
            return None
        return v


@router.post("/v1/fix")
async def cspm_remediation(input: CSPMRemediationRequest):
    if not settings.CSPM_ENABLED:
        raise HTTPException(status_code=403, detail="CSPM remediation is disabled")
    logger.info(
        "CSPM remediation request: id=%s vuln_id=%s artifact_sha=%s commit_sha=%s sess_id=%s",
        input.id,
        input.vulnerability_id,
        input.artifact_sha,
        input.commit_sha,
        input.session_id,
    )
    try:
        service = CSPMRemediationService(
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
            user_email=input.user_email,
            artifact_sha=input.artifact_sha,
            commit_sha=input.commit_sha,
        )
        return StreamingResponse(
            service.generate_fix(
                session_id=input.session_id,
                message_type=input.message_type,
                user_message=input.user_message,
            ),
            media_type="text/event-stream",
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

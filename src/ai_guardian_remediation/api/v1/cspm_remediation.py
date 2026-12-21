import logging
from typing import Optional, Literal
from ai_guardian_remediation.telemetry.run_context import bind_track_id

from fastapi import APIRouter
from fastapi.exceptions import HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, field_validator

from ai_guardian_remediation.config import settings
from ai_guardian_remediation.services.v1.cspm_remediation import CSPMRemediationService
from pydantic import BaseModel, field_validator, ConfigDict

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/cspm-remediation", tags=["cspm-remediation"])


class CSPMRemediationRequest(BaseModel):
    id: Optional[str] = None
    team_id: str
    vulnerability_id: str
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
    token: Optional[str] = None
    platform: Optional[str] = None
    organization: Optional[str] = None
    azure_organization: Optional[str] = None
    repository: Optional[str] = None
    branch: Optional[str] = None
    rule: Optional[str] = None
    rule_message: Optional[str] = None
    file_path: Optional[str] = None
    line_no: Optional[int] = None
    message_type: Literal["start_generate", "start_apply", "followup"] = "start_generate"
    user_message: Optional[str] = None
    user_email: Optional[str] = None
    artifact_sha: Optional[str] = None
    commit_sha: Optional[str] = None
    item_id: Optional[str] = None
    cloud_provider: Optional[str] = None
    cloud_name: Optional[str] = None
    service_name: Optional[str] = None
    affected_resource: Optional[str] = None
    details: Optional[str] = None  # JSON string of all resource data

    @field_validator("session_id")
    def empty_string_to_none(cls, v):
        if v == "":
            return None
        return v


@router.post("/v1/fix")
async def cspm_remediation(
    input: CSPMRemediationRequest,
    context: Optional[Literal["cloud", "code"]] = None,
):
    bind_track_id(input.vulnerability_id)
    if not settings.CSPM_ENABLED:
        raise HTTPException(status_code=403, detail="CSPM remediation is disabled")
    logger.info(
        "CSPM remediation request: id=%s team_id=%s vuln_id=%s artifact_sha=%s "
        "commit_sha=%s item_id=%s sess_id=%s",
        input.id,
        input.team_id,
        input.vulnerability_id,
        input.artifact_sha,
        input.commit_sha,
        input.item_id,
        input.session_id,
    )
    try:
        service = CSPMRemediationService(
            platform=input.platform,
            organization=input.organization,
            repository=input.repository,
            azure_organization=input.azure_organization,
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
            artifact_sha=input.artifact_sha,
            commit_sha=input.commit_sha,
            item_id=input.item_id,
            cloud_provider=input.cloud_provider,
            cloud_name=input.cloud_name,
            service_name=input.service_name,
            affected_resource=input.affected_resource,
            details=input.details,
            context=context,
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
        return StreamingResponse(
            service.generate_fix(
                session_id=input.session_id,
                message_type=input.message_type,
                user_message=input.user_message,
            ),
            media_type="text/event-stream",
        )
    except Exception as e:
        logger.exception("Request failed")
        raise HTTPException(status_code=500, detail=str(e))
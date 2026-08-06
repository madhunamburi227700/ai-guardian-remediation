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
from pydantic import BaseModel, field_validator, Field, ConfigDict, AliasChoices

class FixRequest(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    id: Optional[str] = None
    vulnerability_id: Optional[str] = None
    hub_id: Optional[str] = Field(
        default=None,
        validation_alias=AliasChoices("team_id", "teamId"),
    )
    session_id: Optional[str] = None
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
    logging.info(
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
            hub_id=input.hub_id,
            user_email=input.user_email,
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
        raise HTTPException(status_code=500, detail=str(e))

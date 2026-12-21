from __future__ import annotations
import logging

from fastapi import APIRouter
from fastapi.exceptions import HTTPException
from pydantic import BaseModel
from typing import Optional

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/feedback", tags=["feedback"])

class RemediationFeedback(BaseModel):
    # Despite the name, this is the Claude session id for the fix
    # conversation, not remediations.id — see SQLRemediation.update_feedback.
    remediation_id: str
    user_liked: bool
    feedback: Optional[str] = None

@router.post("/v1/remediation")
async def remediation_feedback(request: RemediationFeedback):
    """
    Save user feedback for the remediation execution
    """
    logger.info(
        "Received remediation feedback request — remediation_id=%s liked=%s feedback=%s",
        request.remediation_id,
        request.user_liked,
        request.feedback,
    )

    if not request.remediation_id or request.user_liked is None:
        raise HTTPException(
            status_code=400,
            detail="remediation_id and user_liked are required",
        )

    try:
        await _save_remediation_feedback(
            remediation_id=request.remediation_id,
            user_liked=request.user_liked,
            user_feedback=request.feedback,
        )
    except Exception as exc:
        logger.error("Save remediation feedback to DB failed: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail=str(exc))

async def _save_remediation_feedback(
    remediation_id: str,
    user_liked: bool,
    user_feedback: str,
) -> None:
    try:
        from ai_guardian_remediation.storage.db.db import Session
        from ai_guardian_remediation.storage.db.v1.remediation import SQLRemediation
        if Session is None:
            raise Exception('Database URL not configured')
        db = Session()
        sql_remediation = SQLRemediation(db)
        sql_remediation.update_feedback(
            remediation_id=remediation_id,
            user_liked=user_liked,
            user_feedback=user_feedback,
        )
        db.close()
    except Exception as exc:
        raise
"""False-positive detection API.

POST /trigger        -> start an async FP analysis run, returns 202 + trackID.
GET  /status?trackID -> poll a run's status/progress.
"""
import asyncio
import logging
from typing import Optional

from fastapi import APIRouter, Query
from fastapi.exceptions import HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from ai_guardian_remediation.services.false_positive import (
    FalsePositiveService,
    get_status,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["false-positive"])

# Keep references to in-flight background tasks so they aren't garbage-collected.
_running: set[asyncio.Task] = set()


class TriggerRequest(BaseModel):
    repositoryUrl: str
    branch: str
    trackID: str
    filePath: str
    AWS_ACCESS_KEY_ID: str
    AWS_SECRET_ACCESS_KEY: str
    S3_ENDPOINT_URL: str
    commit: Optional[str] = None
    token: Optional[str] = None        # git token to clone the repo
    scan_type: Optional[str] = "sast"


@router.post("/trigger", status_code=201)
async def trigger(input: TriggerRequest):
    logger.info(
        "FP trigger: trackID=%s repo=%s branch=%s file=%s",
        input.trackID, input.repositoryUrl, input.branch, input.filePath,
    )
    service = FalsePositiveService(
        track_id=input.trackID,
        repository_url=input.repositoryUrl,
        branch=input.branch,
        commit=input.commit,
        token=input.token,
        aws_access_key_id=input.AWS_ACCESS_KEY_ID,
        aws_secret_access_key=input.AWS_SECRET_ACCESS_KEY,
        s3_endpoint_url=input.S3_ENDPOINT_URL,
        file_path=input.filePath,
        scan_type=input.scan_type or "sast",
    )
    try:
        # Record the run synchronously so an immediate status poll succeeds.
        if not service.create_run():
            raise HTTPException(
                status_code=409,
                detail=f"trackID {input.trackID} already exists or could not be created",
            )
    except HTTPException:
        raise
    except Exception as exc:
        logger.error("Failed to create FP run %s: %s", input.trackID, exc)
        raise HTTPException(status_code=500, detail=str(exc))

    # Run the analysis in the background; respond immediately.
    task = asyncio.create_task(service.run())
    _running.add(task)
    task.add_done_callback(_running.discard)

    return {"trackID": input.trackID, "status": "created"}


@router.get("/status")
async def status(trackID: str = Query(..., description="tracking id of the run")):
    result = get_status(trackID)
    if result is None:
        raise HTTPException(status_code=404, detail=f"trackID {trackID} not found")
    run_status = result.get("status")
    # in progress -> 208 (a final 2xx that can carry a body; 102 is a 1xx interim
    # code that some clients, e.g. Go's net/http, treat as non-terminal).
    if run_status in ("pending", "in_progress"):
        return JSONResponse(content=jsonable_encoder(result), status_code=208)
    # failed -> 500 (body carries status=failed + error_message)
    if run_status == "failed":
        return JSONResponse(content=jsonable_encoder(result), status_code=500)
    # completed -> 200
    return result

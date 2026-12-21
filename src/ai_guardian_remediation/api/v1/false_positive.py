"""False-positive detection API.

POST /trigger        -> start an async FP analysis run, returns 202 + trackID.
GET  /status?trackID -> poll a run's status/progress.
"""
import asyncio
from ai_guardian_remediation.telemetry.run_context import bind_track_id
import ipaddress
import logging
import os
from typing import Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Query
from fastapi.exceptions import HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import AliasChoices, BaseModel, Field, field_validator

from ai_guardian_remediation.services.v1.false_positive import (
    CreateResult,
    FalsePositiveService,
    RunStatus,
    get_status,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["false-positive"])

# Hostnames that must never be cloned from (SSRF / cloud-metadata pivots).
_BLOCKED_HOSTS = {"localhost", "metadata", "metadata.google.internal"}

# Keep references to in-flight background tasks so they aren't garbage-collected.
_running: set[asyncio.Task] = set()


async def _run_guarded(service: FalsePositiveService) -> None:
    """Run the analysis so the run never gets stuck in pending/in_progress.

    service.run() already marks the run failed on errors inside its own body, but
    this also catches anything that escapes it (e.g. a DB session failing before
    that handler is reached) and forces the status to failed — so /status always
    resolves and no Task exception is left unretrieved."""
    try:
        await service.run()
    except Exception:
        logger.exception("FP run crashed for track %s", service.track_id)
        service.mark_failed("run crashed before completion")


class TriggerRequest(BaseModel):
    repositoryUrl: str
    branch: str
    trackID: str
    filePath: str
    # repr=False keeps these secrets out of repr(model)/str(model), so an accidental
    # logger.info(payload) or exception repr can't leak them.
    AWS_ACCESS_KEY_ID: str = Field(repr=False)
    AWS_SECRET_ACCESS_KEY: str = Field(repr=False)
    S3_ENDPOINT_URL: str
    commit: Optional[str] = None
    # SSD sends the git token as "sourceCodeToken"; accept either name so private
    # repos clone correctly (an unknown field would be silently dropped -> no auth).
    token: Optional[str] = Field(
        default=None,
        repr=False,
        validation_alias=AliasChoices("sourceCodeToken", "token"),
    )
    scan_type: Optional[str] = "sast"

    @field_validator("repositoryUrl")
    @classmethod
    def _validate_repository_url(cls, v: str) -> str:
        """Guard against SSRF / internal-network pivots: require https and reject
        non-public hosts. Set FP_ALLOWED_GIT_HOSTS (comma-separated) to restrict to
        an explicit host allowlist."""
        parsed = urlparse(v)
        if parsed.scheme != "https":
            raise ValueError("repositoryUrl must use the https scheme")
        host = (parsed.hostname or "").lower()
        if not host:
            raise ValueError("repositoryUrl has no host")
        allowed = [
            h.strip().lower()
            for h in os.getenv("FP_ALLOWED_GIT_HOSTS", "").split(",")
            if h.strip()
        ]
        if allowed and host not in allowed:
            raise ValueError(f"repositoryUrl host '{host}' is not in the allowed git hosts")
        if host in _BLOCKED_HOSTS:
            raise ValueError("repositoryUrl host is not allowed")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None  # hostname, not an IP literal — allowlist (if any) already applied
        if ip is not None and (
            ip.is_loopback or ip.is_link_local or ip.is_private or ip.is_reserved
        ):
            raise ValueError("repositoryUrl points to a non-public address")
        return v


@router.post("/trigger", status_code=201)
async def trigger(payload: TriggerRequest):
    bind_track_id(payload.trackID)
    logger.info(
        "FP trigger: trackID=%s repo=%s branch=%s file=%s",
        payload.trackID, payload.repositoryUrl, payload.branch, payload.filePath,
    )
    service = FalsePositiveService(
        track_id=payload.trackID,
        repository_url=payload.repositoryUrl,
        branch=payload.branch,
        commit=payload.commit,
        token=payload.token,
        aws_access_key_id=payload.AWS_ACCESS_KEY_ID,
        aws_secret_access_key=payload.AWS_SECRET_ACCESS_KEY,
        s3_endpoint_url=payload.S3_ENDPOINT_URL,
        file_path=payload.filePath,
        scan_type=payload.scan_type or "sast",
    )
    # Record the run synchronously so an immediate status poll succeeds.
    try:
        result = service.create_run()
    except Exception as exc:
        logger.error("Failed to create FP run %s: %s", payload.trackID, exc, exc_info=True)
        raise HTTPException(status_code=500, detail=str(exc))
    if result is CreateResult.ALREADY_EXISTS:
        raise HTTPException(status_code=409, detail=f"trackID {payload.trackID} already exists")
    if result is CreateResult.CREATE_FAILED:
        raise HTTPException(
            status_code=500, detail=f"Could not create run for trackID {payload.trackID}"
        )

    # Run the analysis in the background; respond immediately.
    task = asyncio.create_task(_run_guarded(service))
    _running.add(task)
    task.add_done_callback(_running.discard)

    return {"trackID": payload.trackID, "status": RunStatus.CREATED}


@router.get("/status")
async def status(trackID: str = Query(..., description="tracking id of the run")):
    result = get_status(trackID)
    if result is None:
        raise HTTPException(status_code=404, detail=f"trackID {trackID} not found")
    run_status = result.get("status")
    # in progress -> 208 (a final 2xx that can carry a body; 102 is a 1xx interim
    # code that some clients, e.g. Go's net/http, treat as non-terminal).
    if run_status in (RunStatus.PENDING, RunStatus.IN_PROGRESS):
        return JSONResponse(content=jsonable_encoder(result), status_code=208)
    # failed -> 500 (body carries status=failed + error_message)
    if run_status == RunStatus.FAILED:
        return JSONResponse(content=jsonable_encoder(result), status_code=500)
    # completed -> 200
    return result

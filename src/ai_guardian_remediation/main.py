import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response

from ai_guardian_remediation.common.scheduler.core import schedule_tasks
from ai_guardian_remediation.api.v1 import (
    cspm_remediation,
    cve_remediation,
    sast_remediation,
    cbom_remediation,
    hbom_remediation,
    bir_remediation,
    false_positive as false_positive_api,
    feedback,
    history,
)
from ai_guardian_remediation.config import Settings

# Telemetry imports
from ai_guardian_remediation.telemetry.run_context import RunContextMiddleware
from ai_guardian_remediation.telemetry.provider import (
    Config,
    initialize,
    shutdown,
)
from ai_guardian_remediation.telemetry.metrics import (
    init_metrics,
    add_fastapi_telemetry,
)
# Audit imports
from ai_guardian_remediation.audit.client import init_audit_client, close_audit_client

# Logging is configured in ai_guardian_remediation/__init__.py (always JSON,
# independent of TELEMETRY_ENABLED).
logger = logging.getLogger(__name__)

# Lifespan
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "Service starting",
        extra={
            "claude_model": Settings.CLAUDE_CODE_MODEL,
            "db_enabled": Settings.DB_ENABLED,
            "cspm_mcp_base_url": Settings.CSPM_MCP_BASE_URL,
            "telemetry_enabled": Settings.TELEMETRY_ENABLED,
        },
    )
    if Settings.TELEMETRY_ENABLED:

        provider = initialize(
            Config(
                service_name="ai-guardian-remediation",
                service_version="1.0.0",
            )
        )

        if provider.enabled:
            init_metrics(
                meter_provider=provider.meter_provider
            )

            logger.info(
                "Telemetry initialised",
                extra={
                    "endpoint": Settings.OTEL_ENDPOINT,
                    "interval_ms": Settings.OTEL_INTERVAL_MS,
                },
            )
    else:
        logger.info("Telemetry disabled")
    # Audit initialisation
    init_audit_client()

    # Ensure the false-positive detection tables exist (additive; no-op if present).
    # Imported lazily so a DB-less deployment still starts.
    from ai_guardian_remediation.storage.db.db import Session as _Session, Base

    if _Session is not None:
        from ai_guardian_remediation.storage.db import db as _db
        from ai_guardian_remediation.storage.db.v1.fp_analysis import (
            ensure_fp_analysis_schema,
        )
        from ai_guardian_remediation.storage.db.v1.false_positive_detection import (
            ensure_fp_detection_schema,
        )
        from ai_guardian_remediation.storage.db.v1.fp_sca_detection import (
            ensure_fp_sca_detection_schema,
        )

        try:
            ensure_fp_analysis_schema(_db.engine)
            ensure_fp_detection_schema(_db.engine)
            ensure_fp_sca_detection_schema(_db.engine)
            logger.info("False-positive detection schema ensured")
        except Exception:
            logger.exception("Failed to ensure false-positive detection schema")

        try:
            from ai_guardian_remediation.storage.db.v1.projects import (
                ensure_projects_schema,
            )
            from ai_guardian_remediation.storage.db.v1.scans import ensure_scans_schema
            from ai_guardian_remediation.storage.db.v1.vulnerabilities import (
                ensure_vulnerabilities_schema,
            )
            from ai_guardian_remediation.storage.db.v1.remediation import (
                ensure_remediation_schema,
            )

            # Create each table if missing and backfill any columns added since
            # it first shipped. Ordered by foreign-key dependency; vulnerabilities
            # additionally migrates the old finding-id primary key in place.
            ensure_projects_schema(_db.engine)
            ensure_scans_schema(_db.engine)
            ensure_vulnerabilities_schema(_db.engine)
            ensure_remediation_schema(_db.engine)
            Base.metadata.create_all(bind=_db.engine)
        except Exception as exc:
            logger.warning(
                "DB init failed (%s); continuing without DB persistence/caching",
                exc,
                exc_info=True,
            )

    scheduler = schedule_tasks()
    logger.info("Scheduler started")

    yield

    scheduler.stop()
    logger.info("Scheduler stopped")

    if Settings.TELEMETRY_ENABLED:
        shutdown()

    # Audit shutdown
    close_audit_client()
# FastAPI app
app = FastAPI(lifespan=lifespan)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Return validation errors WITHOUT echoing the request body.

    FastAPI's default handler serialises ``exc.errors()`` verbatim, and each
    error carries an ``input`` (and sometimes ``ctx``) field holding the raw
    offending value — for a body error that is the *entire* request payload,
    which for our endpoints includes secrets (git ``token``, AWS keys). That
    leaked into the 422 response shown in the UI and into telemetry logs
    (metrics middleware records the response body). Strip ``input``/``ctx`` so
    only ``type``/``loc``/``msg`` remain — enough for the client to know which
    field is wrong, with no payload echoed back.
    """
    safe_errors = [
        {"type": err.get("type"), "loc": err.get("loc"), "msg": err.get("msg")}
        for err in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": safe_errors})


if Settings.TELEMETRY_ENABLED:
    add_fastapi_telemetry(app)
    logger.info("Telemetry middleware enabled")
else:
    logger.info("Telemetry middleware disabled")

# Added last => outermost: binds the run ID before anything else (incl. the
# metrics middleware) logs, and adds the X-Run-ID response header.
app.add_middleware(RunContextMiddleware)

app.include_router(sast_remediation.router)
app.include_router(cve_remediation.router)
app.include_router(cbom_remediation.router)
app.include_router(hbom_remediation.router)
app.include_router(cspm_remediation.router)
app.include_router(bir_remediation.router)
app.include_router(false_positive_api.router)
app.include_router(feedback.router)
app.include_router(history.router)


@app.get("/healthz")
async def healthz():
    return JSONResponse(content={"status": "ok", "message": "Service is up and running"})

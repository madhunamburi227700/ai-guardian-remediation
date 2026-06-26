import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import JSONResponse, Response

from ai_guardian_remediation.common.scheduler.core import schedule_tasks
from ai_guardian_remediation.api import (
    cspm_remediation,
    cve_remediation,
    sast_remediation,
    bir_remediation,
    false_positive as false_positive_api,
)
from ai_guardian_remediation.config import Settings

# Telemetry imports
from ai_guardian_remediation.telemetry.logging import setup_logging
from ai_guardian_remediation.telemetry.provider import (
    Config,
    initialize,
    shutdown,
)
from ai_guardian_remediation.telemetry.metrics import (
    init_metrics,
    add_fastapi_telemetry,
)

# Logging setup
if Settings.TELEMETRY_ENABLED:
    setup_logging(
        log_level=logging.INFO,
        json_format=True,
    )
else:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

logger = logging.getLogger(__name__)

# Lifespan
@asynccontextmanager
async def lifespan(app: FastAPI):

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

    scheduler = schedule_tasks()
    logger.info("Scheduler started")

    yield

    scheduler.stop()
    logger.info("Scheduler stopped")

    if Settings.TELEMETRY_ENABLED:
        shutdown()

# FastAPI app
app = FastAPI(lifespan=lifespan)

if Settings.TELEMETRY_ENABLED:
    add_fastapi_telemetry(app)
    logger.info("Telemetry middleware enabled")
else:
    logger.info("Telemetry middleware disabled")

app.include_router(sast_remediation.router)
app.include_router(cve_remediation.router)
app.include_router(cspm_remediation.router)
app.include_router(bir_remediation.router)
app.include_router(false_positive_api.router)


@app.get("/healthz")
async def healthz():
    return JSONResponse(content={"status": "ok", "message": "Service is up and running"})

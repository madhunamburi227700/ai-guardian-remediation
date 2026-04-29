from fastapi import FastAPI
from fastapi.responses import JSONResponse
import logging
from ai_guardian_remediation.common.scheduler.core import schedule_tasks
from ai_guardian_remediation.api import cspm_remediation, cve_remediation, sast_remediation, bir_remediation
from contextlib import asynccontextmanager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    scheduler = schedule_tasks()
    yield
    scheduler.stop()


app = FastAPI(lifespan=lifespan)

app.include_router(sast_remediation.router)
app.include_router(cve_remediation.router)
app.include_router(cspm_remediation.router)
app.include_router(bir_remediation.router)


@app.get("/healthz")
async def healthz():
    """Health check endpoint."""
    return JSONResponse(
        content={"status": "ok", "message": "Service is up and running"}
    )

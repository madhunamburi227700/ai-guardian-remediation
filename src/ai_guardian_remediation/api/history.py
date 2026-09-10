import logging
from typing import List

from fastapi import APIRouter
from fastapi.exceptions import HTTPException
from pydantic import BaseModel

from ai_guardian_remediation.storage.db.projects import Projects
from ai_guardian_remediation.storage.db.remediation import Remediation
from ai_guardian_remediation.storage.db.scans import Scans
from ai_guardian_remediation.storage.db.vulnerabilities import Vulnerabilities

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/history", tags=["history"])


@router.get("/v1/remediations")
async def get_remediation_history(team_id: str) -> List[dict]:
    from ai_guardian_remediation.storage.db.db import Session

    if Session is None:
        raise HTTPException(status_code=500, detail="Database URL not configured")

    team_ids = [tid.strip() for tid in team_id.split(",") if tid.strip()]
    if not team_ids:
        raise HTTPException(status_code=400, detail="team_id is required")

    history = []
    db = Session()
    try:
        query = (
            db.query(Vulnerabilities, Remediation, Scans, Projects)
            .join(
                Remediation,
                Remediation.vulnerability_id == Vulnerabilities.id,
            )
            .outerjoin(Scans, Scans.scan_id == Vulnerabilities.scan_id)
            .outerjoin(Projects, Projects.project_id == Scans.project_id)
            .filter(
                Remediation.team_id.in_(team_ids),
            )
            .order_by(Remediation.updated_at.desc())
        )

        for vulnerability, remediation, scan, project in query.all():
            details = vulnerability.vulnerability_details or {}
            if not isinstance(details, dict):
                details = {}

            project_id = None
            if project:
                project_id = project.project_id
            elif scan:
                project_id = scan.project_id

            history.append(
                {
                    "project_name": project.project_name if project else None,
                    "project_id": project_id,
                    "vulnerability_id": vulnerability.vulnerability_id,
                    "scan_id": vulnerability.scan_id,
                    "scan_type": vulnerability.type,
                    "rule_name": vulnerability.rule_name,
                    "rule_message": vulnerability.rule_message,
                    "vulnerability_description": vulnerability.vulnerability_description,
                    "status": remediation.status,
                    "severity": vulnerability.severity,
                    "conversation": remediation.conversation,
                    "session_id": remediation.session_id,
                    "context_type": remediation.context_type,
                    "started_by": remediation.started_by,
                    "integrator_account_id": remediation.integrator_account_id,
                    "start_time": remediation.created_at,
                    "pr_link": remediation.pr_link,
                    "platform": details.get("platform"),
                    "organization": details.get("organization"),
                    "repository": details.get("repository"),
                    "branch": details.get("branch"),
                    "file_path": details.get("file_path"),
                    "line_number": details.get("line_no", details.get("line_number")),
                    "package": details.get("package"),
                    "cve_id": details.get("cve_id"),
                    "provider": "claude_code"
                }
            )
    except Exception as exc:
        logger.error("Failed to fetch remediation history: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        db.close()

    return history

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


# Scan type for remediations whose requests may not carry one, by the agent
# that ran the remediation. Bulk CVE fixes use the same scan type as single
# CVE fixes.
_AGENT_SCAN_TYPES = {
    "CSPM": "CSPM",
    "BIR": "BIR",
    "CVE": "Vulnerability Analysis",
}


def _scan_type(vulnerability, remediation):
    if vulnerability.type is None:
        return _AGENT_SCAN_TYPES.get(remediation.agent_name)
    return vulnerability.type


def _detail_fields(details: dict, entry: dict) -> dict:
    """Return the fields this remediation type stored in vulnerability_details.

    Each remediation type (SAST, CVE, CSPM, BIR, CBOM) saves its own keys, so
    the history entry carries exactly those keys, null values included.
    ``line_no`` is returned as ``line_number``, the name the UI reads. Keys
    already in the entry are not overwritten.
    """
    fields = {}
    for key, value in details.items():
        if key == "line_no":
            key = "line_number"
        if key not in entry:
            fields[key] = value
    return fields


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
            .order_by(Remediation.updated_at.desc(), Remediation.id.desc())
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

            entry = {
                "project_name": project.project_name if project else None,
                "project_id": project_id,
                "vulnerability_id": vulnerability.vulnerability_id,
                "scan_id": vulnerability.scan_id,
                "scan_type": _scan_type(vulnerability, remediation),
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
                "agent_name": remediation.agent_name,
                "provider": remediation.provider,
            }
            entry.update(_detail_fields(details, entry))
            history.append(entry)
    except Exception as exc:
        logger.error("Failed to fetch remediation history: %s", exc)
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        db.close()

    return history

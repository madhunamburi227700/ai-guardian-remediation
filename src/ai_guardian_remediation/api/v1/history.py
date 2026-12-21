import logging
from typing import List

from fastapi import APIRouter
from fastapi.exceptions import HTTPException
from pydantic import BaseModel

from ai_guardian_remediation.storage.db.v1.projects import Projects
from ai_guardian_remediation.storage.db.v1.remediation import Remediation
from ai_guardian_remediation.storage.db.v1.scans import Scans
from ai_guardian_remediation.storage.db.v1.vulnerabilities import Vulnerabilities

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


# vulnerability_details keys returned in the history, mapped to the name the
# UI reads. Each remediation type stores its own subset of these; any other
# stored key is left out so it is never exposed.
_DETAIL_FIELDS = {
    # Source location (SAST, CSPM, CBOM, CVE)
    "rule": "rule",
    "file_path": "file_path",
    "line_no": "line_number",
    "platform": "platform",
    "organization": "organization",
    "repository": "repository",
    "branch": "branch",
    # CVE
    "cve_id": "cve_id",
    "package": "package",
    # CSPM
    "artifact_sha": "artifact_sha",
    "commit_sha": "commit_sha",
    "cloud_provider": "cloud_provider",
    "cloud_name": "cloud_name",
    "service_name": "service_name",
    # CBOM
    "asset_name": "asset_name",
    "asset_type": "asset_type",
    "primitive": "primitive",
    "algorithm_context": "algorithm_context",
    "target_algorithm": "target_algorithm",
    # BIR
    "component": "component",
    "version": "version",
    "purl": "purl",
    "category": "category",
    "in_dockerfile": "in_dockerfile",
    "line_number": "line_number",
    "docker_instruction": "docker_instruction",
    "vulnerabilities": "vulnerabilities",
    "artifact_tag": "artifact_tag",
    "artifact_name": "artifact_name",
    # HBOM — scan config, for UI navigation back to the HBOM scan.
    "config_id": "config_id",
    "config_name": "config_name",
}


def _detail_fields(details: dict) -> dict:
    """Return the allowed fields this remediation type stored in vulnerability_details.

    Only keys listed in ``_DETAIL_FIELDS`` are returned, under their UI name.
    Keys the remediation stored are returned even when null; keys it did not
    store are left out.
    """
    return {
        name: details[key]
        for key, name in _DETAIL_FIELDS.items()
        if key in details
    }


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
                "team_id": remediation.team_id,
                "integrator_account_id": remediation.integrator_account_id,
                "start_time": remediation.created_at,
                "pr_link": remediation.pr_link,
                "agent_name": remediation.agent_name,
                "provider": remediation.provider,
            }
            entry.update(_detail_fields(details))
            history.append(entry)
    except Exception as exc:
        logger.error("Failed to fetch remediation history: %s", exc, exc_info=True)
        raise HTTPException(status_code=500, detail=str(exc))
    finally:
        db.close()

    return history

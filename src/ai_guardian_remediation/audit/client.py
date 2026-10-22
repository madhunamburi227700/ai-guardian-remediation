"""
Audit event integration for ai-guardian-remediation via ssd-audit-sdk.
"""

import logging
from typing import Optional
from ssd_audit import AuditClient, new_event_type
from ai_guardian_remediation.config import settings
import uuid
from ai_guardian_remediation.telemetry.metrics import record_remediation_event

logger = logging.getLogger(__name__)

# ---- activity type ----
REMEDIATION_ACTIVITY_TYPE = "remediation_activity"

# ---- events ----
REMEDIATION_REQUESTED_EVENT = "remediation_requested"
REMEDIATION_STARTED_EVENT = "remediation_started"
REMEDIATION_COMPLETED_EVENT = "remediation_completed"
REMEDIATION_FAILED_EVENT = "remediation_failed"
PR_RAISED_EVENT = "pr_created"
PR_RAISED_FAILED_EVENT = "pr_creation_failed"

# ---- statuses ----
EVENT_TRIGGERED = "triggered"
EVENT_STARTED = "started"
EVENT_SUCCESS = "success"
EVENT_ERROR = "error"

_audit_client: Optional[AuditClient] = None
_remediation_accessor = None


def init_audit_client() -> None:
    global _audit_client, _remediation_accessor

    try:
        _audit_client = AuditClient("ai-guardian-remediation")

        remediation_activity_events = (
            new_event_type(REMEDIATION_ACTIVITY_TYPE)
            # Define the events for the remediation activity type
            .with_events(
                REMEDIATION_REQUESTED_EVENT,
                REMEDIATION_STARTED_EVENT,
                REMEDIATION_COMPLETED_EVENT,
                REMEDIATION_FAILED_EVENT,
                PR_RAISED_EVENT,
                PR_RAISED_FAILED_EVENT,
            )
            .with_statuses(EVENT_TRIGGERED, EVENT_STARTED, EVENT_SUCCESS, EVENT_ERROR)
            .build()
        )

        _audit_client.register_event_type(remediation_activity_events)

        _remediation_accessor = _audit_client.get_event_type_accessor(
            REMEDIATION_ACTIVITY_TYPE
        )
        if _remediation_accessor is None:
            raise RuntimeError(
                "failed to get remediation_activity accessor after registration"
            )

        logger.info("Audit client initialized for service: ai-guardian-remediation")

    except Exception as exc:
        logger.error("failed to initialize audit client: %s", exc)
        _audit_client = None
        _remediation_accessor = None


def close_audit_client() -> None:
    global _audit_client
    if _audit_client is not None:
        try:
            _audit_client.close()
        except Exception:
            logger.exception("error closing audit client")
        _audit_client = None


def emit_event(
    event_name: str,
    status: str,
    message: str,
    track_id: str,
    team_id: Optional[str] = None,
    username: Optional[str] = None,
    details: Optional[dict] = None,
) -> None:
    """Best-effort emit. Never raises — a failed audit call must not break remediation."""
    if _remediation_accessor is None:
        return

    if not track_id:
        track_id = str(uuid.uuid4())
        logger.warning(
            "audit event %s called with empty track_id — generated fallback %s",
            event_name, track_id,
        )

    if not team_id:
        logger.warning(
            "skipping audit event %s: no team_id available", event_name
        )
        return

    agent_type = (details or {}).get("agent_category", "unknown")
    record_remediation_event(event_name, agent_type)

    try:
        builder = (
            _remediation_accessor.create_event(event_name)
            .with_track_id(track_id)
            .with_status(status)
            .with_message(message)
            .with_team_id(team_id)
        )
        if username:
            builder = builder.with_user_username(username)
        if details:
            for k, v in details.items():
                builder = builder.with_detail(k, v)
        builder.emit()
        logger.info("Audit event '%s' emitted (track_id=%s)", event_name, track_id)
    except Exception as exc:
        logger.warning("failed to emit audit event %s: %s", event_name, exc)
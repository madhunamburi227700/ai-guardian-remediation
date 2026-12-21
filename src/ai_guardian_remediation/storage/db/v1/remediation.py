from datetime import datetime, timezone
from typing import Optional
from sqlalchemy.orm import Session
import uuid
import logging
import enum

from sqlalchemy import Boolean, Column, String, Text, DateTime, Enum, text, Integer, ForeignKey, Index

from ai_guardian_remediation.config import settings
import time

from ai_guardian_remediation.storage.db.db import Base, ensure_table_schema, log_db_call
from ai_guardian_remediation.storage.db.v1.vulnerabilities import Vulnerabilities
from sqlalchemy.sql import func
from sqlalchemy.dialects.postgresql import ARRAY

logger = logging.getLogger(__name__)


class Status(enum.Enum):
    STARTED = "STARTED"
    FIX_PENDING = "FIX_PENDING"
    FIX_GENERATED = "FIX_GENERATED"
    PR_RAISED = "PR_RAISED"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class Remediation(Base):
    __tablename__ = "remediations"

    id = Column(String, primary_key=True)
    vulnerability_id = Column(
        String, ForeignKey("vulnerabilities.id"), nullable=False, index=True
    )
    status = Column(Enum(Status), nullable=False)
    fix_commit_sha = Column(String)
    fix_branch = Column(String)
    pr_link = Column(String)
    prompt_id = Column(String)
    session_id = Column(String, index=True)
    conversation = Column(ARRAY(Text), default=[])
    created_at = Column(DateTime(timezone=True), default=func.now())
    updated_at = Column(
        DateTime(timezone=True), default=func.now(), onupdate=func.now()
    )
    completed_at = Column(DateTime(timezone=True))
    is_active = Column(Boolean, nullable=False, server_default=text("true"))
    team_id = Column(String)
    user_liked = Column(Boolean)
    user_feedback = Column(Text)
    agent_name = Column(Text)
    tokens_used = Column(Integer, default=0)
    context_type = Column(String)
    started_by = Column(String)
    integrator_account_id = Column(String)
    provider = Column(String)

    # Backs the history query's `team_id IN (...) ORDER BY updated_at DESC, id DESC`
    # (see api/history.py) so it can filter and return rows already sorted
    # instead of a sequential scan followed by an explicit sort.
    __table_args__ = (
        Index(
            "ix_remediations_team_id_updated_at",
            team_id,
            updated_at.desc(),
            id.desc(),
        ),
    )


class SQLRemediation:
    def __init__(self, db_session: Session = None):
        self.session = db_session

    def create_remediation(
        self,
        id: str,
        vulnerability_id: str,
        team_id: str,
        context_type: str = None,
        started_by: str = None,
        integrator_account_id: str = None,
        agent_name: str = None,
    ) -> str:
        remediation = Remediation(
            id=id or str(uuid.uuid4()),
            vulnerability_id=vulnerability_id,
            team_id=team_id,
            context_type=context_type,
            started_by=started_by,
            integrator_account_id=integrator_account_id,
            agent_name=agent_name,
            status=Status.STARTED,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
            is_active=True,
            provider=settings.REMEDIATION_AGENT,
        )
        started = time.monotonic()
        try:
            self.session.add(remediation)
            self.session.commit()
            log_db_call("create_remediation", started)
            return remediation.id
        except Exception as e:
            self.session.rollback()
            log_db_call("create_remediation", started, e)
            return None

    def update_remediation(
        self, remediation_id: str, update_data: dict
    ) -> Optional[Remediation]:
        started = time.monotonic()
        try:
            remediation = self.session.query(Remediation).get(remediation_id)
            if not remediation:
                logger.warning("Remediation %s not found for update", remediation_id)
                return None

            for key, value in update_data.items():
                if key == "conversation":
                    if value is None:  # If value is None, clear the array
                        setattr(remediation, key, [])
                    elif isinstance(
                        value, list
                    ):  # if the value is a list (append multiple items)
                        setattr(
                            remediation,
                            key,
                            func.array_cat(getattr(remediation, key), value),
                        )
                    else:  # if the value is a single item (append one item)
                        setattr(
                            remediation,
                            key,
                            func.array_append(getattr(remediation, key), value),
                        )
                elif key == "tokens_used":
                    if hasattr(remediation, key):
                        setattr(remediation, key, (getattr(remediation, key) or 0) + (value or 0))
                else:
                    if hasattr(remediation, key):
                        setattr(remediation, key, value)

            self.session.commit()
            log_db_call("update_remediation", started)
            return remediation
        except Exception as e:
            self.session.rollback()
            log_db_call("update_remediation", started, e)
            return None

    def get_remediation_by_id(self, remediation_id: str) -> Optional[dict]:
        try:
            remediation = self.session.query(Remediation).get(remediation_id)
            if not remediation:
                return None

            return {
                "id": remediation.id,
                "vulnerability_id": remediation.vulnerability_id,
                "status": remediation.status,
                "fix_commit_sha": remediation.fix_commit_sha,
                "fix_branch": remediation.fix_branch,
                "pr_link": remediation.pr_link,
                "prompt_id": remediation.prompt_id,
                "session_id": remediation.session_id,
                "conversation": remediation.conversation,
                "created_at": remediation.created_at,
                "updated_at": remediation.updated_at,
                "completed_at": remediation.completed_at,
                "is_active": remediation.is_active,
                "team_id": remediation.team_id,
                "agent_name": remediation.agent_name,
                "context_type": remediation.context_type,
                "started_by": remediation.started_by,
                "integrator_account_id": remediation.integrator_account_id,
                "provider": remediation.provider,
            }
        except Exception as e:
            logger.error(f"Failed to get remediation: {str(e)}")
            return None

    def get_remediation_by_session_id(self, session_id: str) -> Optional[dict]:
        """Look up the most recently updated remediation for a Claude Code session."""
        try:
            remediation = (
                self.session.query(Remediation)
                .filter(Remediation.session_id == session_id)
                .order_by(Remediation.updated_at.desc())
                .first()
            )
            if not remediation:
                return None
            return self.get_remediation_by_id(remediation.id)
        except Exception as e:
            logger.error(f"Failed to get remediation by session: {str(e)}")
            return None

    def get_remediations_by_vulnerability_id(
        self, vulnerability_id: str, team_id: Optional[str] = None
    ) -> list[dict]:
        """Look up remediations by the finding id.

        ``remediations.vulnerability_id`` is the surrogate ``vulnerabilities.id``,
        so this resolves the finding id through the ``vulnerabilities`` table.
        When ``team_id`` is given, only that team's remediations are returned.
        """
        try:
            query = (
                self.session.query(Remediation)
                .join(
                    Vulnerabilities,
                    Vulnerabilities.id == Remediation.vulnerability_id,
                )
                .filter(Vulnerabilities.vulnerability_id == vulnerability_id)
            )
            if team_id:
                query = query.filter(Remediation.team_id == team_id)
            remediations = query.order_by(Remediation.created_at.desc()).all()
            if not remediations:
                return []

            return [
                {
                    "id": r.id,
                    "vulnerability_id": r.vulnerability_id,
                    "status": r.status,
                    "fix_commit_sha": r.fix_commit_sha,
                    "fix_branch": r.fix_branch,
                    "pr_link": r.pr_link,
                    "prompt_id": r.prompt_id,
                    "session_id": r.session_id,
                    "conversation": r.conversation,
                    "created_at": r.created_at,
                    "updated_at": r.updated_at,
                    "completed_at": r.completed_at,
                    "is_active": r.is_active,
                    "team_id": r.team_id,
                    "agent_name": r.agent_name,
                    "context_type": r.context_type,
                    "started_by": r.started_by,
                    "integrator_account_id": r.integrator_account_id,
                    "provider": r.provider,
                }
                for r in remediations
            ]
        except Exception as e:
            logger.error(f"Failed to get remediations: {str(e)}")
            return []

    def update_feedback(
        self, remediation_id: str, user_liked: bool, user_feedback: Optional[str]
    ) -> None:
        """Save feedback for a remediation.

        Despite the name, callers pass the Claude session id (the id they
        were given for the fix conversation), not ``remediations.id`` — so
        the lookup filters on ``session_id``.
        """
        started = time.monotonic()
        try:
            remediation = (
                self.session.query(Remediation)
                .filter_by(session_id=remediation_id)
                .first()
            )
            if not remediation:
                raise Exception(f"Could not find remediation with session ID in database: {remediation_id}")

            remediation.user_liked = user_liked
            remediation.user_feedback = user_feedback
            self.session.commit()
            log_db_call("update_feedback", started)
        except Exception as e:
            self.session.rollback()
            log_db_call("update_feedback", started, e)
            raise


def ensure_remediation_schema(engine) -> None:
    """Create the remediations table and backfill any missing columns. Idempotent.

    Additive columns added after the table first shipped (``context_type``,
    ``started_by``, ``tokens_used``, ``agent_name``, ``prompt_id``,
    ``session_id``, ``provider`` …) are all nullable, so they apply cleanly to
    a table that already has rows.
    """
    ensure_table_schema(engine, Remediation.__table__)

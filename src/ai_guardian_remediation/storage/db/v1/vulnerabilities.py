from typing import Optional
from sqlalchemy.orm import Session
import logging
import time
import uuid

from sqlalchemy import Column, String, Text, DateTime, ForeignKey, JSON, inspect, text
from sqlalchemy.dialects.postgresql import ENUM as PG_ENUM

from ai_guardian_remediation.storage.db.db import Base, ensure_table_schema, log_db_call
from ai_guardian_remediation.storage.db.v1.scans import Scans  # noqa: F401  (FK target)
from sqlalchemy.sql import func

logger = logging.getLogger(__name__)


class Vulnerabilities(Base):
    __tablename__ = "vulnerabilities"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    vulnerability_id = Column(String, nullable=False, index=True)
    scan_id = Column(String, ForeignKey("scans.scan_id"))
    rule_name = Column(String)
    rule_message = Column(Text)
    created_at = Column(DateTime(timezone=True), default=func.now())
    severity = Column(String)
    vulnerability_details = Column(JSON)
    vulnerability_description = Column(Text)
    type = Column(String)


class SQLVulnerabilities:
    def __init__(self, db_session: Session = None):
        self.session = db_session

    def create_vulnerability(
        self,
        vulnerability_id: str,
        scan_id: Optional[str] = None,
        rule_name: Optional[str] = None,
        rule_message: Optional[str] = None,
        severity: Optional[str] = None,
        vulnerability_details: Optional[dict] = None,
        vulnerability_description: Optional[str] = None,
        type: Optional[str] = None,
    ) -> Optional[str]:
        if not vulnerability_id:
            logger.error("Vulnerability ID is not defined, skipping vulnerabilities DB op.")
            return None

        row_id = str(uuid.uuid4())
        vulnerability = Vulnerabilities(
            id=row_id,
            vulnerability_id=vulnerability_id,
            scan_id=scan_id,
            rule_name=rule_name,
            rule_message=rule_message,
            severity=severity,
            vulnerability_details=vulnerability_details,
            vulnerability_description=vulnerability_description,
            type=type,
        )
        started = time.monotonic()
        try:
            self.session.add(vulnerability)
            self.session.commit()
            log_db_call("create_vulnerability", started)
            return row_id
        except Exception as e:
            self.session.rollback()
            log_db_call("create_vulnerability", started, e)
            return None

    def get_latest_id(self, vulnerability_id: str) -> Optional[str]:
        """Surrogate ``id`` of the most recently created row for a finding id.

        ``vulnerability_id`` (the finding id from the request) is not unique, so
        callers that need the ``vulnerabilities`` primary key — e.g. to set the
        ``remediations.vulnerability_id`` foreign key — resolve it through here.
        """
        if not vulnerability_id:
            return None
        try:
            row = (
                self.session.query(Vulnerabilities)
                .filter(Vulnerabilities.vulnerability_id == vulnerability_id)
                .order_by(Vulnerabilities.created_at.desc())
                .first()
            )
            return row.id if row else None
        except Exception as e:
            logger.error(f"Failed to look up vulnerability {vulnerability_id}: {str(e)}")
            return None


def _migrate_severity_to_string(engine, inspector) -> None:
    """Convert a legacy Postgres ENUM ``severity`` column to plain ``VARCHAR``.

    ``ensure_table_schema`` is additive-only and never retypes an existing
    column, so a table created back when ``severity`` was a Python enum keeps
    its native Postgres enum type until this runs. No-op once the column is
    already a string (and on non-Postgres engines, e.g. sqlite in tests).
    """
    try:
        columns = {c["name"]: c for c in inspector.get_columns("vulnerabilities")}
        severity_col = columns.get("severity")
        if severity_col is None or not isinstance(severity_col["type"], PG_ENUM):
            return

        enum_type_name = severity_col["type"].name
        with engine.begin() as conn:
            conn.execute(
                text(
                    "ALTER TABLE vulnerabilities "
                    "ALTER COLUMN severity TYPE VARCHAR USING severity::text"
                )
            )
        if enum_type_name:
            with engine.begin() as conn:
                conn.execute(text(f"DROP TYPE IF EXISTS {enum_type_name}"))
        logger.info("Migrated vulnerabilities.severity column from enum to string")
    except Exception as exc:
        logger.error("Failed to migrate severity column to string: %s", exc)


def ensure_vulnerabilities_schema(engine) -> None:
    """Create the vulnerabilities table if missing, migrate a pre-existing table
    from the old schema (the finding id was the ``id`` primary key) to the
    current one (surrogate ``id`` PK + non-unique ``vulnerability_id``),
    convert a legacy enum ``severity`` column to a string, and backfill any
    other missing columns. Idempotent.
    """
    try:
        Vulnerabilities.__table__.create(bind=engine, checkfirst=True)

        inspector = inspect(engine)
        columns = {c["name"] for c in inspector.get_columns("vulnerabilities")}
        if "vulnerability_id" in columns:
            _migrate_severity_to_string(engine, inspector)
            ensure_table_schema(engine, Vulnerabilities.__table__)
            return  # already on the new schema

        with engine.begin() as conn:
            # Drop the FK that pins remediations.vulnerability_id to
            # vulnerabilities.id so the primary key can be replaced.
            if inspector.has_table("remediations"):
                conn.execute(
                    text(
                        "ALTER TABLE remediations "
                        "DROP CONSTRAINT IF EXISTS remediations_vulnerability_id_fkey"
                    )
                )

            # Old id (the finding id) becomes vulnerability_id; a fresh surrogate
            # id is generated for every existing row.
            conn.execute(
                text("ALTER TABLE vulnerabilities RENAME COLUMN id TO vulnerability_id")
            )
            conn.execute(
                text(
                    "ALTER TABLE vulnerabilities "
                    "DROP CONSTRAINT IF EXISTS vulnerabilities_pkey"
                )
            )
            conn.execute(text("ALTER TABLE vulnerabilities ADD COLUMN id VARCHAR"))
            conn.execute(
                text(
                    "UPDATE vulnerabilities SET id = "
                    "md5(random()::text || clock_timestamp()::text) WHERE id IS NULL"
                )
            )
            conn.execute(text("ALTER TABLE vulnerabilities ADD PRIMARY KEY (id)"))
            conn.execute(
                text(
                    "ALTER TABLE vulnerabilities "
                    "ALTER COLUMN vulnerability_id SET NOT NULL"
                )
            )
            conn.execute(
                text(
                    "CREATE INDEX IF NOT EXISTS ix_vulnerabilities_vulnerability_id "
                    "ON vulnerabilities (vulnerability_id)"
                )
            )

            if inspector.has_table("remediations"):
                # remediations.vulnerability_id held the finding id; repoint it at
                # the new surrogate primary key (old schema was 1 row per finding
                # id, so the mapping is unambiguous) and restore the FK.
                conn.execute(
                    text(
                        "UPDATE remediations r SET vulnerability_id = v.id "
                        "FROM vulnerabilities v "
                        "WHERE v.vulnerability_id = r.vulnerability_id"
                    )
                )
                conn.execute(
                    text(
                        "ALTER TABLE remediations "
                        "ADD CONSTRAINT remediations_vulnerability_id_fkey "
                        "FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities (id)"
                    )
                )
        logger.info("Migrated vulnerabilities table to surrogate-id schema")
        _migrate_severity_to_string(engine, inspect(engine))
        ensure_table_schema(engine, Vulnerabilities.__table__)
    except Exception as exc:
        logger.error("Failed to ensure vulnerabilities schema: %s", exc)

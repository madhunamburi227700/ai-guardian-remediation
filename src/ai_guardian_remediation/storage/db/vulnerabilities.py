from typing import Optional
from sqlalchemy.orm import Session
import logging
import enum

from sqlalchemy import Column, String, Text, DateTime, Enum, ForeignKey, JSON

from ai_guardian_remediation.storage.db.db import Base
from ai_guardian_remediation.storage.db.scans import Scans  # noqa: F401  (FK target)
from sqlalchemy.sql import func


class Severity(enum.Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Vulnerabilities(Base):
    __tablename__ = "vulnerabilities"

    id = Column(String, primary_key=True)
    scan_id = Column(String, ForeignKey("scans.scan_id"))
    rule_name = Column(String)
    rule_message = Column(Text)
    created_at = Column(DateTime(timezone=True), default=func.now())
    severity = Column(Enum(Severity))
    vulnerability_details = Column(JSON)
    vulnerability_description = Column(Text)
    type = Column(String)


class SQLVulnerabilities:
    def __init__(self, db_session: Session = None):
        self.session = db_session

    def create_vulnerability(
        self,
        id: str,
        scan_id: Optional[str] = None,
        rule_name: Optional[str] = None,
        rule_message: Optional[str] = None,
        severity: Optional[Severity] = None,
        vulnerability_details: Optional[dict] = None,
        vulnerability_description: Optional[str] = None,
        type: Optional[str] = None,
    ) -> Optional[str]:
        if not id:
            logging.error("Vulnerability ID is not defined, skipping vulnerabilities DB op.")
            return None

        if self.session.query(Vulnerabilities).get(id):
            logging.info(f"Vulnerability {id} already exists, skipping insert.")
            return id

        vulnerability = Vulnerabilities(
            id=id,
            scan_id=scan_id,
            rule_name=rule_name,
            rule_message=rule_message,
            severity=severity,
            vulnerability_details=vulnerability_details,
            vulnerability_description=vulnerability_description,
            type=type,
        )
        try:
            self.session.add(vulnerability)
            self.session.commit()
            return id
        except Exception as e:
            self.session.rollback()
            logging.error(f"Failed to save vulnerability: {str(e)}")
            return None


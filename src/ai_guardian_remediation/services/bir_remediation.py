from typing import Optional, List

from ai_guardian_remediation.common.db_manager import (
    DatabaseManager,
    NoOpDatabaseManager,
)
from ai_guardian_remediation.common.event_streamer import EventStreamer
from ai_guardian_remediation.config import settings

from ai_guardian_remediation.core.agents.bir_remediation.factory import get_bir_agent

import logging

from ai_guardian_remediation.storage.db.db import Session
from ai_guardian_remediation.storage.db.remediation import Status

logger = logging.getLogger(__name__)


class BIRRemediationService:
    def __init__(
        self,
        dockerfile: str,
        component: str,
        version: str,
        purl: str,
        category: str,
        in_dockerfile: bool,
        vulnerabilities: List[dict],
        vulnerability_id: str,
        docker_instruction: Optional[str] = None,
        line_number: Optional[int] = None,
        remediation_id: str = None,
        hub_id: str = None,
        user_email: Optional[str] = None,
    ):
        self.dockerfile = dockerfile
        self.vulnerability = {
            "component": component,
            "version": version,
            "purl": purl,
            "category": category,
            "in_dockerfile": str(in_dockerfile),
            "line_number": line_number,
            "docker_instruction": docker_instruction,
            "vulnerabilities": vulnerabilities
        }
        self.vulnerability_id = vulnerability_id
        self.remediation_id = remediation_id
        self.hub_id = hub_id

        self.db_manager = (
            DatabaseManager(Session()) if settings.DB_ENABLED else NoOpDatabaseManager()
        )

        self.agent = get_bir_agent(
            provider=settings.REMEDIATION_AGENT,
        )

    async def generate_fix(
        self, session_id: str = None, message_type: str = None, user_message=None
    ):
        streamer = EventStreamer()
        try:
            if user_message and message_type == "followup":
                streamer.emit("user", user_message)

            async for data in self.agent.solutionize(
                session_id, self.dockerfile, self.vulnerability, message_type, user_message
            ):
                if data.get("type") == "system":
                    self.vulnerability_id = data["data"]["session_id"]
                if message_type == "start_generate":
                    await self.db_manager.save_remediation(
                        self.remediation_id,
                        self.vulnerability_id,
                        self.hub_id,
                        Status.STARTED,
                        {"pr_link": "", "fix_branch": "", "conversation": None, "agent": "BIR"},
                    )

                yield streamer.emit(raw_data=data)

        except Exception as e:
            logging.error(f"Error in streaming: {str(e)}")
            yield streamer.emit("error", str(e))

        finally:
            logging.info("Sending completion marker")
            yield streamer.emit("done")
            await self.db_manager.save_remediation(
                self.remediation_id,
                self.vulnerability_id,
                self.hub_id,
                None,
                {"conversation": streamer.all(), "agent": "BIR"},
            )

    
from ai_guardian_remediation.core.agents.bir_remediation.base import BIRRemediationAgent

import asyncio
import json
import logging
import time
from collections import Counter
from typing import Any, Optional

from claude_agent_sdk import (
    ClaudeSDKClient,
    ClaudeAgentOptions,
    AssistantMessage,
    SystemMessage,
    ResultMessage,
    TextBlock,
    ThinkingBlock
)

from ai_guardian_remediation.core.agents.bir_remediation.claude_code.prompts import (
    AGENT_SYSTEM_PROMPT,
    REMEDIATION_PROMPT,
    WITHOUT_DOCKERFILE_PROMPT,
    WITHOUT_DOCKERFILE_SYSTEM_PROMPT,
)
from ai_guardian_remediation.common.image_registry.image_history import (
    ImageReadError,
    RegistryAuthRequired,
    check_open_source,
    read_image_history,
)
from ai_guardian_remediation.config import settings
from ai_guardian_remediation.common.claude_sdk import wait_for_cli_exit
from langsmith.integrations.claude_agent_sdk import configure_claude_agent_sdk
from langfuse import get_client

logger = logging.getLogger(__name__)

 
langfuse = get_client()
 
# Verify connection
if langfuse.auth_check():
    logger.info("Langfuse client is authenticated and ready!")
else:
    logger.error("Authentication failed. Please check your credentials and host.")


configure_claude_agent_sdk()

class ClaudeCode(BIRRemediationAgent):
    
    def _build_prompt(self, dockerfile, vulnerability) -> str:
        return REMEDIATION_PROMPT.format(
            dockerfile=dockerfile,
            vulnerability=vulnerability,
        )

    async def solutionize(
        self,
        session: str = None,
        dockerfile: str = None,
        vulnerability: Any = None,
        message_type: str = None,
        input_message: str = None,
    ):
        message = input_message
        if message_type == "start_generate":
            message = self._build_prompt(dockerfile, vulnerability)

        async with ClaudeSDKClient(
            options=ClaudeAgentOptions(
                system_prompt=AGENT_SYSTEM_PROMPT,
                tools={"type": "preset", "preset": "claude_code"},
                allowed_tools=["WebFetch", "WebSearch"],
                disallowed_tools=["Read", "Write", "Bash"],
                permission_mode="acceptEdits",
                resume=session,
                thinking={"type": "disabled"},
                setting_sources=["user"],
                model=settings.CLAUDE_CODE_MODEL,
            )
        ) as client:
            logger.debug("Sending prompt to agent: %s", message, extra={"event": "agent_prompt", "agent": "BIR"})
            await client.query(message)
            async for data in self._receive_response(client=client):
                yield data
            await wait_for_cli_exit(client)

    async def _receive_response(self, client: ClaudeSDKClient):
        message_count = 0
        yield {"type": "content", "content": "Analyzing the request"}
        
        async for message in client.receive_response():
            logger.debug("Received message: %s", message, extra={"event": "agent_message"})
            message_count += 1

            if isinstance(message, AssistantMessage):
                for block in message.content:
                    if isinstance(block, TextBlock):
                        data = {"type": "content", "content": block.text}
                        yield data
                    if isinstance(block, ThinkingBlock):
                        yield {"type": "content", "subtype": "thinking", "content": block.thinking}


            elif isinstance(message, SystemMessage):
                data = {
                    "type": "system",
                    "subtype": message.subtype,
                    "data": message.data,
                }
                yield data

            elif isinstance(message, ResultMessage):
                usage = message.usage or {}
                total_tokens = (
                    usage.get("input_tokens", 0)
                    + usage.get("output_tokens", 0)
                    + usage.get("cache_creation_input_tokens", 0)
                    + usage.get("cache_read_input_tokens", 0)
                )
                data = {
                    "type": "result",
                    "cost_usd": message.total_cost_usd,
                    "duration_ms": message.duration_ms,
                    "num_turns": message.num_turns,
                    "session_id": message.session_id,
                    "is_error": message.is_error,
                    "total_tokens": total_tokens,
                }
                logger.info(
                    "agent_result",
                    extra={
                        "outcome": "failure" if message.is_error else "success",
                        "duration_ms": message.duration_ms,
                        "num_turns": message.num_turns,
                        "total_tokens": total_tokens,
                        "cost_usd": message.total_cost_usd,
                        "claude_session_id": message.session_id,
                    },
                )
                yield data

        logger.info(
            "agent_stream_completed", extra={"num_messages": message_count}
        )


# Reading an image makes a few registry calls, each with its own timeout; this bounds all of them.
READ_IMAGE_TIMEOUT_SECONDS = 100

# What the agent gets about the vulnerable component. Dockerfile fields are not part of this flow.
VULNERABILITY_FIELDS = ("component", "version", "purl", "vulnerabilities")


class ClaudeCodeWithoutDockerfile(ClaudeCode):
    def __init__(
        self,
        image: dict,
        registry_auth: Optional[dict] = None,
        sbom_details: Optional[dict] = None,
    ):
        """image: {"name", "tag", "sha"}. registry_auth: {"username", "password"} or None (anonymous).

        The credential stays in this object and is passed only to the registry client. It is never
        put in a prompt or a log.
        """
        self.image = image
        self.registry_auth = registry_auth or {}
        self.sbom_details = sbom_details

    async def _read_image(self) -> dict:
        started = time.monotonic()
        # Only whether a login was sent is logged, never the login.
        log = {
            "event": "image_history_read",
            "provider": "registry",
            "image": self.image["name"],
            "auth_used": bool(self.registry_auth),
        }
        logger.info("Reading image history", extra={**log, "outcome": "started"})
        try:
            info = await asyncio.wait_for(
                asyncio.to_thread(
                    read_image_history,
                    self.image["name"],
                    self.image.get("tag"),
                    self.image.get("sha"),
                    self.registry_auth.get("username"),
                    self.registry_auth.get("password"),
                ),
                timeout=READ_IMAGE_TIMEOUT_SECONDS,
            )
        except asyncio.TimeoutError:
            logger.warning(
                "Image history read timed out",
                extra={**log, "outcome": "failure", "reason": "timeout",
                       "duration_ms": int((time.monotonic() - started) * 1000)},
            )
            raise ImageReadError("The registry did not answer in time.") from None
        except ImageReadError as e:
            reason = str(e)
            if isinstance(e, RegistryAuthRequired):
                reason = "auth_rejected" if log["auth_used"] else "auth_required"
            logger.warning(
                "Image history could not be read",
                extra={**log, "outcome": "failure", "reason": reason,
                       "duration_ms": int((time.monotonic() - started) * 1000)},
            )
            raise
        logger.info(
            "Image history read",
            extra={**log, "outcome": "success", "history_entries": len(info["history"]),
                   "env_vars": len(info["env"]),
                   "duration_ms": int((time.monotonic() - started) * 1000)},
        )
        return info

    @staticmethod
    def _vulnerability_input(vulnerability: dict) -> dict:
        """The component, its vulnerabilities, and their counts. The counts are made here, so the agent never counts."""
        data = {k: vulnerability.get(k) for k in VULNERABILITY_FIELDS}
        found = data["vulnerabilities"] or []
        by_severity = Counter((v.get("severity") or "unknown").lower() for v in found)
        data["vulnerability_counts"] = {"total": len(found), **dict(sorted(by_severity.items()))}
        return data

    async def build_prompt(self, vulnerability: dict) -> str:
        image_history = await self._read_image()
        open_source = check_open_source(self.image["name"])
        # A missing list (data/<registry>.txt) is a warning: every image of that registry is then "unknown_registry".
        logger.log(
            logging.INFO if open_source["list_available"] else logging.WARNING,
            "Open-source check done" if open_source["list_available"] else "Open-source list not found",
            extra={
                "event": "open_source_check",
                "outcome": "success",
                "image": self.image["name"],
                "registry": open_source["registry"],
                "result": open_source["result"],
                "account": open_source["account"],
                "list_available": open_source["list_available"],
                "in_open_source_list": open_source["in_open_source_list"],
            },
        )
        return WITHOUT_DOCKERFILE_PROMPT.format(
            open_source_check=json.dumps(open_source, indent=2),
            image=json.dumps(image_history, indent=2),
            vulnerability=json.dumps(self._vulnerability_input(vulnerability), indent=2),
            sbom_details=json.dumps(self.sbom_details, indent=2) if self.sbom_details else "not provided",
        )

    async def solutionize(
        self,
        session: str = None,
        vulnerability: Any = None,
        message_type: str = None,
        input_message: str = None,
    ):
        message = input_message
        if message_type == "start_generate":
            # An unreadable image raises ImageReadError (its message is safe to show). The service
            # turns it into an error event and marks the remediation failed.
            message = await self.build_prompt(vulnerability)

        async with ClaudeSDKClient(
            options=ClaudeAgentOptions(
                system_prompt=WITHOUT_DOCKERFILE_SYSTEM_PROMPT,
                # Only these two tools exist for the agent: the prompt holds text from the scanned image.
                tools=["WebFetch", "WebSearch"],
                allowed_tools=["WebFetch", "WebSearch"],
                resume=session,
                thinking={"type": "disabled"},
                setting_sources=["user"],
                model=settings.CLAUDE_CODE_MODEL,
            )
        ) as client:
            logger.debug("Sending prompt to agent", extra={"event": "agent_prompt", "agent": "BIR"})
            await client.query(message)
            async for data in self._receive_response(client=client):
                yield data
            await wait_for_cli_exit(client)

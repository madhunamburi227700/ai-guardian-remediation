from ai_guardian_remediation.core.agents.cve_remediation.base import CVERemediationAgent

import logging

from pathlib import Path
from claude_agent_sdk import (
    ClaudeSDKClient,
    ClaudeAgentOptions,
    AssistantMessage,
    SystemMessage,
    ResultMessage,
    TextBlock,
    ThinkingBlock
)

from ai_guardian_remediation.core.agents.cve_remediation.claude_code.prompts import (
    SOLUTIONIZE_PACKAGE_PROMPT
)
from ai_guardian_remediation.config import settings
from ai_guardian_remediation.common.claude_sdk import wait_for_cli_exit
from langsmith.integrations.claude_agent_sdk import configure_claude_agent_sdk
from langfuse import get_client

logger = logging.getLogger(__name__)
 
langfuse = get_client()
 
# Verify connection
if settings.TRACE_TO_LANGFUSE:
    if langfuse.auth_check():
        logger.info("Langfuse client is authenticated and ready!")
        configure_claude_agent_sdk()
    else:
        logger.error("Authentication failed. Please check your credentials and host.")


# Implement the methods here
class ClaudeCode(CVERemediationAgent):
    def __init__(
        self,
        clone_path: str,
        repo_url: str,
        branch: str,
        scm_secret: str,
    ):
        self.clone_path = clone_path
        self.repo_url = repo_url
        self.branch = branch
        self.scm_secret = scm_secret  # Only Github for now

    @staticmethod
    def _init_query_solutionize(cve_id: str, package: str):
        return f"The vulnerability is {cve_id} that affects package {package}"

    async def solutionize(
        self,
        session: str = None,
        cve_id: str = None,
        package: str = None,
        message_type: str = None,
        input_message: str = None,
    ):
        message = input_message
        if message_type == "followup" and not session:
            logger.warning(
                "CVE followup received without a session_id; starting a new "
                "Claude session with no prior context (message: %r)",
                input_message,
            )
        if message_type == "start_generate":
            message = self._init_query_solutionize(cve_id, package)
        async with ClaudeSDKClient(
            options=ClaudeAgentOptions(
                system_prompt=SOLUTIONIZE_PACKAGE_PROMPT,
                tools={"type": "preset", "preset": "claude_code"},
                cwd=Path(self.clone_path),
                disallowed_tools=["Write"],
                allowed_tools=["Read",  "Bash", "WebSearch", "WebFetch"],
                permission_mode="acceptEdits",  # auto-accept file edits
                resume=session,
                thinking={"type": "disabled"},
                setting_sources=["user"],
                model=settings.CLAUDE_CODE_MODEL,
            )
        ) as client:
            logger.debug("Sending prompt to agent: %s", message, extra={"event": "agent_prompt", "agent": "CVE"})
            await client.query(message)
            async for data in self._receive_response(client=client):
                yield data
            await wait_for_cli_exit(client)

    async def _receive_response(self, client: ClaudeSDKClient):
        message_count = 0
        async for message in client.receive_response():
            logger.debug("Received message: %s", message, extra={"event": "agent_message"})
            message_count += 1

            if isinstance(message, AssistantMessage):
                for block in message.content:
                    if isinstance(block, TextBlock):
                        data = {"type": "content", "content": block.text}
                        yield data

                    #TODO:  we can keep this for now and checking the thinking blocks and the token usage later 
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

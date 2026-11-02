from ai_guardian_remediation.core.agents.bir_remediation.base import BIRRemediationAgent

import logging
from typing import Any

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
    REMEDIATION_PROMPT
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

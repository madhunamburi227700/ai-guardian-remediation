import os
import re
import logging
from pathlib import Path
from claude_agent_sdk import (
    ClaudeSDKClient,
    ClaudeAgentOptions,
    AssistantMessage,
    SystemMessage,
    ResultMessage,
    TextBlock,
    ThinkingBlock,
)

from ai_guardian_remediation.config import settings
from ai_guardian_remediation.common.claude_sdk import wait_for_cli_exit
from ai_guardian_remediation.core.agents.cbom_remediation.base import (
    CBOMRemediationAgent,
)
from ai_guardian_remediation.core.agents.cbom_remediation.claude_code.prompts import (
    AGENT_SYSTEM_PROMPT,
    GENERATE_FIX_PROMPT,
)
from langsmith.integrations.claude_agent_sdk import configure_claude_agent_sdk
from langfuse import get_client

logger = logging.getLogger(__name__)

langfuse = get_client()

if settings.TRACE_TO_LANGFUSE:
    if langfuse.auth_check():
        logger.info("Langfuse client is authenticated and ready!")
        configure_claude_agent_sdk()
    else:
        logger.error("Authentication failed. Please check your credentials and host.")


class ClaudeCodeCBOMAgent(CBOMRemediationAgent):
    def __init__(
        self,
        clone_path: str,
        repo_url: str,
        branch: str,
        file_path: str,
        line_number: int,
        asset_name: str,
        asset_type: str,
        primitive: str,
        algorithm_context: dict,
        target_algorithm: str,
        remediation_guidance: str,
        scm_secret: str,
    ):
        self.clone_path = clone_path
        self.repo_url = repo_url
        self.branch = branch
        self.file_path = self._process_file_path(file_path)
        self.line_number = line_number
        self.asset_name = asset_name
        self.asset_type = asset_type
        self.primitive = primitive
        self.algorithm_context = algorithm_context or {}
        self.target_algorithm = target_algorithm
        self.remediation_guidance = remediation_guidance
        self.scm_secret = scm_secret

    # Mirror the SSD semgrep path bug handling: strip the /tools/scanResult/unzipped-<ID>/
    # prefix the scanner sometimes prepends to file paths.
    def _process_file_path(self, file_path: str) -> str:
        file_path = os.path.normpath(file_path)
        pattern = r"^/tools/scanResult/unzipped-\d+/"
        file_path = re.sub(pattern, "", file_path)
        return file_path

    def _format_algorithm_context(self) -> str:
        """Render the crypto-asset metadata as readable `key: value` lines for the prompt.

        Only non-empty fields are included so the model isn't fed a wall of nulls.
        """
        lines = []
        for key, value in self.algorithm_context.items():
            if value is None or value == "":
                continue
            label = key.replace("_", " ")
            lines.append(f"- {label}: {value}")
        return "\n".join(lines) if lines else "- (no additional metadata provided)"

    async def generate_fix(
        self, session_id: str = None, message_type: str = None, user_message: str = None
    ):
        message = user_message
        if message_type == "start_generate":
            message = GENERATE_FIX_PROMPT.format(
                asset_name=self.asset_name,
                asset_type=self.asset_type or "unknown",
                primitive=self.primitive or "unknown",
                file_path=self.file_path,
                line_number=self.line_number,
                algorithm_context=self._format_algorithm_context(),
                target_algorithm=self.target_algorithm or "(not specified — choose per policy)",
                remediation_guidance=self.remediation_guidance
                or "(none provided — apply the migration policy)",
            )
        async with ClaudeSDKClient(
            options=ClaudeAgentOptions(
                system_prompt=AGENT_SYSTEM_PROMPT,
                tools={"type": "preset", "preset": "claude_code"},
                cwd=Path(self.clone_path),
                disallowed_tools=["Write", "WebSearch", "WebFetch"],
                allowed_tools=["Read", "Bash", "Glob", "Grep"],
                permission_mode="acceptEdits",  # auto-accept file edits
                resume=session_id,
                thinking={"type": "disabled"},
                setting_sources=["user"],
                model=settings.CLAUDE_CODE_MODEL,
            )
        ) as client:
            logger.debug("Sending prompt to agent: %s", message, extra={"event": "agent_prompt", "agent": "CBOM"})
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
                        yield {"type": "content", "content": block.text}

                    if isinstance(block, ThinkingBlock):
                        yield {
                            "type": "content",
                            "subtype": "thinking",
                            "content": block.thinking,
                        }

            elif isinstance(message, SystemMessage):
                yield {
                    "type": "system",
                    "subtype": message.subtype,
                    "data": message.data,
                }

            elif isinstance(message, ResultMessage):
                usage = message.usage or {}
                total_tokens = (
                    usage.get("input_tokens", 0)
                    + usage.get("output_tokens", 0)
                    + usage.get("cache_creation_input_tokens", 0)
                    + usage.get("cache_read_input_tokens", 0)
                )
                yield {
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

        logger.info(
            "agent_stream_completed", extra={"num_messages": message_count}
        )

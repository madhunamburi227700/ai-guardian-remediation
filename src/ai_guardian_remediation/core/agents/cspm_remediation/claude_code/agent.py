import logging
import tempfile
from pathlib import Path
import os
from claude_agent_sdk import (
    ClaudeSDKClient,
    ClaudeAgentOptions,
    AssistantMessage,
    SystemMessage,
    ResultMessage,
    TextBlock,
    ThinkingBlock
)

from claude_agent_sdk import tool, create_sdk_mcp_server

from ai_guardian_remediation.config import settings
from ai_guardian_remediation.common.claude_sdk import wait_for_cli_exit
from ai_guardian_remediation.core.agents.cspm_remediation.base import CSPMRemediationAgent
from ai_guardian_remediation.core.agents.cspm_remediation.claude_code.prompts import (
    AGENT_SYSTEM_PROMPT,
    CLOUD_AGENT_SYSTEM_PROMPT,
    CLOUD_REMEDIATION_PROMPT,
    REMEDIATION_PROMPT,
)
from ai_guardian_remediation.core.agents.cspm_remediation.claude_code.context import CONTEXT

from ai_guardian_remediation.core.agents.cspm_remediation.json_to_triples import (
    auto_to_triples,
    finding_to_triples,
    process_file_path,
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

@tool(
    "read_knowledge_base_file",
    "Given a file id, reads a file and returns all of the information from it",
    {"file_id": str}
)
async def read_knowledge_base_file(args: dict[str, str]) -> dict[str, str]:
    """Read a knowledge base file by ID."""
    KB_DIR = str(Path.cwd().joinpath("knowledge_base/cspm_knowledge").resolve())
    filepath = os.path.join(KB_DIR, f"{args['file_id']}.json")

    try:
        with open(filepath, "r", encoding="utf-8") as f:
            file_data = f.read()
    except (OSError, UnicodeDecodeError) as exc:
        logger.warning("Knowledge base file not readable", extra={"path": filepath, "error": str(exc)})
        file_data = f"File not found at {filepath}"

    return {
        "content": [
            {
                "type": "text",
                "text": file_data
            }
        ]
    }

knowledge_base_server = create_sdk_mcp_server(
    name="knowledge_base",
    version="1.0.0",
    tools=[read_knowledge_base_file],
)

class ClaudeCodeCSPMAgent(CSPMRemediationAgent):
    def __init__(
        self,
        rule: str,
        rule_message: str = None,
        file_path: str = None,
        line_number: int = None,
        clone_path: str = None,
        networkmap: str = "",
        blast_radius: str = "",
        context: str = None,
        resource_id: str = "",
        affected_resource: str = "",
        details: str = "",
    ):
        self.rule = rule
        self.rule_message = rule_message or ""
        self.file_path = process_file_path(file_path) if file_path else ""
        self.line_no = line_number
        self.clone_path = clone_path or ""
        self.networkmap = networkmap or ""
        self.blast_radius = blast_radius or ""
        self.context = context
        self.resource_id = resource_id or ""
        self.affected_resource = affected_resource or ""
        self.details = details or ""

    def _build_prompt(self) -> str:
        if self.context == "cloud":
            return self._build_cloud_prompt()
        parts = []
        if self.networkmap:
            parts.append(f"# === NETWORK MAP ===\n{auto_to_triples(self.networkmap)}")
        if self.blast_radius:
            parts.append(f"# === BLAST RADIUS ===\n{auto_to_triples(self.blast_radius)}")
        infrastructure_context = "\n\n".join(parts) if parts else "(no infrastructure context provided)"
        return REMEDIATION_PROMPT.format(
            finding_triples=finding_to_triples(self.rule, self.rule_message, self.file_path, self.line_no),
            infrastructure_context=infrastructure_context,
            context=self._find_context(self.rule)
        )

    def _build_cloud_prompt(self) -> str:
        blast_radius_context = auto_to_triples(self.blast_radius) if self.blast_radius else "(no blast radius data provided)"
        return CLOUD_REMEDIATION_PROMPT.format(
            rule=self.rule,
            resource_id=self.resource_id or "(not provided)",
            affected_resource=self.affected_resource or "(not provided)",
            details=self.details or "(not provided)",
            blast_radius_context=blast_radius_context,
            context=self._find_context(self.rule)
        )
    
    def _find_context(self, rule) -> str:
        if not settings.CSPM_RAG_ENABLED:
            return '(No extra context found)'
        elif rule not in CONTEXT:
            return '(No extra context found)'
        else:
            return str(CONTEXT[rule])

    async def generate_fix(
        self,
        session_id: str = None,
        message_type: str = "start_generate",
        user_message: str = None,
    ):
        message = user_message
        if message_type == "start_generate":
            message = self._build_prompt()

        if self.context == "cloud":
            cwd = Path(tempfile.gettempdir())
            allowed_tools = ["mcp__knowledge_base__*"]
            system_prompt = CLOUD_AGENT_SYSTEM_PROMPT
        else:
            cwd = Path(self.clone_path) if self.clone_path else Path(tempfile.gettempdir())
            allowed_tools = ["Read", "Bash", "Glob", "Grep", "mcp__knowledge_base__*"]
            system_prompt = AGENT_SYSTEM_PROMPT

        async with ClaudeSDKClient(
            options=ClaudeAgentOptions(
                system_prompt=system_prompt,
                cwd=cwd,
                allowed_tools=allowed_tools,
                permission_mode="bypassPermissions",
                resume=session_id,
                model=settings.CLAUDE_CODE_MODEL,
                mcp_servers={"knowledge_base": knowledge_base_server}
            )
        ) as client:
            logger.debug("Sending prompt to agent: %s", message, extra={"event": "agent_prompt", "agent": "CSPM"})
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

            elif isinstance(message, SystemMessage):
                yield {"type": "system", "subtype": message.subtype, "data": message.data}

            elif isinstance(message, ResultMessage):
                usage = message.usage or {}
                total_tokens = (
                    usage.get("input_tokens", 0)
                    + usage.get("output_tokens", 0)
                    + usage.get("cache_creation_input_tokens", 0)
                    + usage.get("cache_read_input_tokens", 0)
                )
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
                yield {
                    "type": "result",
                    "cost_usd": message.total_cost_usd,
                    "duration_ms": message.duration_ms,
                    "num_turns": message.num_turns,
                    "session_id": message.session_id,
                    "is_error": message.is_error,
                    "total_tokens": total_tokens,
                }

        logger.info("agent_stream_completed", extra={"num_messages": message_count})

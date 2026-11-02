import logging
import tempfile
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

from ai_guardian_remediation.core.agents.hbom_remediation.base import (
    HBOMRemediationAgent,
)
from ai_guardian_remediation.core.agents.hbom_remediation.claude_code.prompts import (
    HBOM_SYSTEM_PROMPT,
    GENERATE_FIX_PROMPT,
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


class ClaudeCodeHBOMAgent(HBOMRemediationAgent):
    """Advisory HBOM agent: given a hardware asset and its firmware CVEs, it
    web-researches authentic vendor sources for the vulnerability-free version(s)
    and returns the recommendation plus the supporting source links.

    There is no repository and no file to change — the agent only reads the web
    (WebSearch/WebFetch). It is generate-only; there is no apply/PR phase."""

    def __init__(
        self,
        asset_name: str,
        device_description: str,
        manufacturer: str,
        component: str,
        component_version: str,
        serial_number: str,
        vulnerabilities: list[dict],
        asset_information: dict = None,
        component_tree=None,
    ):
        self.asset_name = asset_name
        self.device_description = device_description
        self.manufacturer = manufacturer
        self.component = component
        self.component_version = component_version
        self.serial_number = serial_number
        self.asset_information = asset_information or {}
        self.component_tree = component_tree
        self.vulnerabilities = vulnerabilities or []

    def _format_asset_block(self) -> str:
        lines = [
            f"- Device: {self.asset_name}"
            + (f" ({self.device_description})" if self.device_description else ""),
            f"- Manufacturer: {self.manufacturer}",
            f"- Firmware: {self.component}",
            f"- Installed firmware version: {self.component_version}",
        ]
        if self.serial_number:
            lines.append(f"- Serial number: {self.serial_number}")
        # Extra device detail from the assetInformation block (SNMP/product data).
        info = self.asset_information or {}
        label_keys = [
            ("productVersion", "Product version"),
            ("componentType", "Component type"),
            ("ipAddress", "IP address"),
            ("manufacturerLocation", "Manufacturer location"),
            ("countryOfOrigin", "Country of origin"),
        ]
        for key, label in label_keys:
            val = info.get(key)
            if val:
                lines.append(f"- {label}: {val}")
        return "\n".join(lines)

    def _format_component_tree(self) -> str:
        """Render the component breakdown as a compact indented outline so the
        agent sees where the firmware under review sits in the device, without
        dumping the full nested JSON into the prompt."""
        if not self.component_tree:
            return ""
        lines = []

        def walk(nodes, depth=0):
            if not isinstance(nodes, list):
                return
            for n in nodes:
                if not isinstance(n, dict):
                    continue
                name = n.get("name") or n.get("id") or "?"
                meta = []
                if n.get("componentType"):
                    meta.append(n["componentType"])
                if n.get("version"):
                    meta.append(f"v{n['version']}")
                total = (n.get("vulnerability") or {}).get("total")
                if total:
                    meta.append(f"{total} vuln")
                suffix = f" ({', '.join(meta)})" if meta else ""
                lines.append(f"{'  ' * depth}- {name}{suffix}")
                walk(n.get("children"), depth + 1)

        walk(self.component_tree)
        return "\n".join(lines)

    def _format_vuln_block(self) -> str:
        rows = []
        for v in self.vulnerabilities:
            cve = v.get("cve_id") or v.get("cveId") or "unknown-cve"
            sev = v.get("severity") or "unknown"
            cvss = v.get("cvss_score") or v.get("cvssScore")
            component = v.get("component") or self.component
            affected = v.get("affected_version") or v.get("affectedVersion") \
                or self.component_version
            cvss_part = f", CVSS {cvss}" if cvss is not None else ""
            rows.append(
                f"- {cve} ({sev}{cvss_part}) — affects {component} {affected}".rstrip()
            )
        return "\n".join(rows) if rows else "- (no CVEs supplied)"

    def _init_query(self) -> str:
        tree = self._format_component_tree()
        component_tree_block = (
            f"\nComponent breakdown (for context):\n{tree}\n" if tree else ""
        )
        return GENERATE_FIX_PROMPT.format(
            asset_block=self._format_asset_block(),
            component_tree_block=component_tree_block,
            vuln_count=len(self.vulnerabilities),
            vuln_block=self._format_vuln_block(),
        )

    async def generate_fix(
        self,
        session: str = None,
        message_type: str = None,
        user_message: str = None,
    ):
        message = user_message
        if message_type == "followup" and not session:
            logger.warning(
                "HBOM followup received without a session_id; starting a new "
                "Claude session with no prior context (message: %r)",
                user_message,
            )
        if message_type == "start_generate":
            message = self._init_query()

        # No repository is cloned — HBOM remediation is pure web research. The
        # agent needs a working directory, but it never reads or writes it.
        cwd = Path(tempfile.gettempdir())
        async with ClaudeSDKClient(
            options=ClaudeAgentOptions(
                system_prompt=HBOM_SYSTEM_PROMPT,
                tools={"type": "preset", "preset": "claude_code"},
                cwd=cwd,
                # Advisory only: research the web; never touch the filesystem or run
                # commands. Write/Edit/Bash stay disallowed.
                disallowed_tools=["Write", "Edit", "MultiEdit", "NotebookEdit", "Bash"],
                allowed_tools=["WebSearch", "WebFetch"],
                permission_mode="bypassPermissions",
                resume=session,
                thinking={"type": "disabled"},
                setting_sources=["user"],
                model=settings.CLAUDE_CODE_MODEL,
            )
        ) as client:
            logger.debug("Sending prompt to agent: %s", message, extra={"event": "agent_prompt", "agent": "HBOM"})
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
                result = {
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
                        "duration_ms": result["duration_ms"],
                        "num_turns": result["num_turns"],
                        "total_tokens": result["total_tokens"],
                        "cost_usd": result["cost_usd"],
                        "claude_session_id": result["session_id"],
                    },
                )
                yield result

        logger.info("agent_stream_completed", extra={"num_messages": message_count})

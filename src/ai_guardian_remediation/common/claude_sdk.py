import logging
import tempfile

import anyio
from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ClaudeSDKClient,
    ResultMessage,
    TextBlock,
)
from claude_agent_sdk._internal.transport.subprocess_cli import SubprocessCLITransport

logger = logging.getLogger(__name__)

CLI_EXIT_TIMEOUT_SECONDS = 5

# Every built-in tool, so a text-only call has nothing to act with.
ALL_TOOLS = [
    "Bash", "Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Glob", "Grep",
    "WebSearch", "WebFetch", "Task", "TodoWrite",
]


async def ask_claude_for_text(system_prompt: str, prompt: str) -> str:
    """One answer from the model, with no tools, no session to resume and an empty working folder.

    For text the service needs but must not let the model act on, such as the summary in a commit
    message (AR-947). Raises when the model reports an error.
    """
    from ai_guardian_remediation.config import settings

    parts: list[str] = []
    with tempfile.TemporaryDirectory(prefix="ask-claude-") as empty_folder:
        options = ClaudeAgentOptions(
            system_prompt=system_prompt,
            tools=[],
            allowed_tools=[],
            disallowed_tools=ALL_TOOLS,
            permission_mode="default",
            max_turns=1,
            thinking={"type": "disabled"},
            setting_sources=[],  # nothing from the user's settings (hooks, MCP servers, skills, CLAUDE.md)
            model=settings.CLAUDE_CODE_MODEL,
            cwd=empty_folder,
        )
        async with ClaudeSDKClient(options=options) as client:
            await client.query(prompt)
            async for message in client.receive_response():
                if isinstance(message, AssistantMessage):
                    parts.extend(b.text for b in message.content if isinstance(b, TextBlock))
                elif isinstance(message, ResultMessage) and message.is_error:
                    raise RuntimeError("the model reported an error")
    return "".join(parts)


async def wait_for_cli_exit(
    client: ClaudeSDKClient, timeout: float = CLI_EXIT_TIMEOUT_SECONDS
) -> None:
    """Let the Claude Code CLI exit on its own before the client disconnects.

    Workaround for claude-agent-sdk 0.1.48: on disconnect, ``close()`` closes
    stdin and immediately SIGTERMs the CLI, which can interrupt the CLI while it
    writes the session transcript. The last turn (user message + final reply) is
    then missing when the session is resumed, so a follow-up such as "yes" loses
    the context it refers to. Newer SDK releases wait for the CLI to exit before
    terminating it; remove this once the SDK is upgraded.

    Call it inside ``async with ClaudeSDKClient(...)`` after the response has been
    fully received. It closes stdin (EOF) and waits up to ``timeout`` seconds for
    the process to exit; ``close()`` then skips the SIGTERM because the process
    has already exited. Relies on private SDK attributes, so any mismatch is a
    no-op.
    """
    transport = getattr(client, "_transport", None)
    if not isinstance(transport, SubprocessCLITransport):
        return
    process = getattr(transport, "_process", None)
    if process is None or process.returncode is not None:
        return

    try:
        await transport.end_input()
        with anyio.move_on_after(timeout) as scope:
            await process.wait()
        if scope.cancelled_caught:
            logger.warning(
                "Claude Code CLI did not exit within %ss after stdin EOF; "
                "the session transcript may be incomplete",
                timeout,
            )
    except Exception as e:
        logger.warning(
            "Waiting for Claude Code CLI to exit failed: %s", e, exc_info=True
        )

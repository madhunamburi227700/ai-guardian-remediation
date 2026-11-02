import logging

import anyio
from claude_agent_sdk import ClaudeSDKClient
from claude_agent_sdk._internal.transport.subprocess_cli import SubprocessCLITransport

logger = logging.getLogger(__name__)

CLI_EXIT_TIMEOUT_SECONDS = 5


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

import os
import re
import logging
from pathlib import Path
from claude_code_sdk import (
    ClaudeSDKClient,
    ClaudeCodeOptions,
    AssistantMessage,
    SystemMessage,
    ResultMessage,
    UserMessage,
    TextBlock,
    ToolUseBlock,
    ToolResultBlock
)

from ai_guardian_remediation.config import settings
from ai_guardian_remediation.core.agents.sast_remediation.base import (
    SASTRemediationAgent,
)
from ai_guardian_remediation.core.agents.sast_remediation.claude_code.prompts import (
    AGENT_SYSTEM_PROMPT,
    GENERATE_FIX_PROMPT,
)

from langfuse import get_client

langfuse_client = get_client()


class ClaudeCodeSASTAgent(SASTRemediationAgent):
    def __init__(
        self,
        clone_path: str,
        repo_url: str,
        branch: str,
        file_path: str,
        line_number: int,
        rule: str,
        rule_message: str,
        scm_secret: str,
    ):
        self.clone_path = clone_path
        self.repo_url = repo_url
        self.branch = branch
        self.file_path = self._process_file_path(file_path)
        self.line_number = line_number
        self.rule = rule
        self.rule_message = rule_message
        self.scm_secret = scm_secret

    # For the bug in SSD semgrep's SAST results, remove prefix matching /tools/scanResult/unzipped-<ID>/ from the file path
    def _process_file_path(self, file_path: str) -> str:
        file_path = os.path.normpath(file_path)

        pattern = r"^/tools/scanResult/unzipped-\d+/"
        file_path = re.sub(pattern, "", file_path)

        return file_path

    async def generate_fix(
        self, session_id: str = None, message_type: str = None, user_message: str = None
    ):
        message = user_message
        if message_type == "start_generate":
            message = GENERATE_FIX_PROMPT.format(
                line_number=self.line_number,
                file_path=self.file_path,
                rule=self.rule,
                rule_message=self.rule_message,
            )
        async with ClaudeSDKClient(
            options=ClaudeCodeOptions(
                system_prompt=AGENT_SYSTEM_PROMPT,
                cwd=Path(self.clone_path),
                allowed_tools=["Read", "Write", "Bash", "WebSearch", "WebFetch"],
                permission_mode="acceptEdits",  # auto-accept file edits
                resume=session_id,
                model=settings.CLAUDE_CODE_MODEL,
            )
        ) as client:
            await client.query(message)
            async for data in self._receive_response(client=client, initial_message=message):
                yield data

    async def _receive_response(self, client: ClaudeSDKClient, initial_message: str):
        message_count = 0
        message_history = {
            'messages': [
                {'content': initial_message, 'role': 'user'}
            ]
        }
        with langfuse_client.start_as_current_observation(name="sast-remediation", as_type="span", model=settings.CLAUDE_CODE_MODEL) as span:
            async for message in client.receive_response():
                logging.info(f"Received message: {message}\n")
                message_count += 1

                if isinstance(message, AssistantMessage):
                    for block in message.content:
                        if isinstance(block, TextBlock):
                            data = {"type": "content", "content": block.text}
                            with span.start_as_current_observation(name="claude", as_type="generation", model=settings.CLAUDE_CODE_MODEL) as child_span:
                                child_span.update(output=data, input=message_history)
                            message_history['messages'].append({
                                'content': [{'type': 'text', 'text': data['content']}],
                                'role': 'user'
                            })
                            yield data
                        if isinstance(block, ToolUseBlock):
                            data = {"type": "tool_use", "id": block.id, "name": block.name, "input": block.input}
                            with span.start_as_current_observation(name=f"tool_use: {data['name']}", as_type="tool", model=settings.CLAUDE_CODE_MODEL) as child_span:
                                child_span.update(output=data, input=message_history)
                            message_history['messages'].append({
                                'content': data,
                                'role': 'assistant'
                            })

                elif isinstance(message, UserMessage):
                    for block in message.content:
                        if isinstance(block, ToolResultBlock):
                            data = {"type": "tool_result", "id": block.tool_use_id, "content": block.content}
                            with span.start_as_current_observation(name="tool_result", as_type="tool", model=settings.CLAUDE_CODE_MODEL) as child_span:
                                child_span.update(output=data, input=message_history)
                            message_history['messages'].append({
                                'content': data['content'],
                                'tool_call_id': data['id'],
                                'role': 'tool'
                            })

                elif isinstance(message, SystemMessage):
                    data = {
                        "type": "system",
                        "subtype": message.subtype,
                        "data": message.data,
                    }
                    with span.start_as_current_observation(name="system-message", as_type="span", model=settings.CLAUDE_CODE_MODEL) as child_span:
                        child_span.update(output=data, input=message_history)
                    yield data

                elif isinstance(message, ResultMessage):
                    data = {
                        "type": "result",
                        "cost_usd": message.total_cost_usd,
                        "input_tokens": message.usage['input_tokens'],
                        "cache_creation_input_tokens": message.usage['cache_creation_input_tokens'],
                        "cache_read_input_tokens": message.usage['cache_read_input_tokens'],
                        "output_tokens": message.usage['output_tokens'],
                        "duration_ms": message.duration_ms,
                        "num_turns": message.num_turns,
                        "session_id": message.session_id,
                        "is_error": message.is_error,
                    }
                    with span.start_as_current_observation(name="result-message", as_type="span", model=settings.CLAUDE_CODE_MODEL) as child_span:
                        child_span.update(output=data, input=message_history)
                    span.update(
                        input={
                            'prompt': initial_message,
                            'system': client.options.system_prompt
                        },
                        output=message.result,
                        metadata={
                            "input_tokens": data['input_tokens'],
                            "cache_creation_input_tokens": data['cache_creation_input_tokens'],
                            "cache_read_input_tokens": data['cache_read_input_tokens'],
                            "output_tokens": data['output_tokens'],
                            "cost_usd": data['cost_usd']
                        }
                    )
                    
                    yield {
                        "type": "result",
                        "cost_usd": message.total_cost_usd,
                        "duration_ms": message.duration_ms,
                        "num_turns": message.num_turns,
                        "session_id": message.session_id,
                        "is_error": message.is_error,
                    }

        logging.info(
            f"Stream completed successfully - Processed {message_count} messages"
        )

"""Tests for ai_guardian_remediation.core.agents.sast_remediation.claude_code.agent"""
from claude_agent_sdk import AssistantMessage, SystemMessage, TextBlock

SDK_PATH = "ai_guardian_remediation.core.agents.sast_remediation.claude_code.agent.ClaudeSDKClient"


class TestSASTRemediationAgentBase:
    async def test_super_generate_fix_raises_not_implemented(self):
        from ai_guardian_remediation.core.agents.sast_remediation.base import SASTRemediationAgent
        import pytest

        class CallsSuper(SASTRemediationAgent):
            async def generate_fix(self, **kwargs):
                return await super().generate_fix(**kwargs)

        with pytest.raises(NotImplementedError):
            await CallsSuper().generate_fix()


def _make_agent(**kwargs):
    from ai_guardian_remediation.core.agents.sast_remediation.claude_code.agent import ClaudeCodeSASTAgent
    defaults = dict(
        clone_path="/tmp/repo", repo_url="https://github.com/org/repo",
        branch="main", file_path="src/app.py", line_number=10,
        rule="xss", rule_message="XSS found", scm_secret="token",
    )
    defaults.update(kwargs)
    return ClaudeCodeSASTAgent(**defaults)


class TestClaudeCodeSASTAgentInit:
    def test_stores_all_fields(self):
        agent = _make_agent()
        assert agent.rule == "xss"
        assert agent.rule_message == "XSS found"
        assert agent.line_number == 10
        assert agent.clone_path == "/tmp/repo"
        assert agent.branch == "main"
        assert agent.scm_secret == "token"

    def test_file_path_without_prefix_unchanged(self):
        agent = _make_agent(file_path="/home/user/project/src/app.py")
        assert "app.py" in agent.file_path


class TestProcessFilePath:
    def test_path_without_scanner_prefix_preserved(self):
        agent = _make_agent(file_path="/home/user/src/app.py")
        assert "src" in agent.file_path
        assert "app.py" in agent.file_path

    def test_returns_string_type(self):
        agent = _make_agent(file_path="src/app.py")
        assert isinstance(agent.file_path, str)


class TestGenerateFix:
    async def test_assistant_message_yields_content_event(self, mocker, make_mock_claude_client):
        agent = _make_agent()
        messages = [AssistantMessage(content=[TextBlock(text="Escape the output")], model="test")]
        mock_client = make_mock_claude_client(messages)
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.generate_fix(session_id=None, message_type="start_generate")]

        content_events = [r for r in results if r["type"] == "content"]
        assert len(content_events) == 1
        assert content_events[0]["content"] == "Escape the output"

    async def test_system_message_yields_system_event(self, mocker, make_mock_claude_client):
        agent = _make_agent()
        messages = [SystemMessage(subtype="init", data={})]
        mock_client = make_mock_claude_client(messages)
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.generate_fix(session_id=None, message_type="start_generate")]

        system_events = [r for r in results if r["type"] == "system"]
        assert len(system_events) == 1
        assert system_events[0]["subtype"] == "init"

    async def test_result_message_yields_result_event(self, mocker, make_mock_claude_client, make_result_msg):
        agent = _make_agent()
        mock_client = make_mock_claude_client([make_result_msg(session_id="sess-sast-1")])
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.generate_fix(message_type="start_generate")]

        result_events = [r for r in results if r["type"] == "result"]
        assert len(result_events) == 1
        assert result_events[0]["session_id"] == "sess-sast-1"
        assert result_events[0]["is_error"] is False

    async def test_followup_sends_user_message(self, mocker, make_mock_claude_client):
        agent = _make_agent()
        mock_client = make_mock_claude_client([])
        mocker.patch(SDK_PATH, return_value=mock_client)

        _ = [item async for item in agent.generate_fix(session_id="sess-1", message_type="followup", user_message="apply the fix")]

        mock_client.query.assert_called_once_with("apply the fix")

    async def test_non_text_block_not_yielded_as_content(self, mocker, make_mock_claude_client):
        agent = _make_agent()
        non_text = mocker.MagicMock()
        messages = [AssistantMessage(content=[non_text], model="test")]
        mock_client = make_mock_claude_client(messages)
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.generate_fix(message_type="start_generate")]

        assert not any(r.get("type") == "content" for r in results)

    async def test_unknown_message_type_skipped(self, mocker, make_mock_claude_client):
        agent = _make_agent()
        unknown_msg = mocker.MagicMock(spec=[])  # not an AssistantMessage, SystemMessage, or ResultMessage
        mock_client = make_mock_claude_client([unknown_msg])
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.generate_fix(message_type="start_generate")]

        assert results == []

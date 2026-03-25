"""Tests for ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent"""
from claude_agent_sdk import AssistantMessage, SystemMessage, TextBlock

SDK_PATH = "ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent.ClaudeSDKClient"


class TestCVERemediationAgentBase:
    async def test_super_solutionize_raises_not_implemented(self):
        from ai_guardian_remediation.core.agents.cve_remediation.base import CVERemediationAgent
        import pytest

        class CallsSuper(CVERemediationAgent):
            async def solutionize(self, **kwargs):
                return await super().solutionize(**kwargs)

        with pytest.raises(NotImplementedError):
            await CallsSuper().solutionize()


class TestClaudeCodeCVEAgentInit:
    def test_stores_all_fields(self):
        from ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent import ClaudeCode
        agent = ClaudeCode(
            clone_path="/tmp/repo", repo_url="https://github.com/org/repo",
            branch="main", scm_secret="ghp_token",
        )
        assert agent.clone_path == "/tmp/repo"
        assert agent.repo_url == "https://github.com/org/repo"
        assert agent.branch == "main"
        assert agent.scm_secret == "ghp_token"


class TestInitQuerySolutionize:
    def test_includes_cve_id_and_package(self):
        from ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent import ClaudeCode
        result = ClaudeCode._init_query_solutionize("CVE-2023-1234", "requests")
        assert "CVE-2023-1234" in result
        assert "requests" in result


class TestSolutionize:
    async def test_assistant_message_yields_content_event(self, mocker, make_mock_claude_client):
        from ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent import ClaudeCode
        agent = ClaudeCode("/tmp/repo", "https://github.com/org/repo", "main", "token")

        messages = [AssistantMessage(content=[TextBlock(text="Upgrade requests to 2.31.0")], model="test")]
        mock_client = make_mock_claude_client(messages)
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.solutionize(message_type="start_generate", cve_id="CVE-2023-1234", package="requests")]

        content_events = [r for r in results if r["type"] == "content"]
        assert len(content_events) == 1
        assert content_events[0]["content"] == "Upgrade requests to 2.31.0"

    async def test_system_message_yields_system_event(self, mocker, make_mock_claude_client):
        from ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent import ClaudeCode
        agent = ClaudeCode("/tmp/repo", "https://github.com/org/repo", "main", "token")

        messages = [SystemMessage(subtype="init", data={})]
        mock_client = make_mock_claude_client(messages)
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.solutionize(message_type="start_generate", cve_id="CVE-2023-1234", package="requests")]

        system_events = [r for r in results if r["type"] == "system"]
        assert len(system_events) == 1
        assert system_events[0]["subtype"] == "init"

    async def test_result_message_yields_result_event(self, mocker, make_mock_claude_client, make_result_msg):
        from ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent import ClaudeCode
        agent = ClaudeCode("/tmp/repo", "https://github.com/org/repo", "main", "token")

        messages = [make_result_msg(session_id="sess-cve-1", duration_ms=200, num_turns=2, total_cost_usd=0.002)]
        mock_client = make_mock_claude_client(messages)
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.solutionize(message_type="start_generate", cve_id="CVE-2023-1234", package="requests")]

        result_events = [r for r in results if r["type"] == "result"]
        assert len(result_events) == 1
        assert result_events[0]["session_id"] == "sess-cve-1"
        assert result_events[0]["is_error"] is False

    async def test_followup_sends_input_message(self, mocker, make_mock_claude_client):
        from ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent import ClaudeCode
        agent = ClaudeCode("/tmp/repo", "https://github.com/org/repo", "main", "token")

        mock_client = make_mock_claude_client([])
        mocker.patch(SDK_PATH, return_value=mock_client)
        _ = [item async for item in agent.solutionize(session="sess-1", message_type="followup", input_message="proceed")]

        mock_client.query.assert_called_once_with("proceed")

    async def test_non_text_block_skipped(self, mocker, make_mock_claude_client):
        from ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent import ClaudeCode
        agent = ClaudeCode("/tmp/repo", "https://github.com/org/repo", "main", "token")

        non_text = mocker.MagicMock()
        messages = [AssistantMessage(content=[non_text], model="test")]
        mock_client = make_mock_claude_client(messages)
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.solutionize(message_type="followup", input_message="go")]

        assert not any(r.get("type") == "content" for r in results)

    async def test_unknown_message_type_skipped(self, mocker, make_mock_claude_client):
        from ai_guardian_remediation.core.agents.cve_remediation.claude_code.agent import ClaudeCode
        agent = ClaudeCode("/tmp/repo", "https://github.com/org/repo", "main", "token")

        unknown_msg = mocker.MagicMock(spec=[])  # not an AssistantMessage, SystemMessage, or ResultMessage
        mock_client = make_mock_claude_client([unknown_msg])
        mocker.patch(SDK_PATH, return_value=mock_client)

        results = [item async for item in agent.solutionize(message_type="followup", input_message="go")]

        assert results == []

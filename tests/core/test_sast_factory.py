"""Tests for ai_guardian_remediation.core.agents.sast_remediation.factory"""
import pytest


class TestImportSASTRemediator:
    def test_claude_code_returns_agent_class(self):
        from ai_guardian_remediation.core.agents.sast_remediation.factory import import_sast_remediator
        cls = import_sast_remediator("claude_code")
        assert cls.__name__ == "ClaudeCodeSASTAgent"

    def test_unknown_provider_raises_key_error(self):
        from ai_guardian_remediation.core.agents.sast_remediation.factory import import_sast_remediator
        with pytest.raises(KeyError):
            import_sast_remediator("unknown_provider")


class TestGetSASTAgent:
    def test_returns_agent_instance(self, mocker):
        from ai_guardian_remediation.core.agents.sast_remediation.factory import get_sast_agent
        mock_cls = mocker.MagicMock(return_value=mocker.MagicMock())
        mocker.patch(
            "ai_guardian_remediation.core.agents.sast_remediation.factory.import_sast_remediator",
            return_value=mock_cls,
        )
        agent = get_sast_agent(
            provider="claude_code",
            clone_path="/tmp/repo",
            repo_url="https://github.com/org/repo",
            branch="main",
            file_path="src/app.py",
            line_number=42,
            rule="xss",
            rule_message="XSS found",
            scm_secret="ghp_token",
        )
        mock_cls.assert_called_once_with(
            clone_path="/tmp/repo",
            repo_url="https://github.com/org/repo",
            branch="main",
            file_path="src/app.py",
            line_number=42,
            rule="xss",
            rule_message="XSS found",
            scm_secret="ghp_token",
        )
        assert agent is not None

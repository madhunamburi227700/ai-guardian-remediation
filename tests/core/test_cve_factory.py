"""Tests for ai_guardian_remediation.core.agents.cve_remediation.factory"""
import pytest


class TestImportCVERemediator:
    def test_claude_code_returns_agent_class(self):
        from ai_guardian_remediation.core.agents.cve_remediation.factory import import_cve_remediator
        cls = import_cve_remediator("claude_code")
        assert cls.__name__ == "ClaudeCode"

    def test_unknown_provider_raises_value_error(self):
        from ai_guardian_remediation.core.agents.cve_remediation.factory import import_cve_remediator
        with pytest.raises(ValueError, match="Unsupported"):
            import_cve_remediator("unknown_provider")


class TestGetCVEAgent:
    def test_returns_agent_instance(self, mocker):
        from ai_guardian_remediation.core.agents.cve_remediation.factory import get_cve_agent
        mock_cls = mocker.MagicMock(return_value=mocker.MagicMock())
        mocker.patch(
            "ai_guardian_remediation.core.agents.cve_remediation.factory.import_cve_remediator",
            return_value=mock_cls,
        )
        agent = get_cve_agent(
            provider="claude_code",
            clone_path="/tmp/repo",
            repo_url="https://github.com/org/repo",
            branch="main",
            scm_secret="ghp_token",
        )
        mock_cls.assert_called_once_with(
            clone_path="/tmp/repo",
            repo_url="https://github.com/org/repo",
            branch="main",
            scm_secret="ghp_token",
        )
        assert agent is not None

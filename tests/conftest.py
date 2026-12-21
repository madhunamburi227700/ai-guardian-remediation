"""Shared pytest fixtures for ai-guardian-remediation tests."""
import pytest


@pytest.fixture
def make_api_mock_service(mocker):
    """Factory fixture that creates a mock service and patches the given service class path.

    Usage::

        def test_something(mocker, make_api_mock_service):
            mock_svc = make_api_mock_service(
                "ai_guardian_remediation.api.v1.sast_remediation.SASTRemediationService",
                methods=["generate_fix", "process_approval"],
            )
    """
    def _factory(service_class_path, methods=None):
        if methods is None:
            methods = ["generate_fix"]

        mock_svc = mocker.MagicMock()

        async def fake_gen():
            yield 'data: {"type":"content","content":"fix"}\n\n'
            yield 'data: {"type":"done"}\n\n'

        for method in methods:
            getattr(mock_svc, method).return_value = fake_gen()

        mocker.patch(service_class_path, return_value=mock_svc)
        return mock_svc

    return _factory



@pytest.fixture
def make_mock_claude_client(mocker):
    """Factory fixture for a mocked ClaudeSDKClient (used in Claude agent tests)."""
    def _factory(messages):
        async def fake_receive():
            for msg in messages:
                yield msg

        client = mocker.MagicMock()
        client.query = mocker.AsyncMock()
        client.receive_response = fake_receive
        client.__aenter__ = mocker.AsyncMock(return_value=client)
        client.__aexit__ = mocker.AsyncMock(return_value=False)
        return client

    return _factory


@pytest.fixture
def make_result_msg():
    """Factory fixture for ResultMessage test objects."""
    def _factory(session_id="test-session", duration_ms=100, duration_api_ms=50,
                 is_error=False, num_turns=1, total_cost_usd=0.001):
        from claude_agent_sdk import ResultMessage
        return ResultMessage(
            subtype="result", duration_ms=duration_ms, duration_api_ms=duration_api_ms,
            is_error=is_error, num_turns=num_turns, session_id=session_id,
            total_cost_usd=total_cost_usd, usage={}, result=None,
        )

    return _factory



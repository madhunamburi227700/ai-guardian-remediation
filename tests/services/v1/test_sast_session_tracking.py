"""SAST service: remediation rows are tracked by Claude Code session."""
import pytest

from ai_guardian_remediation.services.v1 import sast_remediation
from ai_guardian_remediation.storage.db.v1.remediation import Status

_SERVICE = "ai_guardian_remediation.services.v1.sast_remediation"


@pytest.fixture
def make_service(mocker):
    git = mocker.patch(f"{_SERVICE}.GitRepoManager").return_value
    git.calculate_branch_diff.return_value = ""
    mocker.patch(f"{_SERVICE}.EmailManager")
    mocker.patch(f"{_SERVICE}.audit")
    mocker.patch(f"{_SERVICE}.os.path.exists", return_value=True)
    agent = mocker.MagicMock()
    mocker.patch(f"{_SERVICE}.get_sast_agent", return_value=agent)

    def _factory(events):
        async def fake_generate_fix(*args, **kwargs):
            for event in events:
                yield event

        agent.generate_fix = fake_generate_fix
        service = sast_remediation.SASTRemediationService(
            platform="github",
            organization="org",
            repository="repo",
            branch="main",
            rule="python.sql-injection",
            rule_message="SQL injection",
            file_path="app.py",
            line_no=42,
            git_token="token",
            vulnerability_id="python.sql-injection",
            remediation_id=None,
            team_id="team-1",
        )
        service.db_manager = mocker.MagicMock()
        service.db_manager.save_remediation = mocker.AsyncMock(return_value="row-1")
        service.db_manager.save_vulnerability = mocker.AsyncMock()
        return service

    return _factory


async def _drain(gen):
    return [event async for event in gen]


SYSTEM_EVENT = {"type": "system", "subtype": "init", "data": {"session_id": "sess-1"}}
RESULT_EVENT = {"type": "result", "session_id": "sess-1", "total_tokens": 10}


@pytest.mark.asyncio
async def test_start_saves_session_as_soon_as_it_starts(make_service):
    service = make_service([SYSTEM_EVENT, RESULT_EVENT])

    await _drain(service.generate_fix(None, "start_generate", None))

    service.db_manager.bind_session.assert_called_once_with(None)
    calls = service.db_manager.save_remediation.await_args_list
    statuses = [c.args[3] for c in calls]
    assert statuses[0] == Status.STARTED
    # The session is saved right after STARTED, before the fix is generated.
    assert statuses[1] is None
    assert calls[1].args[4] == {"session_id": "sess-1"}
    assert Status.FIX_PENDING in statuses
    # The agent name is written when the row is created, not only at the end.
    assert calls[0].kwargs["agent_name"] == "SAST"


@pytest.mark.asyncio
async def test_follow_up_binds_session_and_does_not_resave_it(make_service):
    service = make_service([SYSTEM_EVENT, RESULT_EVENT])

    await _drain(service.generate_fix("sess-1", "followup", "try again"))

    service.db_manager.bind_session.assert_called_once_with("sess-1")
    statuses = [c.args[3] for c in service.db_manager.save_remediation.await_args_list]
    assert Status.STARTED not in statuses
    # Only the status update and the final conversation save.
    assert len(statuses) == 2


@pytest.mark.asyncio
async def test_approval_binds_session(make_service, mocker):
    mocker.patch(f"{_SERVICE}.get_git_provider")
    service = make_service([])

    await _drain(service.process_approval(session_id="sess-1"))

    service.db_manager.bind_session.assert_called_once_with("sess-1")

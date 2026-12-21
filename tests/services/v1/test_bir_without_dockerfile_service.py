"""Tests for ai_guardian_remediation.services.v1.bir_remediation (BIRWithoutDockerfileService)"""
import inspect

from ai_guardian_remediation.common.db_manager import NoOpDatabaseManager
from ai_guardian_remediation.common.image_registry.image_history import RegistryAuthRequired
from ai_guardian_remediation.core.agents.bir_remediation.claude_code.agent import (
    ClaudeCodeWithoutDockerfile,
)
from ai_guardian_remediation.services.v1.bir_remediation import (
    BIRRemediationService,
    BIRWithoutDockerfileService,
)
from ai_guardian_remediation.storage.db.v1.remediation import Status


def make_service(auth=None, **overrides):
    kwargs = dict(
        registry_auth=auth,
        component="postgresql",
        version="13.21",
        purl="pkg:generic/postgresql@13.21",
        vulnerabilities=[{"vulnerability": "CVE-1"}],
        vulnerability_id="CVE-1",
        team_id="team-1",
        scan_id="scan-1",
        project_id="0x1",
        artifact_name="docker.io/opsmx11/ssd-db",
        artifact_tag="2025-04-00",
    )
    kwargs.update(overrides)
    return BIRWithoutDockerfileService(**kwargs)


def test_it_is_the_existing_bir_service_with_another_agent():
    service = make_service()
    assert isinstance(service, BIRRemediationService)
    assert isinstance(service.agent, ClaudeCodeWithoutDockerfile)
    assert service.dockerfile == ""


def test_the_agent_gets_the_image_and_the_login():
    service = make_service(auth={"username": "u", "password": "s3cret"})
    assert service.agent.image["name"] == "docker.io/opsmx11/ssd-db"
    assert service.agent.registry_auth == {"username": "u", "password": "s3cret"}


def test_history_fields_are_kept_for_the_remediation_history():
    service = make_service()
    assert (service.scan_id, service.project_id, service.team_id) == ("scan-1", "0x1", "team-1")
    assert service.artifact_tag == "2025-04-00"
    assert service.vulnerability["component"] == "postgresql"


def test_the_login_is_not_in_what_is_saved_to_the_history():
    service = make_service(auth={"username": "u", "password": "s3cret"})
    assert "s3cret" not in str(service.vulnerability)
    saved = {k: v for k, v in vars(service).items() if k != "agent"}
    assert "s3cret" not in str(saved)


async def test_generate_fix_calls_the_agent_the_way_it_is_declared(mocker):
    """The service must call solutionize with the arguments the new agent declares."""
    signature = inspect.signature(ClaudeCodeWithoutDockerfile.solutionize)
    calls = []

    async def solutionize(self, *args, **kwargs):
        bound = signature.bind(self, *args, **kwargs)  # raises TypeError on a wrong call
        calls.append(bound.arguments)
        yield {"type": "content", "content": "ok"}

    mocker.patch.object(ClaudeCodeWithoutDockerfile, "solutionize", solutionize)
    service = make_service()
    service.db_manager = NoOpDatabaseManager()  # never write to the configured database from a test
    async for _ in service.generate_fix(None, "start_generate", None):
        pass
    assert calls and calls[0]["message_type"] == "start_generate"
    assert calls[0]["vulnerability"]["component"] == "postgresql"
    assert "dockerfile" not in calls[0]


async def test_an_unreadable_image_is_an_error_event_and_a_failed_remediation(mocker):
    async def solutionize(self, *args, **kwargs):
        raise RegistryAuthRequired("The registry requires credentials.")
        yield  # makes this an async generator

    mocker.patch.object(ClaudeCodeWithoutDockerfile, "solutionize", solutionize)
    service = make_service()
    service.db_manager = NoOpDatabaseManager()  # never write to the configured database from a test
    save = mocker.patch.object(service.db_manager, "save_remediation")
    events = [e async for e in service.generate_fix(None, "start_generate", None)]
    assert any('"type":"error"' in e and "The registry requires credentials." in e for e in events)
    assert '"type":"done"' in events[-1]
    assert any(call.args[3] == Status.FAILED for call in save.call_args_list)


async def test_an_agent_failure_is_an_error_event_and_a_failed_remediation(mocker):
    async def solutionize(self, *args, **kwargs):
        yield {"type": "result", "is_error": True, "result": "Usage limit reached", "total_tokens": 0}

    mocker.patch.object(ClaudeCodeWithoutDockerfile, "solutionize", solutionize)
    service = make_service()
    service.db_manager = NoOpDatabaseManager()  # never write to the configured database from a test
    save = mocker.patch.object(service.db_manager, "save_remediation")
    events = [e async for e in service.generate_fix(None, "start_generate", None)]
    assert any('"type":"error"' in e and "Usage limit reached" in e for e in events)
    assert '"type":"done"' in events[-1]
    assert any(call.args[3] == Status.FAILED for call in save.call_args_list)


async def test_an_unreadable_image_is_logged_without_a_stack_trace(mocker, caplog):
    async def solutionize(self, *args, **kwargs):
        raise RegistryAuthRequired("The registry requires credentials.")
        yield  # makes this an async generator

    mocker.patch.object(ClaudeCodeWithoutDockerfile, "solutionize", solutionize)
    service = make_service()
    service.db_manager = NoOpDatabaseManager()  # never write to the configured database from a test
    with caplog.at_level("WARNING"):
        _ = [e async for e in service.generate_fix(None, "start_generate", None)]
    record = next(r for r in caplog.records if "generate failed" in r.getMessage())
    assert record.levelname == "WARNING" and record.exc_info is None

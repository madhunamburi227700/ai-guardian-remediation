"""Tests for ai_guardian_remediation.core.agents.bir_remediation.claude_code.agent (ClaudeCodeWithoutDockerfile)"""
import asyncio

import pytest
from claude_agent_sdk import AssistantMessage, TextBlock

from ai_guardian_remediation.common.image_registry.image_history import (
    ImageReadError,
    RegistryAuthRequired,
)
from ai_guardian_remediation.core.agents.bir_remediation.claude_code import agent as module
from ai_guardian_remediation.core.agents.bir_remediation.claude_code.agent import (
    ClaudeCodeWithoutDockerfile,
)

MODULE = "ai_guardian_remediation.core.agents.bir_remediation.claude_code.agent"

IMAGE_INFO = {
    "image": "docker.io/opsmx11/ssd-db:2025-04-00",
    "history": [{"created_by": "ENV PG_VERSION=13.21", "creates_layer": False}],
    "env": ["PG_VERSION=13.21"],
    "entrypoint": ["docker-entrypoint.sh"],
    "cmd": ["postgres"],
}
# The service gives the agent the whole vulnerability dict, with its Dockerfile fields.
VULNERABILITY = {
    "component": "postgresql",
    "version": "13.21",
    "purl": "pkg:generic/postgresql@13.21",
    "category": "",
    "in_dockerfile": "False",
    "line_number": None,
    "docker_instruction": None,
    "vulnerabilities": [{"vulnerability": "CVE-2024-1", "severity": "HIGH"}],
}


def make_agent(name="docker.io/opsmx11/ssd-db", auth=None, sbom_details=None):
    return ClaudeCodeWithoutDockerfile(
        image={"name": name, "tag": "2025-04-00", "sha": None}, registry_auth=auth, sbom_details=sbom_details
    )


async def collect(agent, **kwargs):
    return [event async for event in agent.solutionize(**kwargs)]


class TestBuildPrompt:
    async def test_prompt_has_the_check_the_image_and_the_vulnerability(self, mocker):
        mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        prompt = await make_agent().build_prompt(VULNERABILITY)
        assert '"result": "not_official_open_source"' in prompt
        assert "PG_VERSION=13.21" in prompt
        assert "CVE-2024-1" in prompt and "postgresql" in prompt

    async def test_sbom_details_are_in_the_prompt_with_the_history(self, mocker):
        mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        prompt = await make_agent(sbom_details={"category": "os", "depends_on": ["apt"]}).build_prompt(VULNERABILITY)
        assert '"depends_on"' in prompt and "PG_VERSION=13.21" in prompt

    async def test_prompt_says_not_provided_without_sbom_details(self, mocker):
        mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        prompt = await make_agent().build_prompt(VULNERABILITY)
        assert "<SbomDetails>\nnot provided\n</SbomDetails>" in prompt

    async def test_logs_the_image_history_read_and_the_open_source_check(self, mocker, caplog):
        mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        agent = make_agent("docker.io/library/nginx", auth={"username": "u", "password": "s3cretpw"})
        with caplog.at_level("INFO"):
            await agent.build_prompt(VULNERABILITY)
        by_event = {getattr(r, "event", None): r for r in caplog.records}
        read = by_event["image_history_read"]
        assert (read.outcome, read.history_entries, read.auth_used) == ("success", 1, True)
        assert read.duration_ms >= 0
        check = by_event["open_source_check"]
        assert (check.result, check.account) == ("official_open_source", "library")
        for record in caplog.records:  # the login is never logged
            assert "s3cretpw" not in str(vars(record))

    async def test_logs_a_failed_image_read_with_the_reason(self, mocker, caplog):
        mocker.patch(f"{MODULE}.read_image_history", side_effect=RegistryAuthRequired("The registry requires credentials."))
        with caplog.at_level("INFO"), pytest.raises(RegistryAuthRequired):
            await make_agent().build_prompt(VULNERABILITY)
        record = next(r for r in caplog.records if getattr(r, "outcome", None) == "failure")
        assert (record.event, record.reason, record.auth_used) == ("image_history_read", "auth_required", False)
        assert not any(getattr(r, "event", None) == "open_source_check" for r in caplog.records)

    async def test_logs_rejected_credentials_apart_from_missing_ones(self, mocker, caplog):
        mocker.patch(f"{MODULE}.read_image_history", side_effect=RegistryAuthRequired("rejected"))
        with caplog.at_level("INFO"), pytest.raises(RegistryAuthRequired):
            await make_agent(auth={"username": "someuser", "password": "s3cret-pw"}).build_prompt(VULNERABILITY)
        record = next(r for r in caplog.records if getattr(r, "outcome", None) == "failure")
        assert (record.reason, record.auth_used) == ("auth_rejected", True)
        assert "s3cret-pw" not in caplog.text and "someuser" not in caplog.text

    async def test_logs_when_the_open_source_list_is_missing(self, mocker, caplog):
        mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        with caplog.at_level("INFO"):
            await make_agent("registry.example.com/team/app").build_prompt(VULNERABILITY)
        record = next(r for r in caplog.records if getattr(r, "event", None) == "open_source_check")
        assert (record.list_available, record.result, record.levelname) == (False, "unknown_registry", "WARNING")

    async def test_official_image_is_marked_official_by_code(self, mocker):
        mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        prompt = await make_agent("docker.io/library/nginx").build_prompt(VULNERABILITY)
        assert '"result": "official_open_source"' in prompt

    async def test_dockerfile_fields_are_not_sent_to_the_agent(self, mocker):
        mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        prompt = await make_agent().build_prompt(VULNERABILITY)
        assert "in_dockerfile" not in prompt and "docker_instruction" not in prompt and "line_number" not in prompt

    async def test_credentials_go_to_the_registry_client_and_never_to_the_prompt(self, mocker):
        read = mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        agent = make_agent(auth={"username": "someuser", "password": "s3cret-pw"})
        prompt = await agent.build_prompt(VULNERABILITY)
        assert read.call_args.args[3:5] == ("someuser", "s3cret-pw")
        assert "s3cret-pw" not in prompt and "someuser" not in prompt

    async def test_no_login_means_an_anonymous_read(self, mocker):
        read = mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        await make_agent().build_prompt(VULNERABILITY)
        assert read.call_args.args[3:5] == (None, None)


class TestSolutionize:
    async def test_private_image_without_login_raises_a_clear_message_and_no_llm_call(self, mocker):
        mocker.patch(f"{MODULE}.read_image_history", side_effect=RegistryAuthRequired("The registry requires credentials."))
        sdk = mocker.patch(f"{MODULE}.ClaudeSDKClient")
        with pytest.raises(RegistryAuthRequired, match="The registry requires credentials."):
            await collect(make_agent(), vulnerability=VULNERABILITY, message_type="start_generate")
        sdk.assert_not_called()

    async def test_unreadable_image_raises_the_message(self, mocker):
        mocker.patch(f"{MODULE}.read_image_history", side_effect=ImageReadError("The image was not found in the registry."))
        sdk = mocker.patch(f"{MODULE}.ClaudeSDKClient")
        with pytest.raises(ImageReadError, match="The image was not found in the registry."):
            await collect(make_agent(), vulnerability=VULNERABILITY, message_type="start_generate")
        sdk.assert_not_called()

    async def test_slow_registry_raises_a_message_not_a_hang(self, mocker):
        mocker.patch(f"{MODULE}.READ_IMAGE_TIMEOUT_SECONDS", 0.05)
        import time
        mocker.patch(f"{MODULE}.read_image_history", side_effect=lambda *a: time.sleep(1))
        sdk = mocker.patch(f"{MODULE}.ClaudeSDKClient")
        with pytest.raises(ImageReadError, match="The registry did not answer in time."):
            await collect(make_agent(), vulnerability=VULNERABILITY, message_type="start_generate")
        sdk.assert_not_called()

    async def test_start_generate_sends_the_prompt_and_streams_the_answer(self, mocker, make_mock_claude_client, make_result_msg):
        mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        client = make_mock_claude_client(
            [AssistantMessage(content=[TextBlock(text="Upgrade to 13.22")], model="test"), make_result_msg()]
        )
        sdk = mocker.patch(f"{MODULE}.ClaudeSDKClient", return_value=client)
        mocker.patch(f"{MODULE}.wait_for_cli_exit", mocker.AsyncMock())

        events = await collect(make_agent(), vulnerability=VULNERABILITY, message_type="start_generate")

        sent = client.query.call_args.args[0]
        assert "<OpenSourceCheck>" in sent and "<Image>" in sent and "<Vulnerability>" in sent
        assert any(e.get("content") == "Upgrade to 13.22" for e in events)
        assert events[-1]["type"] == "result"
        options = sdk.call_args.kwargs["options"]
        assert options.system_prompt == module.WITHOUT_DOCKERFILE_SYSTEM_PROMPT
        assert options.tools == ["WebFetch", "WebSearch"]
        assert options.allowed_tools == ["WebFetch", "WebSearch"]

    async def test_followup_resumes_the_session_and_does_not_read_the_image_again(self, mocker, make_mock_claude_client, make_result_msg):
        read = mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        client = make_mock_claude_client([make_result_msg()])
        sdk = mocker.patch(f"{MODULE}.ClaudeSDKClient", return_value=client)
        mocker.patch(f"{MODULE}.wait_for_cli_exit", mocker.AsyncMock())

        await collect(make_agent(), session="sess-1", vulnerability=VULNERABILITY, message_type="followup", input_message="is it safe?")

        read.assert_not_called()
        client.query.assert_awaited_once_with("is it safe?")
        assert sdk.call_args.kwargs["options"].resume == "sess-1"


class TestPromptText:
    def test_only_web_tools_and_no_invented_versions(self):
        text = module.WITHOUT_DOCKERFILE_SYSTEM_PROMPT
        assert "NEVER use Read, Write or Bash" in text
        assert "MUST NOT state a version number" in text
        for name in ("Official open-source image", "Open-source image under a custom name",
                     "Third-party software in a company image", "Not classified"):
            assert name in text

    def test_template_has_no_stray_braces(self):
        module.WITHOUT_DOCKERFILE_PROMPT.format(open_source_check="a", image="b", vulnerability="c", sbom_details="d")


class TestVulnerabilityCounts:
    async def test_counts_are_made_by_code_and_are_in_the_prompt(self, mocker):
        mocker.patch(f"{MODULE}.read_image_history", return_value=IMAGE_INFO)
        vulnerability = {
            **VULNERABILITY,
            "vulnerabilities": [{"id": f"CVE-{i}", "severity": s} for i, s in enumerate(["high", "High", "low", None])],
        }
        prompt = await make_agent().build_prompt(vulnerability)
        assert '"total": 4' in prompt and '"high": 2' in prompt and '"low": 1' in prompt and '"unknown": 1' in prompt

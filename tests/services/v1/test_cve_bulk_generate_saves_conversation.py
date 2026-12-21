"""The chat of a component-wise fix (AR-947): what the user asked must be saved even when the client stops
reading the stream as soon as it sees "done". The commit message is written from the saved conversation, so a
question that is not saved never reaches it."""
import json
from unittest.mock import AsyncMock, MagicMock

import pytest

from ai_guardian_remediation.common.event_streamer import EventStreamer
from ai_guardian_remediation.services.v1.cve_remediation import CVEBulkRemediationService

SERVICE = "ai_guardian_remediation.services.v1.cve_remediation"
SESSION = "123e4567-e89b-12d3-a456-426614174000"
QUESTION = "Will the urllib3 1.24.1 pin still work with the new requests?"


class _Agent:
    async def solutionize(self, session_id, cve_id, package, message_type, user_message):
        yield {"type": "content", "content": "Yes, the existing pin stays compatible."}
        yield {"type": "result", "session_id": SESSION, "is_error": False, "num_turns": 1, "cost_usd": 0.01,
               "duration_ms": 10, "total_tokens": 5}


@pytest.fixture
def service(tmp_path, monkeypatch):
    svc = CVEBulkRemediationService.__new__(CVEBulkRemediationService)
    svc.cve_ids = ["CVE-1", "CVE-2"]
    svc.cve_id = "CVE-1"
    svc.package = "requests"
    svc.team_id, svc.remediation_id, svc.vulnerability_id = "team", "rem", "vuln"
    svc.git_remote_url, svc.branch, svc.clone_path = "https://github.com/o/r", "main", str(tmp_path)
    svc.agent = _Agent()
    svc.git_manager = MagicMock()
    svc.db_manager = MagicMock()
    svc.db_manager.save_remediation = AsyncMock()

    async def no_diff(self, git_manager, branch):
        yield "--- a\n+++ b", None

    monkeypatch.setattr(EventStreamer, "calculate_diff_event", no_diff)
    monkeypatch.setattr(f"{SERVICE}.audit", MagicMock())
    return svc


def _saved_conversation(service):
    for call in service.db_manager.save_remediation.call_args_list:
        if len(call.args) > 4 and "conversation" in call.args[4]:
            return [json.loads(e) for e in call.args[4]["conversation"]]
    return None


async def test_a_follow_up_is_saved_when_the_client_stops_reading_at_done(service):
    stream = service.generate_fix(session_id=SESSION, message_type="followup", user_message=QUESTION)
    async for chunk in stream:
        if '"type":"done"' in chunk:
            break  # a client that disconnects as soon as it sees done
    await stream.aclose()

    conversation = _saved_conversation(service)
    assert conversation is not None, "the conversation was not saved"
    assert {"type": "user", "data": QUESTION} in conversation
    assert any(e["type"] == "content" for e in conversation)


async def test_a_follow_up_is_saved_when_the_stream_is_read_to_the_end(service):
    chunks = [chunk async for chunk in service.generate_fix(session_id=SESSION, message_type="followup", user_message=QUESTION)]

    assert '"type":"done"' in chunks[-1]
    assert {"type": "user", "data": QUESTION} in _saved_conversation(service)

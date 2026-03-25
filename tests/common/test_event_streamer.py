"""Unit tests for ai_guardian_remediation.common.event_streamer.EventStreamer"""
import json
import pytest
from ai_guardian_remediation.common.event_streamer import EventStreamer


@pytest.fixture
def streamer():
    return EventStreamer()


class TestPrepareMessage:
    def test_error_type(self, streamer):
        msg = streamer.prepare_message("error", "something went wrong")
        assert msg == {"type": "error", "error": "something went wrong"}

    def test_diff_type(self, streamer):
        msg = streamer.prepare_message("diff", "--- a\n+++ b")
        assert msg == {"type": "diff", "content": "--- a\n+++ b"}

    def test_done_type_ignores_text(self, streamer):
        msg = streamer.prepare_message("done", "ignored")
        assert msg == {"type": "done"}

    def test_unknown_type_uses_data_key(self, streamer):
        msg = streamer.prepare_message("debug", "cloning repo")
        assert msg == {"type": "debug", "data": "cloning repo"}

    def test_content_type_uses_data_key(self, streamer):
        msg = streamer.prepare_message("content", "some content")
        assert msg == {"type": "content", "data": "some content"}


class TestEmit:
    def test_returns_sse_format(self, streamer):
        result = streamer.emit("debug", "hello")
        assert result.startswith("data: ")
        assert result.endswith("\n\n")

    def test_sse_payload_is_valid_json(self, streamer):
        result = streamer.emit("debug", "hello")
        payload = result[len("data: "):-2]  # strip "data: " and "\n\n"
        parsed = json.loads(payload)
        assert parsed["type"] == "debug"

    def test_emit_stores_event(self, streamer):
        streamer.emit("debug", "hello")
        assert len(streamer.events) == 1

    def test_emit_with_raw_data_uses_raw_data(self, streamer):
        raw = {"type": "result", "cost_usd": 0.005}
        result = streamer.emit(raw_data=raw)
        payload = json.loads(result[len("data: "):-2])
        assert payload["cost_usd"] == 0.005
        assert payload["type"] == "result"

    def test_emit_with_raw_data_ignores_message_type(self, streamer):
        raw = {"type": "custom", "data": "value"}
        streamer.emit(message_type="debug", raw_data=raw)
        stored = json.loads(streamer.events[0])
        assert stored["type"] == "custom"

    def test_emit_error_uses_error_key(self, streamer):
        result = streamer.emit("error", "boom")
        payload = json.loads(result[len("data: "):-2])
        assert payload["error"] == "boom"
        assert "data" not in payload

    def test_emit_diff_uses_content_key(self, streamer):
        result = streamer.emit("diff", "the-diff")
        payload = json.loads(result[len("data: "):-2])
        assert payload["content"] == "the-diff"

    def test_emit_done_has_no_extra_fields(self, streamer):
        result = streamer.emit("done")
        payload = json.loads(result[len("data: "):-2])
        assert payload == {"type": "done"}

    def test_multiple_emits_accumulate(self, streamer):
        streamer.emit("debug", "a")
        streamer.emit("debug", "b")
        streamer.emit("done")
        assert len(streamer.events) == 3


class TestAll:
    def test_empty_initially(self, streamer):
        assert streamer.all() == []

    def test_returns_all_stored_events(self, streamer):
        streamer.emit("debug", "one")
        streamer.emit("debug", "two")
        events = streamer.all()
        assert len(events) == 2

    def test_events_are_json_strings(self, streamer):
        streamer.emit("debug", "test")
        events = streamer.all()
        parsed = json.loads(events[0])
        assert isinstance(parsed, dict)

    def test_returns_list(self, streamer):
        assert isinstance(streamer.all(), list)

    def test_events_stored_without_sse_prefix(self, streamer):
        streamer.emit("debug", "msg")
        # Stored events should be raw JSON, not "data: ...\n\n"
        assert not streamer.events[0].startswith("data: ")
        json.loads(streamer.events[0])  # must parse cleanly

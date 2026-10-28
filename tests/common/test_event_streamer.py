"""Unit tests for ai_guardian_remediation.common.event_streamer.EventStreamer"""
import asyncio
import json
import math
import time

import pytest

from ai_guardian_remediation.common.event_streamer import EventStreamer


def parse_sse(sse: str) -> dict:
    assert sse.startswith("data: ") and sse.endswith("\n\n")
    return json.loads(sse[len("data: "):-2])


def run(coro):
    return asyncio.run(coro)


async def collect(agen) -> list:
    return [item async for item in agen]


async def make_source(items):
    """items: list of (delay_seconds, value)."""
    for delay, value in items:
        if delay:
            await asyncio.sleep(delay)
        yield value


class Boom(BaseException):
    """BaseException that is not an Exception (like KeyboardInterrupt)."""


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
        parsed = parse_sse(streamer.emit("debug", "hello"))
        assert parsed["type"] == "debug"

    def test_emit_stores_event(self, streamer):
        streamer.emit("debug", "hello")
        assert len(streamer.events) == 1

    def test_emit_with_raw_data_uses_raw_data(self, streamer):
        raw = {"type": "result", "cost_usd": 0.005}
        payload = parse_sse(streamer.emit(raw_data=raw))
        assert payload["cost_usd"] == 0.005
        assert payload["type"] == "result"

    def test_emit_with_raw_data_ignores_message_type(self, streamer):
        raw = {"type": "custom", "data": "value"}
        streamer.emit(message_type="debug", raw_data=raw)
        assert json.loads(streamer.events[0])["type"] == "custom"

    def test_emit_error_uses_error_key(self, streamer):
        payload = parse_sse(streamer.emit("error", "boom"))
        assert payload["error"] == "boom"
        assert "data" not in payload

    def test_emit_diff_uses_content_key(self, streamer):
        payload = parse_sse(streamer.emit("diff", "the-diff"))
        assert payload["content"] == "the-diff"

    def test_emit_done_has_no_extra_fields(self, streamer):
        assert parse_sse(streamer.emit("done")) == {"type": "done"}

    def test_multiple_emits_accumulate(self, streamer):
        streamer.emit("debug", "a")
        streamer.emit("debug", "b")
        streamer.emit("done")
        assert len(streamer.events) == 3

    # persist=False
    def test_persist_false_returns_sse_but_does_not_store(self, streamer):
        result = streamer.emit("debug", "transient", persist=False)
        assert parse_sse(result) == {"type": "debug", "data": "transient"}
        assert streamer.events == []


class TestAll:
    def test_empty_initially(self, streamer):
        assert streamer.all() == []

    def test_returns_all_stored_events(self, streamer):
        streamer.emit("debug", "one")
        streamer.emit("debug", "two")
        assert len(streamer.all()) == 2

    def test_events_are_json_strings(self, streamer):
        streamer.emit("debug", "test")
        assert isinstance(json.loads(streamer.all()[0]), dict)

    def test_returns_list(self, streamer):
        assert isinstance(streamer.all(), list)

    def test_events_stored_without_sse_prefix(self, streamer):
        streamer.emit("debug", "msg")
        assert not streamer.events[0].startswith("data: ")
        json.loads(streamer.events[0])

class TestProgress:
    def test_progress_shape_and_not_persisted(self, streamer):
        sse = streamer.progress("cloning", "Cloning the repository…")
        assert parse_sse(sse) == {
            "type": "progress",
            "stage": "cloning",
            "data": "Cloning the repository…",
        }
        assert streamer.events == []


class TestGetInterval:
    @pytest.mark.parametrize("bad", [0, -1, math.inf, -math.inf, math.nan])
    def test_rejects_invalid_values(self, bad):
        with pytest.raises(ValueError):
            EventStreamer._get_interval(bad)

    def test_accepts_valid_value(self):
        assert EventStreamer._get_interval(2.5) == 2.5


class TestRunBlocking:
    def test_heartbeats_then_returns_result(self, streamer):
        def slow():
            time.sleep(0.3)
            return "ok"

        items = run(
            collect(streamer._run_blocking(slow, stage="cloning", text="Working…", interval=0.05))
        )

        # Heartbeat items have an event but no result.
        heartbeats = [
            event for result, event in items
            if event is not None
        ]

        assert len(heartbeats) >= 2
        assert all(
            parse_sse(event)["type"] == "progress"
            for event in heartbeats
        )

        # The completed operation returns its result directly.
        assert items[-1] == ("ok", None)

        # Heartbeats are never persisted in the conversation.
        assert streamer.events == []

    def test_propagates_exception(self, streamer):
        def fail():
            raise ValueError("clone failed")

        with pytest.raises(ValueError, match="clone failed"):
            run(
                collect(
                    streamer._run_blocking(
                        fail,
                        stage="cloning",
                        text="Working…",
                        interval=0.05,
                    )
                )
            )



class TestStream:
    def test_passes_through_and_persists(self, streamer):
        msgs = [{"type": "content", "data": "a"}, {"type": "done"}]
        items = run(collect(streamer.stream(make_source([(0, m) for m in msgs]), interval=5)))

        assert [d for d, _ in items] == msgs
        assert [json.loads(e) for e in streamer.all()] == msgs

    def test_emits_heartbeat_when_source_silent(self, streamer):
        source = make_source([(0.35, {"type": "content", "data": "late"})])
        items = run(collect(streamer.stream(source, interval=0.1)))

        heartbeats = [s for d, s in items if d is None]
        assert len(heartbeats) >= 2
        assert parse_sse(heartbeats[0]) == {
            "type": "progress",
            "stage": "analyzing",
            "data": "Still analyzing…",
        }
        assert [json.loads(e) for e in streamer.all()] == [{"type": "content", "data": "late"}]

    def test_timer_resets_on_real_messages(self, streamer):
        msgs = [{"type": "content", "data": str(i)} for i in range(8)]
        items = run(
            collect(streamer.stream(make_source([(0.03, m) for m in msgs]), interval=0.15))
        )

        assert [d for d, _ in items if d is None] == []
        assert [d for d, _ in items] == msgs

    def test_reraises_source_exception(self, streamer):
        async def source():
            yield {"type": "content", "data": "before"}
            raise RuntimeError("agent crashed")

        with pytest.raises(RuntimeError, match="agent crashed"):
            run(collect(streamer.stream(source(), interval=5)))
        assert len(streamer.events) == 1

    def test_reraises_base_exception_without_hanging(self, streamer):
        async def source():
            yield {"type": "content", "data": "before"}
            raise Boom("hard stop")

        async def consume():
            return await asyncio.wait_for(
                collect(streamer.stream(source(), interval=5)), timeout=2
            )

        with pytest.raises(Boom, match="hard stop"):
            run(consume())

    def test_cancels_pump_when_consumer_stops_early(self, streamer):
        state = {"cancelled": False}

        async def source():
            try:
                for i in range(1000):
                    yield {"type": "content", "data": str(i)}
                    await asyncio.sleep(0.01)
            except asyncio.CancelledError:
                state["cancelled"] = True
                raise

        async def consume():
            gen = streamer.stream(source(), interval=5)
            await gen.__anext__()
            await gen.aclose()

        run(consume())
        assert state["cancelled"] is True

    def test_invalid_interval_raises(self, streamer):
        with pytest.raises(ValueError):
            run(collect(streamer.stream(make_source([]), interval=0)))


class TestHeartbeatInterleaving:
    def test_conversation_and_error_detection_correct(self, streamer):
        source = make_source(
            [
                (0.15, {"type": "content", "data": "thinking"}),
                (0.15, {"type": "result", "is_error": True, "cost_usd": 0.0}),
                (0, {"type": "done"}),
            ]
        )

        async def consume():
            result, is_error, forwarded = None, False, []
            async for data, sse in streamer.stream(source, interval=0.05):
                forwarded.append(sse)
                if data is None:  # heartbeat
                    continue
                if data.get("type") == "result":
                    result, is_error = data, bool(data.get("is_error"))
            return result, is_error, forwarded

        result, is_error, forwarded = run(consume())

        stored = [json.loads(e) for e in streamer.all()]
        assert [e["type"] for e in stored] == ["content", "result", "done"]
        assert len(forwarded) > len(stored)  # heartbeats reached the client
        assert is_error is True
        assert result["type"] == "result"
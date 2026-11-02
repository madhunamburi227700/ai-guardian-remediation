import asyncio
import json
import logging
import math
from collections.abc import AsyncIterator

from ai_guardian_remediation.config import settings

logger = logging.getLogger(__name__)


class EventStreamer:
    def __init__(self, track_id: str | None = None):
        self.events: list[str] = []
        # Only used to tell heartbeat log lines apart when remediations run concurrently.
        self.track_id = track_id

    def prepare_message(self, message_type: str, text: str | None = None) -> dict:
        """Builds the base message structure."""
        match message_type:
            case "error":
                data = {"type": message_type, "error": text}
            case "diff":
                data = {"type": message_type, "content": text}
            case "done":
                data = {"type": "done"}
            case _:
                data = {"type": message_type, "data": text}

        return data

    def emit(
        self,
        message_type: str = None,
        text: str = None,
        raw_data: dict | None = None,
        persist: bool = True,
    ) -> str:
        """Creates, formats, stores (unless persist=False) and returns a message for streaming."""
        if raw_data is not None:
            data = raw_data
        else:
            data = self.prepare_message(message_type, text)

        if raw_data is None:
            # Progress notes shown in the UI ("repo cloned", "PR created", errors)
            # never reached the logs before; mirror them at DEBUG.
            logger.debug(
                "stream_event: %s", text,
                extra={"event": f"stream_{message_type}"},
            )

        json_event = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
        if persist:
            self.events.append(json_event)

        return f"data: {json_event}\n\n"

    def all(self) -> list[str]:
        """Return all emitted (formatted) messages."""
        return self.events

    def progress(self, stage: str, text: str) -> str:
        """
        Build a `progress` heartbeat event (never persisted in the conversation).
        Only the stage and its message are sent, no timer.
        """
        return self.emit(
            raw_data={"type": "progress", "stage": stage, "data": text},
            persist=False,
        )

    def _heartbeat(self, stage: str, text: str) -> str:
        """Log and build a heartbeat event; used by every heartbeat path."""
        logger.debug(
            "Heartbeat sent to UI (stage=%s, track_id=%s)", stage, self.track_id
        )
        return self.progress(stage, text)

    @staticmethod
    def _get_interval(interval: float | None = None) -> float:
        """Validate an explicitly supplied heartbeat interval."""
        if interval is None:
            return settings.REMEDIATION_HEARTBEAT_INTERVAL

        if not math.isfinite(interval) or interval <= 0:
            raise ValueError(
                "Heartbeat interval must be a finite positive number"
            )
        return interval

    async def _run_blocking(
        self,
        func,
        *args,
        stage: str,
        text: str,
        interval: float | None = None,
    ) -> AsyncIterator[tuple[object | None, str | None]]:
        """
        Run a blocking function in a worker thread.
        Yield (None, heartbeat_event) while waiting.
        Yield (result, None) when finished.
        """
        interval = self._get_interval(interval)

        task = asyncio.create_task(asyncio.to_thread(func, *args))
        try:
            while True:
                done, _ = await asyncio.wait({task}, timeout=interval)
                if done:
                    result = task.result()
                    yield result, None
                    return
                yield None, self._heartbeat(stage, text)
        finally:
            # Only stops us awaiting the result: a thread already running
            # clone_repo/calculate_branch_diff can't be interrupted and runs to
            # completion in the background after a client disconnect.
            if not task.done():
                task.cancel()

    async def clone_repo_event(
        self,
        git_manager,
        interval: float | None = None,
    ) -> AsyncIterator[tuple[object | None, str | None]]:
        async for result, event in self._run_blocking(
            git_manager.clone_repo,
            stage="cloning",
            text="Cloning the repository…",
            interval=interval,
        ):
            yield result, event

    async def calculate_diff_event(
        self,
        git_manager,
        branch: str,
        interval: float | None = None,
    ) -> AsyncIterator[tuple[object | None, str | None]]:
        async for result, event in self._run_blocking(
            git_manager.calculate_branch_diff,
            branch,
            stage="generating_diff",
            text="Generating the diff…",
            interval=interval,
        ):
            yield result, event

    async def stream(
        self,
        source: AsyncIterator[dict],
        interval: float | None = None,
        stage: str = "analyzing",
        text: str = "Still analyzing…",
    ) -> AsyncIterator[tuple[dict | None, str]]:
        """
        Wrap an agent's async generator. Every agent dict is emitted as usual;
        if the agent is silent for `interval` seconds, a `progress` heartbeat
        (`stage` / `text`, default "analyzing" / "Still analyzing…") is sent on
        the same stream.

        Yields (data, sse_event):
        - data is the agent's dict for real messages
        - data is None for heartbeats
        """
        interval = self._get_interval(interval)
        queue: asyncio.Queue = asyncio.Queue()

        async def pump():
            try:
                async for data in source:
                    queue.put_nowait(("data", data))
            except asyncio.CancelledError:
                raise
            except BaseException as e:
                queue.put_nowait(("error", e))
            finally:
                queue.put_nowait(("end", None))

        pump_task = asyncio.create_task(pump())
        try:
            while True:
                try:
                    # Wait restarts on every loop, so a real message resets the timer
                    kind, payload = await asyncio.wait_for(
                        queue.get(), timeout=interval
                    )
                except asyncio.TimeoutError:
                    yield None, self._heartbeat(stage, text)
                    continue

                if kind == "end":
                    break
                if kind == "error":
                    raise payload  # handled by the service's except block

                yield payload, self.emit(raw_data=payload)
        finally:
            pump_task.cancel()
            await asyncio.gather(pump_task, return_exceptions=True)

import contextvars
import time
import logging
import threading
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor

from ai_guardian_remediation.common.scheduler.task_cleanup import cleanup_dirs
from ai_guardian_remediation.telemetry.run_context import new_run_id, run_context

logger = logging.getLogger(__name__)


class Task:
    def __init__(self, name, func, interval_seconds):
        self.name = name
        self.func = func
        self.interval = interval_seconds
        self.next_run = datetime.now() + timedelta(seconds=self.interval)
        self._executor = ThreadPoolExecutor(max_workers=1)

    def should_run(self):
        return datetime.now() >= self.next_run

    def run(self):
        # Every job execution gets its own run ID so one search returns its
        # whole history. ThreadPoolExecutor.submit does not copy the context,
        # so run the job inside a copy of it explicitly.
        with run_context(f"job-{self.name.lower().replace(' ', '-')}-{new_run_id()[:12]}"):
            started = time.monotonic()
            logger.info("Scheduled job started", extra={"job": self.name})
            try:
                ctx = contextvars.copy_context()
                future = self._executor.submit(ctx.run, self.func)
                future.result()
                logger.info(
                    "Scheduled job finished",
                    extra={
                        "job": self.name,
                        "outcome": "success",
                        "duration_ms": int((time.monotonic() - started) * 1000),
                    },
                )
            except Exception as e:
                logger.error(
                    "Scheduled job failed",
                    extra={
                        "job": self.name,
                        "outcome": "failure",
                        "duration_ms": int((time.monotonic() - started) * 1000),
                    },
                    exc_info=True,
                )
        self.next_run = datetime.now() + timedelta(seconds=self.interval)


class Scheduler:
    def __init__(self):
        self.tasks = []
        self.running = False
        self._thread = None

    def add_task(self, task):
        self.tasks.append(task)

    def _run(self):
        while self.running:
            for task in self.tasks:
                if task.should_run():
                    task.run()
            time.sleep(1)

    def start(self):
        if self._thread is not None:
            return

        self.running = True
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        logger.info("Scheduler started.")
        return self

    def stop(self):
        if self._thread is None:
            return

        self.running = False
        self._thread.join()
        self._thread = None
        logger.info("Scheduler stopped.")


def schedule_tasks():
    scheduler = Scheduler()
    scheduler.add_task(Task("Cleanup Repos", cleanup_dirs, 7200))  # every 2 hours
    return scheduler.start()

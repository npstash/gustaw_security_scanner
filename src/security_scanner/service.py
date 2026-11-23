"""The service: the daily run, the approval listener, and the worker of the approved fixes."""
from __future__ import annotations

import logging
import threading
from datetime import datetime, timedelta

from .approvals import Approvals, serve
from .config import Settings
from .mattermost import Poster
from .pipeline import Pipeline
from .store import Store

log = logging.getLogger(__name__)
WORKER_POLL_SECONDS = 60.0


def next_run(now: datetime, hour: int, minute: int) -> datetime:
    """The next time HH:MM after `now`, in the time zone of `now`."""
    candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    return candidate if candidate > now else candidate + timedelta(days=1)


class Service:
    def __init__(self, settings: Settings, store: Store, pipeline: Pipeline, poster: Poster) -> None:
        self._settings = settings
        self._poster = poster
        self._store = store
        self._pipeline = pipeline
        self._wake = threading.Event()
        self._stop = threading.Event()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                self._pipeline.run_approved()
            except Exception:  # noqa: BLE001 - the worker must keep running; the error goes to the log
                log.exception("worker")
            self._wake.wait(WORKER_POLL_SECONDS)
            self._wake.clear()

    def _scheduler(self) -> None:
        if self._settings.schedule is None:
            log.info("no daily scan (schedule: off)")
            self._stop.wait()
            return
        hour, minute = self._settings.schedule
        while not self._stop.is_set():
            due = next_run(datetime.now().astimezone(), hour, minute)
            log.info("next scan at %s", due.isoformat(timespec="minutes"))
            while not self._stop.is_set():
                left = (due - datetime.now().astimezone()).total_seconds()
                if left <= 0:
                    break
                self._stop.wait(min(left, 300.0))
            if self._stop.is_set():
                return
            try:
                self._pipeline.run()
            except Exception:  # noqa: BLE001
                log.exception("scan run")

    def run(self) -> None:
        self._pipeline.recover()
        approvals = Approvals(self._store, self._settings.approvers, self._wake.set, self._poster, self._pipeline.posts,
                              self._settings.mattermost.callback_url)
        server = serve(approvals, self._settings.listen_host, self._settings.listen_port)
        threading.Thread(target=self._worker, name="worker", daemon=True).start()
        try:
            self._scheduler()
        finally:
            server.shutdown()

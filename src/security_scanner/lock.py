"""A lock for the threads of one process and for the processes of the service: `serve` and `scan`."""
from __future__ import annotations

import fcntl
import threading
from pathlib import Path
from types import TracebackType
from typing import BinaryIO


class HostLock:
    """Only one holder runs a scan or a fix at a time. The file lock ends with the process."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._path = path
        self._thread_lock = threading.Lock()
        self._handle: BinaryIO | None = None

    def __enter__(self) -> HostLock:
        self._thread_lock.acquire()
        try:
            handle = open(self._path, "a+b")  # noqa: SIM115 - the lock keeps the file open until __exit__
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            self._handle = handle
        except BaseException:
            self._thread_lock.release()
            raise
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None,
                 tb: TracebackType | None) -> None:
        try:
            if self._handle is not None:
                fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
                self._handle.close()
                self._handle = None
        finally:
            self._thread_lock.release()

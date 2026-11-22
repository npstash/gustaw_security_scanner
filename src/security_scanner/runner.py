"""Run external commands. The pipeline gives each command as an argument list; no command goes through a shell."""
from __future__ import annotations

import logging
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class CommandResult:
    argv: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def tail(self, lines: int = 20) -> str:
        """The last lines of stderr, else of stdout, for a report."""
        text = self.stderr.strip() or self.stdout.strip()
        return "\n".join(text.splitlines()[-lines:])


class CommandRunner(ABC):
    @abstractmethod
    def run(self, argv: list[str], stdin: str | None = None, timeout: float | None = None) -> CommandResult:
        """Run argv and wait. A timeout gives the return code 124."""


class SubprocessRunner(CommandRunner):
    def run(self, argv: list[str], stdin: str | None = None, timeout: float | None = None) -> CommandResult:
        log.debug("run: %s", " ".join(argv))
        try:
            done = subprocess.run(argv, input=stdin, capture_output=True, text=True, timeout=timeout, check=False)
        except subprocess.TimeoutExpired as exc:
            return CommandResult(tuple(argv), 124, _text(exc.stdout), _text(exc.stderr) + "\ntimeout")
        except OSError as exc:
            return CommandResult(tuple(argv), 127, "", str(exc))
        return CommandResult(tuple(argv), done.returncode, done.stdout, done.stderr)


def _text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    return value

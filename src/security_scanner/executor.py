"""Run a fix action. Each fix kind has a fixed command template; the action gives only checked values.

Host commands run in a short-lived privileged container of this image, with nsenter in the namespaces of the
host (PID 1). This needs the Docker socket, which gives root on the host in any case.
"""
from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass

from .candidates import PACKAGE_NAME
from .config import DockerSettings
from .inventory import collect
from .models import FixAction, FixKind, Target
from .runner import CommandResult, CommandRunner

log = logging.getLogger(__name__)

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
SAFE_PATH = re.compile(r"^/[A-Za-z0-9_./-]{1,300}$")
DRY_OUTPUT = "none - dry run"  # the output of a dry fix
APT_ENV = ["env", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "NEEDRESTART_SUSPEND=1"]
APT_OPTIONS = ["-o", "DPkg::Lock::Timeout=900", "-o", "Dpkg::Options::=--force-confdef",
               "-o", "Dpkg::Options::=--force-confold"]


# A kernel fix also removes the packages of the old kernels: each kernel version that is not running and is not the
# newest. The script has no value from the action.
KERNEL_IMAGE_META = re.compile(r"^linux-image-[a-z]+$")
REMOVE_OLD_KERNELS = (
    "set -eu; "
    "installed=$(dpkg-query -W -f='${db:Status-Abbrev} ${Package}\\n' 'linux-*' | awk '$1 == \"ii\" {print $2}'); "
    "run=$(uname -r | sed -nE 's/^([0-9]+[.][0-9]+[.][0-9]+-[0-9]+).*/\\1/p'); "
    "new=$(echo \"$installed\" | sed -nE 's/^linux-image-([0-9]+[.][0-9]+[.][0-9]+-[0-9]+)-.*/\\1/p' | "
    "sort -V | tail -n 1); "
    "if [ -z \"$run\" ] || [ -z \"$new\" ]; then echo 'The kernel versions are not known.' >&2; exit 1; fi; "
    "old=$(echo \"$installed\" | "
    "grep -E -e '-[0-9]+[.][0-9]+[.][0-9]+-[0-9]+(-[a-z]+)?$' | "
    "grep -v -F -e \"-$run\" -e \"-$new\" || true); "
    "if [ -z \"$old\" ]; then echo 'No old kernel package.'; "
    "else echo \"Remove:\" $old; apt-get purge -y -q -o DPkg::Lock::Timeout=900 $old; fi"
)


class FixError(RuntimeError):
    pass


@dataclass(frozen=True)
class Step:
    argv: tuple[str, ...]
    timeout: float
    check: bool = True  # false: a non-zero return code is a result, not an error
    # The output line for the return code 0 and for another return code. Empty: "ok: <command>".
    meaning: tuple[str, str] = ("", "")

    @property
    def display(self) -> str:
        """The command for a report. A host command shows only the command after the nsenter wrapper."""
        if "nsenter" in self.argv and "--" in self.argv:
            inner = list(self.argv[self.argv.index("--") + 1:])
            if inner[:1] == ["setpriv"] and "env" in inner:
                uid = next((a.split("=", 1)[1] for a in inner if a.startswith("--reuid=")), "?")
                rest = [a for a in inner[inner.index("env") + 1:] if not a.startswith("HOME=")]
                return f"on host (user {uid}): " + " ".join(rest)
            return "on host (root): " + " ".join(inner)
        return " ".join(self.argv)

    def report(self, result: CommandResult) -> str:
        """The output line of a step that did not fail."""
        line = self.meaning[0] if result.ok else self.meaning[1]
        return line or f"ok: {self.display}"


@dataclass(frozen=True)
class Outcome:
    ok: bool
    text: str


class Host:
    """Makes a command that runs in the namespaces of the host, in a short-lived container of this image."""

    def __init__(self, image: str) -> None:
        self._image = image

    def root(self, action: FixAction, command: list[str]) -> tuple[str, ...]:
        """A command in the namespaces of the host, as root."""
        return ("docker", "run", "--rm", "--privileged", "--pid=host", "--network=host",
                "--name", f"security_scanner-fix-{action.id[:12]}", "--entrypoint", "nsenter",
                self._image, "--target", "1", "--mount", "--uts", "--ipc", "--net", "--pid", "--", *command)


class FixCommands(ABC):
    """The command template of one fix kind. The action gives only checked values."""

    needs_targets = False  # true: the steps need the current containers

    @abstractmethod
    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        """The commands of the action. Raise FixError if a value is not valid or a target is gone."""


class AptUpgrade(FixCommands):
    """apt-get install --only-upgrade of the packages. A kernel fix then removes the old kernels."""

    def __init__(self, host: Host) -> None:
        self._host = host

    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        if not action.packages:
            raise FixError("no packages")
        for package in action.packages:
            if not PACKAGE_NAME.match(package):
                raise FixError(f"not a valid package name: {package!r}")
        steps = [
            Step(self._host.root(action, [*APT_ENV, "apt-get", "update", "-q"]), 1800),
            Step(self._host.root(action, [*APT_ENV, "apt-get", "install", "-y", "-q", "--only-upgrade",
                                          *APT_OPTIONS, *action.packages]), 3600),
        ]
        if any(KERNEL_IMAGE_META.match(package) for package in action.packages):
            steps += RemoveOldKernels(self._host).steps(action, targets)
        steps.append(Step(self._host.root(action, ["test", "-f", "/run/reboot-required"]), 120, check=False,
                          meaning=("A reboot is necessary.", "No reboot is necessary.")))
        return steps


class RemoveOldKernels(FixCommands):
    """Purge the packages of each kernel version that is not running and is not the newest."""

    def __init__(self, host: Host) -> None:
        self._host = host

    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        return [Step(self._host.root(action, [*APT_ENV, "sh", "-c", REMOVE_OLD_KERNELS]), 1800)]


class PullRecreate(FixCommands):
    """docker compose pull and up of the services of the image, from the Compose labels of its containers."""

    needs_targets = True

    def __init__(self, host: Host) -> None:
        self._host = host

    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        by_id = {t.id: t for t in targets}
        result: list[Step] = []
        for target_id in action.target_ids:
            target = by_id.get(target_id)
            if target is None or not target.compose:
                raise FixError(f"the target {target_id} has no Compose container now")
            projects: dict[tuple[str, str, tuple[str, ...]], list[str]] = {}
            for ref in target.compose:
                for value in (ref.project, ref.service):
                    if not SAFE_NAME.match(value):
                        raise FixError(f"not a valid Compose name: {value!r}")
                for path in (ref.working_dir, *ref.config_files):
                    _check_path(path)
                projects.setdefault((ref.project, ref.working_dir, ref.config_files), []).append(ref.service)
            for (project, working_dir, files), services in sorted(projects.items()):
                base = ["docker", "compose", "--project-name", project, "--project-directory", working_dir]
                for file in files:
                    base += ["--file", file]
                names = sorted(set(services))
                result.append(Step(self._host.root(action, [*base, "pull", *names]), 3600))
                result.append(Step(self._host.root(action, [*base, "up", "-d", "--no-deps", *names]), 1800))
        return result


class AioUpdate(FixCommands):
    """The update procedure of the Nextcloud AIO mastercontainer."""

    def __init__(self, mastercontainer: str) -> None:
        self._name = mastercontainer

    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        if not SAFE_NAME.match(self._name):
            raise FixError(f"not a valid container name: {self._name!r}")
        return [Step(("docker", "exec", "--env", "AUTOMATIC_UPDATES=1", "--env", "DAILY_BACKUP=0",
                      "--env", "CHECK_BACKUP=0", "--env", "STOP_CONTAINERS=1", "--env", "START_CONTAINERS=1",
                      self._name, "/daily-backup.sh"), 7200)]


def _check_path(path: str) -> None:
    if not SAFE_PATH.match(path) or ".." in path:
        raise FixError(f"not a valid path: {path!r}")


class Executor:
    def __init__(self, runner: CommandRunner, docker: DockerSettings) -> None:
        self._runner = runner
        host = Host(docker.self_image)
        self._kinds: dict[FixKind, FixCommands] = {
            FixKind.APT_UPGRADE: AptUpgrade(host),
            FixKind.REMOVE_OLD_KERNELS: RemoveOldKernels(host),
            FixKind.PULL_RECREATE: PullRecreate(host),
            FixKind.AIO_UPDATE: AioUpdate(docker.aio_mastercontainer),
        }

    def _commands(self, action: FixAction) -> FixCommands:
        commands = self._kinds.get(action.kind)
        if commands is None:
            raise FixError(f"the kind {action.kind.value} has no command")
        return commands

    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        """The commands of the action for the given containers. Raise FixError."""
        return self._commands(action).steps(action, targets)

    def prepare(self, action: FixAction) -> list[Step]:
        """The commands of the action, from the current containers. Raise FixError."""
        commands = self._commands(action)
        try:
            targets = collect(self._runner) if commands.needs_targets else []
        except (RuntimeError, ValueError) as exc:
            raise FixError(str(exc)) from exc
        return commands.steps(action, targets)

    def execute(self, action: FixAction, steps: list[Step]) -> Outcome:
        """Run the commands, one after the other. A dry fix runs no command."""
        if action.dry:
            return Outcome(True, DRY_OUTPUT)
        lines: list[str] = []
        for step in steps:
            log.info("fix %s: %s", action.id, " ".join(step.argv))
            result = self._runner.run(list(step.argv), timeout=step.timeout)
            if step.check and not result.ok:
                lines.append(f"failed ({result.returncode}): {step.display}\n{result.tail(15)}")
                return Outcome(False, "\n".join(lines))
            lines.append(step.report(result))
        return Outcome(True, "\n".join(lines))

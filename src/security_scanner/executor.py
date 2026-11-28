"""Run a fix action. Each fix kind has a fixed command template; the action gives only checked values.

The host access (host.HostAccess) runs the commands: hostops, or the Docker CLI on a host without hostops.
"""
from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass

from .candidates import PACKAGE_NAME
from .host import ComposeServices, HostAccess, Step
from .inventory import InventoryError, collect
from .models import FixAction, FixKind, Target

log = logging.getLogger(__name__)

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")
SAFE_PROJECT = re.compile(r"^[a-z0-9][a-z0-9_-]{0,99}$")  # a Compose project name
SAFE_PATH = re.compile(r"^/[A-Za-z0-9_./-]{1,300}$")
DRY_OUTPUT = "none - dry run"  # the output of a dry fix
# A kernel fix also removes the packages that apt marks as removable, e.g. the old kernels.
KERNEL_IMAGE_META = re.compile(r"^linux-image-[a-z]+$")


class FixError(RuntimeError):
    pass


@dataclass(frozen=True)
class Outcome:
    ok: bool
    text: str


class FixCommands(ABC):
    """The command template of one fix kind. The action gives only checked values."""

    needs_targets = False  # true: the steps need the current containers

    @abstractmethod
    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        """The commands of the action. Raise FixError if a value is not valid or a target is gone."""


class AptUpgrade(FixCommands):
    """apt-get update and apt-get install --only-upgrade of the packages. A kernel fix then runs apt-get autoremove."""

    def __init__(self, host: HostAccess) -> None:
        self._host = host

    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        if not action.packages:
            raise FixError("no packages")
        for package in action.packages:
            if not PACKAGE_NAME.match(package):
                raise FixError(f"not a valid package name: {package!r}")
        kernel = any(KERNEL_IMAGE_META.match(package) for package in action.packages)
        return self._host.upgrade_steps(action.id, action.packages, autoremove=kernel)


class RemoveOldKernels(FixCommands):
    """apt-get autoremove --purge: each package that apt marks as removable, the old kernels included."""

    def __init__(self, host: HostAccess) -> None:
        self._host = host

    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        return self._host.autoremove_steps(action.id)


class PullRecreate(FixCommands):
    """docker compose pull and up of the services of the image, from the Compose labels of its containers."""

    needs_targets = True

    def __init__(self, host: HostAccess) -> None:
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
                if not SAFE_PROJECT.match(ref.project):
                    raise FixError(f"not a valid Compose project name: {ref.project!r}")
                if not SAFE_NAME.match(ref.service):
                    raise FixError(f"not a valid Compose service name: {ref.service!r}")
                for path in (ref.working_dir, *ref.config_files):
                    _check_path(path)
                projects.setdefault((ref.project, ref.working_dir, ref.config_files), []).append(ref.service)
            for (project, working_dir, files), services in sorted(projects.items()):
                result += self._host.compose_steps(action.id, ComposeServices(project, working_dir, files,
                                                                              tuple(sorted(set(services)))))
        return result


def _check_path(path: str) -> None:
    if not SAFE_PATH.match(path) or ".." in path:
        raise FixError(f"not a valid path: {path!r}")


class Executor:
    """The commands of each fix kind. The kinds manual and waiting have no command."""

    def __init__(self, host: HostAccess) -> None:
        self._host = host
        self._kinds: dict[FixKind, FixCommands] = {
            FixKind.APT_UPGRADE: AptUpgrade(host),
            FixKind.REMOVE_OLD_KERNELS: RemoveOldKernels(host),
            FixKind.PULL_RECREATE: PullRecreate(host),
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
            targets = collect(self._host) if commands.needs_targets else []
        except (InventoryError, ValueError) as exc:
            raise FixError(str(exc)) from exc
        return commands.steps(action, targets)

    def execute(self, action: FixAction, steps: list[Step]) -> Outcome:
        """Run the commands, one after the other. A dry fix runs no command."""
        if action.dry:
            return Outcome(True, DRY_OUTPUT)
        lines: list[str] = []
        for step in steps:
            log.info("fix %s: %s", action.id, step.display)
            result = step.run()
            if step.check and not result.ok:
                lines.append(f"failed ({result.returncode}): {step.display}\n{result.tail(15)}")
                return Outcome(False, "\n".join(lines))
            lines += step.report(result)
        return Outcome(True, "\n".join(lines))

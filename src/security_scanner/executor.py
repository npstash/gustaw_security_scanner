"""Run a fix action. Each fix kind has a fixed command template; the action gives only checked values.

Host commands run in a short-lived privileged container of this image, with nsenter in the namespaces of the
host (PID 1). This needs the Docker socket, which gives root on the host in any case.
"""
from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass

from .candidates import PACKAGE_NAME
from .config import DeploymentSettings, DockerSettings
from .inventory import collect
from .models import FixAction, FixKind, Target
from .runner import CommandRunner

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


@dataclass(frozen=True)
class Outcome:
    ok: bool
    text: str


class Executor:
    def __init__(self, runner: CommandRunner, docker: DockerSettings,
                 deployment: DeploymentSettings | None = None) -> None:
        self._runner = runner
        self._docker = docker
        self._deployment = deployment

    def host(self, action: FixAction, command: list[str]) -> list[str]:
        """A command in the namespaces of the host, as root."""
        return ["docker", "run", "--rm", "--privileged", "--pid=host", "--network=host",
                "--name", f"security_scanner-fix-{action.id[:12]}", "--entrypoint", "nsenter",
                self._docker.self_image, "--target", "1", "--mount", "--uts", "--ipc", "--net", "--pid", "--",
                *command]

    def steps(self, action: FixAction, targets: list[Target]) -> list[Step]:
        """The commands of the action. Raise FixError if a value is not valid or a target is gone."""
        if action.kind is FixKind.APT_UPGRADE:
            if not action.packages:
                raise FixError("no packages")
            for package in action.packages:
                if not PACKAGE_NAME.match(package):
                    raise FixError(f"not a valid package name: {package!r}")
            apt = [
                Step(tuple(self.host(action, [*APT_ENV, "apt-get", "update", "-q"])), 1800),
                Step(tuple(self.host(action, [*APT_ENV, "apt-get", "install", "-y", "-q", "--only-upgrade",
                                              *APT_OPTIONS, *action.packages])), 3600),
            ]
            if any(KERNEL_IMAGE_META.match(package) for package in action.packages):
                apt.append(Step(tuple(self.host(action, [*APT_ENV, "sh", "-c", REMOVE_OLD_KERNELS])), 1800))
            apt.append(Step(tuple(self.host(action, ["test", "-f", "/run/reboot-required"])), 120, check=False))
            return apt
        if action.kind is FixKind.REMOVE_OLD_KERNELS:
            return [Step(tuple(self.host(action, [*APT_ENV, "sh", "-c", REMOVE_OLD_KERNELS])), 1800)]
        if action.kind is FixKind.PULL_RECREATE:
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
                        if not SAFE_PATH.match(path) or ".." in path:
                            raise FixError(f"not a valid path: {path!r}")
                    projects.setdefault((ref.project, ref.working_dir, ref.config_files), []).append(ref.service)
                for (project, working_dir, files), services in sorted(projects.items()):
                    base = ["docker", "compose", "--project-name", project, "--project-directory", working_dir]
                    for file in files:
                        base += ["--file", file]
                    names = sorted(set(services))
                    result.append(Step(tuple(self.host(action, [*base, "pull", *names])), 3600))
                    result.append(Step(tuple(self.host(action, [*base, "up", "-d", "--no-deps", *names])), 1800))
            return result
        if action.kind is FixKind.REBUILD:
            d = self._deployment
            if d is None:
                raise FixError("no deployment settings")
            by_id = {t.id: t for t in targets}
            result_steps: list[Step] = []
            for target_id in action.target_ids:
                target = by_id.get(target_id)
                if target is None:
                    raise FixError(f"the target {target_id} has no container now")
                name = target.image_ref.split("@", 1)[0].split(":", 1)[0].rsplit("/", 1)[-1]
                local = d.local_images.get(name)
                if local is None or not SAFE_NAME.match(local.deploy_folder):
                    raise FixError(f"no deployment folder for the image {name!r}")
                for path in (d.host_clone, d.host_home):
                    if not SAFE_PATH.match(path) or ".." in path:
                        raise FixError(f"not a valid path: {path!r}")
                # As the user of the service, not as root: deploy.sh refuses root.
                result_steps.append(Step(tuple(self.host(action, [
                    "setpriv", f"--reuid={os.getuid()}", f"--regid={os.getgid()}", "--init-groups",
                    "env", f"HOME={d.host_home}", f"{d.host_clone}/{local.deploy_folder}/deploy.sh", "--pull"])),
                    3600))
            return result_steps
        if action.kind is FixKind.AIO_UPDATE:
            name = self._docker.aio_mastercontainer
            if not SAFE_NAME.match(name):
                raise FixError(f"not a valid container name: {name!r}")
            return [Step(("docker", "exec", "--env", "AUTOMATIC_UPDATES=1", "--env", "DAILY_BACKUP=0",
                          "--env", "CHECK_BACKUP=0", "--env", "STOP_CONTAINERS=1", "--env", "START_CONTAINERS=1",
                          name, "/daily-backup.sh"), 7200)]
        raise FixError(f"the kind {action.kind.value} has no command")

    def prepare(self, action: FixAction) -> list[Step]:
        """The commands of the action, from the current containers. Raise FixError."""
        try:
            needs_targets = action.kind in (FixKind.PULL_RECREATE, FixKind.REBUILD)
            targets = collect(self._runner) if needs_targets else []
        except (RuntimeError, ValueError) as exc:
            raise FixError(str(exc)) from exc
        return self.steps(action, targets)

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
            if action.kind is FixKind.APT_UPGRADE and step.argv[-1] == "/run/reboot-required":
                lines.append("A reboot is necessary." if result.ok else "No reboot is necessary.")
            else:
                lines.append(f"ok: {step.display}")
        return Outcome(True, "\n".join(lines))

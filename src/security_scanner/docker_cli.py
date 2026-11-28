"""Docker and the host through the Docker CLI and the Docker socket: for a host without hostops.

The Docker socket gives root on the host. The host commands of the fixes run in a short-lived privileged container
of this image, with nsenter in the namespaces of the host (PID 1).
"""
from __future__ import annotations

import json
import logging
import os
import posixpath
from pathlib import Path

from .host import (IMAGE_SOURCE, REBOOT_LINES, ComposeServices, ContainerInfo, ContainerRun, HostAccess, HostError,
                   ImageInfo, Step, StepResult)
from .jsonutil import as_dict, as_list, as_str, str_list
from .runner import CommandResult, CommandRunner

log = logging.getLogger(__name__)

APT_ENV = ["env", "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "NEEDRESTART_SUSPEND=1"]
APT_OPTIONS = ["-o", "DPkg::Lock::Timeout=900", "-o", "Dpkg::Options::=--force-confdef",
               "-o", "Dpkg::Options::=--force-confold"]
RUN_MARGIN_S = 300  # the wait of the runner after the timeout of a container


class DockerCliHost(HostAccess):
    """`self_image` runs the host commands. `cache` is the cache folder of the process, `host_cache` the same
    folder as a host path: the image tar files of a scan go there."""

    def __init__(self, runner: CommandRunner, self_image: str, cache: Path, host_cache: str,
                 uid: int | None = None, gid: int | None = None) -> None:
        self._runner = runner
        self._image = self_image
        self._cache = cache
        self._host_cache = host_cache
        self._uid = os.getuid() if uid is None else uid
        self._gid = os.getgid() if gid is None else gid

    # -- inventory ------------------------------------------------------------------------------

    def containers(self) -> list[ContainerInfo]:
        listed = self._runner.run(["docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}"])
        if not listed.ok:
            raise HostError(f"docker ps failed: {listed.tail()}")
        ids = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
        if not ids:
            return []
        inspected = self._runner.run(["docker", "container", "inspect", *ids])
        if not inspected.ok:
            raise HostError(f"docker container inspect failed: {inspected.tail()}")
        result: list[ContainerInfo] = []
        for item in as_list(json.loads(inspected.stdout), "containers"):
            container = as_dict(item, "container")
            config = as_dict(container.get("Config"), "Config")
            labels_raw = config.get("Labels")
            labels = as_dict(labels_raw, "Labels") if labels_raw is not None else {}
            result.append(ContainerInfo(
                name=as_str(container.get("Name"), "Name").lstrip("/"),
                image_ref=as_str(config.get("Image"), "Config.Image"),
                image_id=as_str(container.get("Image"), "Image"),
                labels={k: v for k, v in labels.items() if isinstance(v, str)},
                ports=tuple(published_ports(container)),
            ))
        return result

    def images(self, image_ids: list[str]) -> dict[str, ImageInfo]:
        if not image_ids:
            return {}
        images = self._runner.run(["docker", "image", "inspect", *image_ids])
        if not images.ok:
            raise HostError(f"docker image inspect failed: {images.tail()}")
        result: dict[str, ImageInfo] = {}
        for item in as_list(json.loads(images.stdout), "images"):
            image = as_dict(item, "image")
            image_id = as_str(image.get("Id"), "Id")
            result[image_id] = ImageInfo(image_id, tuple(str_list(image.get("RepoTags"), "RepoTags")),
                                         tuple(str_list(image.get("RepoDigests"), "RepoDigests")))
        return result

    # -- containers -----------------------------------------------------------------------------

    def run_argv(self, run: ContainerRun, archives: dict[str, str]) -> list[str]:
        """The `docker run` command. `archives`: the host path of the tar file of each image mount source."""
        owner = f"uid={self._uid},gid={self._gid}"
        argv = ["docker", "run", "--rm", "--read-only",
                "--user", f"{self._uid}:{self._gid}",
                "--security-opt", "no-new-privileges:true",
                "--cap-drop", "ALL",
                "--network", run.network]
        for path, mode in run.private_tmpfs:
            argv += ["--tmpfs", f"{path}:{owner},mode={mode}"]
        for name, value in run.env.items():
            argv += ["--env", f"{name}={value}"]
        for mount in run.mounts:
            source = archives.get(mount.source, mount.source)
            options = f"type=bind,source={source},target={mount.target}"
            if mount.read_only:
                options += ",readonly"
            if not mount.source.startswith(IMAGE_SOURCE):
                options += ",bind-recursive=disabled"  # only this file system, no mount below it (Docker 25 or newer)
            argv += ["--mount", options]
        for path in run.empty_tmpfs:
            argv += ["--mount", f"type=tmpfs,target={path},tmpfs-mode=0555"]
        return [*argv, run.image, *run.args]

    def run_container(self, run: ContainerRun) -> CommandResult:
        """`docker image save` writes each image mount source into the cache folder; the file goes after the run."""
        archives: dict[str, str] = {}
        saved: list[Path] = []
        try:
            for mount in run.mounts:
                if not mount.source.startswith(IMAGE_SOURCE) or mount.source in archives:
                    continue
                name = posixpath.basename(mount.target)
                path = self._cache / "images" / name
                path.parent.mkdir(parents=True, exist_ok=True)
                saved.append(path)
                result = self._runner.run(["docker", "image", "save", "-o", str(path),
                                           mount.source[len(IMAGE_SOURCE):]], timeout=3600)
                if not result.ok:
                    return CommandResult(result.argv, result.returncode, "",
                                         f"docker image save failed: {result.tail()}")
                archives[mount.source] = f"{self._host_cache}/images/{name}"
            return self._runner.run(self.run_argv(run, archives), timeout=run.timeout_s + RUN_MARGIN_S)
        finally:
            for path in saved:
                path.unlink(missing_ok=True)

    def read_container_file(self, container: str, path: str) -> CommandResult:
        return self._runner.run(["docker", "exec", container, "cat", path], timeout=60)

    # -- fixes ----------------------------------------------------------------------------------

    def _root(self, fix_id: str, command: list[str]) -> list[str]:
        """A command in the namespaces of the host, as root."""
        return ["docker", "run", "--rm", "--privileged", "--pid=host", "--network=host",
                "--name", f"security_scanner-fix-{fix_id[:12]}", "--entrypoint", "nsenter",
                self._image, "--target", "1", "--mount", "--uts", "--ipc", "--net", "--pid", "--", *command]

    def _step(self, fix_id: str, command: list[str], timeout: float, check: bool = True,
              meaning: tuple[str, str] | None = None) -> Step:
        """`meaning`: the report line for the return code 0 and for another return code."""
        argv = self._root(fix_id, command)

        def run() -> StepResult:
            result = self._runner.run(argv, timeout=timeout)
            output = result.stderr.strip() or result.stdout.strip()
            lines = (meaning[0] if result.ok else meaning[1],) if meaning is not None else ()
            return StepResult(result.returncode, output, lines)

        return Step(display="on host (root): " + " ".join(command), run=run, check=check)

    def _reboot(self, fix_id: str) -> Step:
        return self._step(fix_id, ["test", "-f", "/run/reboot-required"], 120, check=False,
                          meaning=(REBOOT_LINES[1], REBOOT_LINES[0]))

    def upgrade_steps(self, fix_id: str, packages: tuple[str, ...], autoremove: bool) -> list[Step]:
        steps = [
            self._step(fix_id, [*APT_ENV, "apt-get", "update", "-q"], 1800),
            self._step(fix_id, [*APT_ENV, "apt-get", "install", "-y", "-q", "--only-upgrade", *APT_OPTIONS,
                                *packages], 3600),
        ]
        if autoremove:
            steps.append(self._autoremove(fix_id))
        return [*steps, self._reboot(fix_id)]

    def _autoremove(self, fix_id: str) -> Step:
        return self._step(fix_id, [*APT_ENV, "apt-get", "autoremove", "--purge", "-y", "-q", *APT_OPTIONS], 1800)

    def autoremove_steps(self, fix_id: str) -> list[Step]:
        return [self._autoremove(fix_id), self._reboot(fix_id)]

    def compose_steps(self, fix_id: str, project: ComposeServices) -> list[Step]:
        base = ["docker", "compose", "--project-name", project.project, "--project-directory", project.working_dir]
        for file in project.config_files:
            base += ["--file", file]
        return [self._step(fix_id, [*base, "pull", *project.services], 3600),
                self._step(fix_id, [*base, "up", "-d", "--no-deps", *project.services], 1800)]


def published_ports(container: dict[str, object]) -> list[str]:
    """The ports of an inspected container on the host, e.g. 0.0.0.0:4096, or "host network"."""
    host_config = container.get("HostConfig")
    if isinstance(host_config, dict) and host_config.get("NetworkMode") == "host":
        return ["host network"]
    settings = container.get("NetworkSettings")
    ports = settings.get("Ports") if isinstance(settings, dict) else None
    result: list[str] = []
    if isinstance(ports, dict):
        for bindings in ports.values():
            for binding in bindings if isinstance(bindings, list) else []:
                if isinstance(binding, dict):
                    ip, port = binding.get("HostIp"), binding.get("HostPort")
                    if isinstance(ip, str) and isinstance(port, str) and port:
                        result.append(f"{ip or '0.0.0.0'}:{port}")
    return result

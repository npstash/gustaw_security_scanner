"""Docker and the host through the host operation service hostops and its client library.

The container of the scanner has no Docker CLI, no Docker socket and no privileged container. The client of hostops
sends each request to the Unix socket of hostops.

The methods of the scanner:

- inventory: ``containers.list`` and ``images.list``;
- Trivy: ``containers.run``; an image mount source ``image:<id>`` gives the image as a tar file;
- exposure: ``containers.read_file``;
- fixes: ``packages.upgrade``, ``packages.autoremove`` and ``compose.update_services``.
"""
from __future__ import annotations

import logging
from collections.abc import Callable, Mapping

from gustaw_hostops_client import HostOps, HostOpsError, JobResult, Mount, PackageJobResult, RunSpec

from .host import (REBOOT_LINES, ComposeServices, ContainerInfo, ContainerRun, HostAccess, HostError, ImageInfo,
                   Step, StepResult)
from .runner import CommandResult

log = logging.getLogger(__name__)

ERROR_CODE = 125  # the return code of a request that hostops refused or could not do


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _labels(value: object) -> dict[str, str]:
    if not isinstance(value, Mapping):
        return {}
    return {str(k): v for k, v in value.items() if isinstance(v, str)}


def container_info(item: object) -> ContainerInfo:
    """A ContainerInfo from one item of containers.list: the list format of the Docker Engine API.

    The field ``Image`` holds the image ID, not the reference, if the reference now names another image. Then
    ``image_ref`` is empty, and the inventory takes a name of the image.
    """
    if not isinstance(item, Mapping):
        raise HostError("containers.list: an item is not an object")
    names = [n for n in _texts(item.get("Names"))]
    # A name with a second slash is a link alias of another container.
    own = [n.lstrip("/") for n in names if "/" not in n.lstrip("/")]
    name = own[0] if own else _text(item.get("Id"))[:12]
    image_id = _text(item.get("ImageID"))
    image_ref = _text(item.get("Image"))
    if image_ref == image_id or image_ref.startswith("sha256:"):
        image_ref = ""
    host_config = item.get("HostConfig")
    ports: list[str] = []
    if isinstance(host_config, Mapping) and host_config.get("NetworkMode") == "host":
        ports = ["host network"]
    else:
        raw_ports = item.get("Ports")
        for port in raw_ports if isinstance(raw_ports, (list, tuple)) else []:
            if isinstance(port, Mapping):
                public = port.get("PublicPort")
                if isinstance(public, int) and not isinstance(public, bool) and public > 0:
                    ports.append(f"{_text(port.get('IP')) or '0.0.0.0'}:{public}")
    return ContainerInfo(name=name, image_ref=image_ref, image_id=image_id, labels=_labels(item.get("Labels")),
                         ports=tuple(ports))


def _texts(value: object) -> tuple[str, ...]:
    return tuple(v for v in value if isinstance(v, str)) if isinstance(value, (list, tuple)) else ()


class HostopsHost(HostAccess):
    def __init__(self, client: HostOps) -> None:
        self._client = client

    def containers(self) -> list[ContainerInfo]:
        try:
            result = self._client.containers_list()
        except HostOpsError as exc:
            raise HostError(str(exc)) from None
        return [container_info(item) for item in result]

    def images(self, image_ids: list[str]) -> dict[str, ImageInfo]:
        try:
            result = self._client.images_list()
        except HostOpsError as exc:
            raise HostError(str(exc)) from None
        wanted = set(image_ids)
        images: dict[str, ImageInfo] = {}
        for item in result:
            image_id = item.get("Id")
            if isinstance(image_id, str) and image_id in wanted:
                images[image_id] = ImageInfo(image_id, _texts(item.get("RepoTags")), _texts(item.get("RepoDigests")),
                                             _labels(item.get("Labels")))
        return images

    def run_container(self, run: ContainerRun) -> CommandResult:
        """The container runs as the UID and the GID of the scanner: the default of hostops."""
        spec = RunSpec(image=run.image, network=run.network, env=dict(run.env),
                       tmpfs=[path for path, _ in run.private_tmpfs] + list(run.empty_tmpfs),
                       mounts=[Mount(source=m.source, target=m.target, mode="ro" if m.read_only else "rw")
                               for m in run.mounts],
                       args=list(run.args), timeout_s=run.timeout_s)
        argv = ("hostops", "containers.run", run.image)
        try:
            output = self._client.containers_run_output(spec)
        except HostOpsError as exc:
            return CommandResult(argv, ERROR_CODE, "", str(exc))
        return CommandResult(argv, output.exit_code, output.stdout.decode("utf-8", "replace"),
                             output.stderr.decode("utf-8", "replace"))

    def read_container_file(self, container: str, path: str) -> CommandResult:
        argv = ("hostops", "containers.read_file", container, path)
        try:
            data = self._client.containers_read_file(container, path)
        except HostOpsError as exc:
            return CommandResult(argv, ERROR_CODE, "", str(exc))
        return CommandResult(argv, 0, data.decode("utf-8", "replace"), "")

    @staticmethod
    def _job(call: Callable[[], JobResult], display: str, report_reboot: bool) -> Step:
        """A host job of hostops: its exit code, its output and, for apt, if a reboot is necessary."""

        def run() -> StepResult:
            try:
                result = call()
            except HostOpsError as exc:
                return StepResult(ERROR_CODE, str(exc))
            if result.exit_code != 0 or not report_reboot:
                return StepResult(result.exit_code, result.output)
            reboot = isinstance(result, PackageJobResult) and result.reboot_required
            return StepResult(0, result.output, (f"ok: {display}", REBOOT_LINES[1] if reboot else REBOOT_LINES[0]))

        return Step(display=display, run=run)

    def upgrade_steps(self, packages: tuple[str, ...], autoremove: bool) -> list[Step]:
        steps = [self._job(lambda: self._client.packages_upgrade(packages),
                           "hostops packages.upgrade: apt-get update, then apt-get install --only-upgrade "
                           + " ".join(packages), report_reboot=not autoremove)]
        if autoremove:
            steps += self.autoremove_steps()
        return steps

    def autoremove_steps(self) -> list[Step]:
        return [self._job(self._client.packages_autoremove,
                          "hostops packages.autoremove: apt-get autoremove --purge -y", report_reboot=True)]

    def compose_steps(self, project: ComposeServices) -> list[Step]:
        """hostops finds the folder and the compose files of the project itself, from the labels of its containers."""
        services = " ".join(project.services)
        return [self._job(lambda: self._client.compose_update_services(project.project, project.services),
                          f"hostops compose.update_services: project {project.project}, services {services} "
                          f"(docker compose pull, then up --detach --no-deps)", report_reboot=False)]

"""Docker and the host for the scanner: the interface, and the data that its implementations give.

Two implementations exist:

- hostops.HostopsHost: the host operation service hostops of the host (project gustaw_vaultkeeper). The container
  has no Docker socket.
- docker_cli.DockerCliHost: the Docker CLI with the Docker socket, for a host without hostops.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field

from .runner import CommandResult

IMAGE_SOURCE = "image:"  # a mount source image:<image ID>: the image as a tar file of `docker image save`


class HostError(RuntimeError):
    """Docker or the host operation service cannot give the data."""


@dataclass(frozen=True)
class ContainerInfo:
    """One container of the host, running or stopped."""

    name: str
    image_ref: str  # the reference of the container, e.g. ollama/ollama:latest; empty if Docker gives only the ID
    image_id: str
    labels: dict[str, str]
    ports: tuple[str, ...]  # the published ports, e.g. 0.0.0.0:4096, or "host network"


@dataclass(frozen=True)
class ImageInfo:
    id: str
    repo_tags: tuple[str, ...]
    repo_digests: tuple[str, ...]


@dataclass(frozen=True)
class Mount:
    source: str  # a host path, or image:<image ID>
    target: str
    read_only: bool = True


@dataclass(frozen=True)
class ContainerRun:
    """A short-lived container, e.g. Trivy. Its entrypoint is the entrypoint of the image."""

    image: str
    args: tuple[str, ...]
    env: dict[str, str]
    network: str
    mounts: tuple[Mount, ...]
    private_tmpfs: tuple[tuple[str, str], ...]  # (path, mode): a tmpfs that the process writes, e.g. HOME and /tmp
    empty_tmpfs: tuple[str, ...]  # an empty tmpfs that hides a path, e.g. a path of the host root
    timeout_s: int


@dataclass(frozen=True)
class StepResult:
    returncode: int
    output: str  # the end of the output, for a report
    lines: tuple[str, ...] = ()  # the report lines of a step that did not fail; empty: "ok: <display>"

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def tail(self, count: int = 15) -> str:
        return "\n".join(self.output.strip().splitlines()[-count:])


@dataclass(frozen=True)
class Step:
    """One command of a fix. `run` does it and waits."""

    display: str  # the command for a report
    run: Callable[[], StepResult] = field(compare=False, repr=False)
    check: bool = True  # false: a non-zero return code is a result, not an error

    def report(self, result: StepResult) -> tuple[str, ...]:
        """The output lines of a step that did not fail."""
        return result.lines or (f"ok: {self.display}",)


@dataclass(frozen=True)
class ComposeServices:
    """The services of one Compose project, from the Compose labels of the containers."""

    project: str
    working_dir: str
    config_files: tuple[str, ...]
    services: tuple[str, ...]


REBOOT_LINES = ("No reboot is necessary.", "A reboot is necessary.")


class HostAccess(ABC):
    """Docker and the host. Each value of a fix is checked before it gets here."""

    @abstractmethod
    def containers(self) -> list[ContainerInfo]:
        """Each container of the host, also the stopped ones. Raise HostError."""

    @abstractmethod
    def images(self, image_ids: list[str]) -> dict[str, ImageInfo]:
        """The images with these IDs, by ID. Raise HostError."""

    @abstractmethod
    def run_container(self, run: ContainerRun) -> CommandResult:
        """Run the container and wait. A refusal or an error is a result with a non-zero return code."""

    @abstractmethod
    def read_container_file(self, container: str, path: str) -> CommandResult:
        """The content of a file in a running container, as stdout."""

    @abstractmethod
    def upgrade_steps(self, fix_id: str, packages: tuple[str, ...], autoremove: bool) -> list[Step]:
        """apt-get update and the upgrade of the packages; with `autoremove`, then apt-get autoremove --purge.

        The last step reports if a reboot is necessary.
        """

    @abstractmethod
    def autoremove_steps(self, fix_id: str) -> list[Step]:
        """apt-get autoremove --purge: the packages that apt marks as removable, the old kernels included.

        The last step reports if a reboot is necessary.
        """

    @abstractmethod
    def compose_steps(self, fix_id: str, project: ComposeServices) -> list[Step]:
        """docker compose pull, then up, of the services of one project."""

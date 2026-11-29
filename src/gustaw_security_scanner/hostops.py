"""Docker and the host through the host operation service hostops (project gustaw_vaultkeeper).

The container of the scanner has no Docker CLI, no Docker socket and no privileged container. Each request is
one JSON line on the Unix socket of hostops, on its own connection. Each answer is one JSON line (DESIGN 8.2 of
gustaw_vaultkeeper): ``{"ok": true, "result": ...}``, or ``{"ok": false, "error": "not-granted | invalid-request |
failed"}``. run-container sends the frames ``{"stream": "stdout | stderr", "data": <base64>}``, then
``{"ok": true, "exit_code": <code>}``.

The operations of the scanner:

- inventory: ``list-containers`` and ``list-images``;
- Trivy: ``run-container``; an image mount source ``image:<id>`` gives the image as a tar file;
- exposure: ``read-container-file``;
- fixes: ``upgrade-packages``, ``autoremove-packages`` and ``update-compose-services``.
"""
from __future__ import annotations

import base64
import binascii
import json
import logging
import socket
import time
from typing import BinaryIO

from .host import (REBOOT_LINES, ComposeServices, ContainerInfo, ContainerRun, HostAccess, HostError, ImageInfo,
                   Step, StepResult)
from .runner import CommandResult

log = logging.getLogger(__name__)

LINE_MAX = 64 * 1024 * 1024  # the largest answer line, e.g. list-containers of a large host
CONNECT_TIMEOUT_S = 10.0
LIST_TIMEOUT_S = 60.0  # list-containers, list-images and read-container-file
MARGIN_S = 300  # the wait of the client after the time limit of hostops
JOB_TIMEOUT_S = 3600  # JOB_TIMEOUT_S of hostops: the time limit of one transient unit
ERROR_CODE = 125  # the return code of a request that hostops refused or could not do


class HostopsError(HostError):
    """hostops answered with an error, or the connection failed. ``code`` is the error of hostops, if any."""

    def __init__(self, op: str, detail: str, code: str = "") -> None:
        super().__init__(f"{op}: {detail}")
        self.code = code


def _answer(line: bytes, op: str) -> dict[str, object]:
    if not line.endswith(b"\n"):
        raise HostopsError(op, "hostops gave no complete answer")
    try:
        value: object = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError):
        raise HostopsError(op, "the answer of hostops is not JSON") from None
    if not isinstance(value, dict):
        raise HostopsError(op, "the answer of hostops is not an object")
    return {str(k): v for k, v in value.items()}


def _check_ok(answer: dict[str, object], op: str) -> None:
    if answer.get("ok") is not True:
        error = answer.get("error")
        code = error if isinstance(error, str) else "an error"
        raise HostopsError(op, f"hostops answered {code}", code)


class HostopsClient:
    """The JSON lines protocol of hostops on its Unix socket."""

    def __init__(self, socket_path: str) -> None:
        self.socket_path = socket_path

    def _connect(self, op: str) -> socket.socket:
        conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        conn.settimeout(CONNECT_TIMEOUT_S)
        try:
            conn.connect(self.socket_path)
        except OSError as exc:
            conn.close()
            raise HostopsError(op, f"hostops at {self.socket_path} is not reachable: {exc}") from None
        return conn

    @staticmethod
    def _send(conn: socket.socket, request: dict[str, object]) -> None:
        conn.sendall(json.dumps(request, separators=(",", ":")).encode() + b"\n")

    @staticmethod
    def _line(lines: BinaryIO, op: str) -> bytes:
        line = lines.readline(LINE_MAX + 1)
        if len(line) > LINE_MAX:
            raise HostopsError(op, "the answer of hostops is too long")
        return line

    def request(self, request: dict[str, object], timeout: float) -> object:
        """Send one request and give the ``result`` of the answer. Raise HostopsError."""
        op = str(request["op"])
        with self._connect(op) as conn:
            try:
                conn.settimeout(timeout)
                self._send(conn, request)
                with conn.makefile("rb") as lines:
                    answer = _answer(self._line(lines, op), op)
            except OSError as exc:  # socket.timeout is an OSError
                raise HostopsError(op, f"the connection to hostops failed: {exc}") from None
        _check_ok(answer, op)
        return answer.get("result")

    def stream(self, request: dict[str, object], timeout: float) -> tuple[int, bytes, bytes]:
        """Send a run-container request. Give the exit code, stdout and stderr. Raise HostopsError.

        ``timeout`` is the longest wait for one line and for the whole stream: a container can be silent until its end.
        """
        op = str(request["op"])
        stdout, stderr = bytearray(), bytearray()
        deadline = time.monotonic() + timeout
        with self._connect(op) as conn:
            try:
                conn.settimeout(timeout)
                self._send(conn, request)
                with conn.makefile("rb") as lines:
                    while True:
                        if time.monotonic() > deadline:
                            raise HostopsError(op, f"no end of the stream in {timeout} s")
                        answer = _answer(self._line(lines, op), op)
                        stream, data = answer.get("stream"), answer.get("data")
                        if stream is None:
                            break
                        if not isinstance(data, str):
                            raise HostopsError(op, "a frame of hostops has no data")
                        try:
                            chunk = base64.b64decode(data, validate=True)
                        except binascii.Error:
                            raise HostopsError(op, "a frame of hostops is not base64") from None
                        (stderr if stream == "stderr" else stdout).extend(chunk)
            except OSError as exc:
                raise HostopsError(op, f"the stream of hostops failed: {exc}") from None
        _check_ok(answer, op)
        code = answer.get("exit_code")
        if not isinstance(code, int) or isinstance(code, bool):
            raise HostopsError(op, "hostops gave no exit code")
        return code, bytes(stdout), bytes(stderr)


def _text(value: object) -> str:
    return value if isinstance(value, str) else ""


def _labels(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): v for k, v in value.items() if isinstance(v, str)}


def container_info(item: object) -> ContainerInfo:
    """A ContainerInfo from one item of list-containers: the list format of the Docker Engine API.

    The field ``Image`` holds the image ID, not the reference, if the reference now names another image. Then
    ``image_ref`` is empty, and the inventory takes a name of the image.
    """
    if not isinstance(item, dict):
        raise HostError("list-containers: an item is not an object")
    names = [n for n in item.get("Names") or [] if isinstance(n, str)]
    # A name with a second slash is a link alias of another container.
    own = [n.lstrip("/") for n in names if "/" not in n.lstrip("/")]
    name = own[0] if own else _text(item.get("Id"))[:12]
    image_id = _text(item.get("ImageID"))
    image_ref = _text(item.get("Image"))
    if image_ref == image_id or image_ref.startswith("sha256:"):
        image_ref = ""
    host_config = item.get("HostConfig")
    ports: list[str] = []
    if isinstance(host_config, dict) and host_config.get("NetworkMode") == "host":
        ports = ["host network"]
    else:
        for port in item.get("Ports") or []:
            if isinstance(port, dict):
                public = port.get("PublicPort")
                if isinstance(public, int) and not isinstance(public, bool) and public > 0:
                    ports.append(f"{_text(port.get('IP')) or '0.0.0.0'}:{public}")
    return ContainerInfo(name=name, image_ref=image_ref, image_id=image_id, labels=_labels(item.get("Labels")),
                         ports=tuple(ports))


def _texts(value: object) -> tuple[str, ...]:
    return tuple(v for v in value if isinstance(v, str)) if isinstance(value, list) else ()


class HostopsHost(HostAccess):
    def __init__(self, socket_path: str) -> None:
        self._client = HostopsClient(socket_path)

    def containers(self) -> list[ContainerInfo]:
        result = self._client.request({"op": "list-containers"}, LIST_TIMEOUT_S)
        if not isinstance(result, list):
            raise HostError("list-containers: hostops gave no list")
        return [container_info(item) for item in result]

    def images(self, image_ids: list[str]) -> dict[str, ImageInfo]:
        result = self._client.request({"op": "list-images"}, LIST_TIMEOUT_S)
        if not isinstance(result, list):
            raise HostError("list-images: hostops gave no list")
        wanted = set(image_ids)
        images: dict[str, ImageInfo] = {}
        for item in result:
            if isinstance(item, dict) and item.get("Id") in wanted:
                image_id = str(item["Id"])
                images[image_id] = ImageInfo(image_id, _texts(item.get("RepoTags")), _texts(item.get("RepoDigests")),
                                             _labels(item.get("Labels")))
        return images

    def run_container(self, run: ContainerRun) -> CommandResult:
        """The container runs as the UID and the GID of the scanner: the default of hostops."""
        request: dict[str, object] = {
            "op": "run-container",
            "image": run.image,
            "network": run.network,
            "env": dict(run.env),
            "tmpfs": [path for path, _ in run.private_tmpfs] + list(run.empty_tmpfs),
            "mounts": [{"source": m.source, "target": m.target, "mode": "ro" if m.read_only else "rw"}
                       for m in run.mounts],
            "args": list(run.args),
            "timeout_s": run.timeout_s,
        }
        argv = ("hostops", "run-container", run.image)
        try:
            code, stdout, stderr = self._client.stream(request, run.timeout_s + MARGIN_S)
        except HostopsError as exc:
            return CommandResult(argv, ERROR_CODE, "", str(exc))
        return CommandResult(argv, code, stdout.decode("utf-8", "replace"), stderr.decode("utf-8", "replace"))

    def read_container_file(self, container: str, path: str) -> CommandResult:
        argv = ("hostops", "read-container-file", container, path)
        try:
            result = self._client.request({"op": "read-container-file", "container": container, "path": path},
                                          LIST_TIMEOUT_S)
            data = result.get("data") if isinstance(result, dict) else None
            if not isinstance(data, str):
                raise HostopsError("read-container-file", "hostops gave no data")
            text = base64.b64decode(data, validate=True).decode("utf-8", "replace")
        except (HostopsError, binascii.Error) as exc:
            return CommandResult(argv, ERROR_CODE, "", str(exc))
        return CommandResult(argv, 0, text, "")

    def _job(self, request: dict[str, object], display: str, timeout: float, report_reboot: bool) -> Step:
        """A host job of hostops: one result with exit_code, output and, for apt, reboot_required."""
        op = str(request["op"])

        def run() -> StepResult:
            try:
                result = self._client.request(request, timeout)
            except HostopsError as exc:
                return StepResult(ERROR_CODE, str(exc))
            if not isinstance(result, dict) or not isinstance(result.get("exit_code"), int):
                return StepResult(ERROR_CODE, f"{op}: hostops gave no exit code")
            code = int(result["exit_code"])
            output = _text(result.get("output"))
            if code != 0 or not report_reboot:
                return StepResult(code, output)
            reboot = result.get("reboot_required")
            if not isinstance(reboot, bool):
                return StepResult(ERROR_CODE, f"{op}: hostops gave no reboot_required")
            return StepResult(0, output, (f"ok: {display}", REBOOT_LINES[1] if reboot else REBOOT_LINES[0]))

        return Step(display=display, run=run)

    def upgrade_steps(self, packages: tuple[str, ...], autoremove: bool) -> list[Step]:
        steps = [self._job({"op": "upgrade-packages", "packages": list(packages)},
                           "hostops upgrade-packages: apt-get update, then apt-get install --only-upgrade "
                           + " ".join(packages), JOB_TIMEOUT_S + MARGIN_S, report_reboot=not autoremove)]
        if autoremove:
            steps += self.autoremove_steps()
        return steps

    def autoremove_steps(self) -> list[Step]:
        return [self._job({"op": "autoremove-packages"}, "hostops autoremove-packages: apt-get autoremove --purge -y",
                          JOB_TIMEOUT_S + MARGIN_S, report_reboot=True)]

    def compose_steps(self, project: ComposeServices) -> list[Step]:
        """hostops finds the folder and the compose files of the project itself, from the labels of its containers."""
        services = " ".join(project.services)
        return [self._job({"op": "update-compose-services", "project": project.project,
                           "services": list(project.services)},
                          f"hostops update-compose-services: project {project.project}, services {services} "
                          f"(docker compose pull, then up --detach)", JOB_TIMEOUT_S * 2 + MARGIN_S,
                          report_reboot=False)]

"""A fake hostops for the tests of the scanner, on a Unix socket in a thread.

The request and answer lines have the shapes of DESIGN 8.2 of gustaw_vaultkeeper:

- ``list-containers`` and ``list-images`` give ``{"ok": true, "result": [<Docker list item without Env>]}``;
- ``run-container`` gives frames ``{"stream": "stdout | stderr", "data": <base64>}``, then
  ``{"ok": true, "exit_code": <code>}``;
- ``read-container-file`` gives ``{"ok": true, "result": {"data": <base64>}}``;
- ``upgrade-packages`` and ``autoremove-packages`` give ``{"ok": true, "result": {"exit_code", "output",
  "reboot_required"}}``; ``update-compose-services`` gives ``{"exit_code", "output"}``;
- a refusal is ``{"ok": false, "error": "not-granted | invalid-request | failed"}``.

The socket path is relative: a Unix socket path has a maximum of about 100 characters. Start the fake in the
temp folder of the test (monkeypatch.chdir).
"""
from __future__ import annotations

import base64
import json
import socket
import threading
from collections.abc import Callable
from dataclasses import dataclass, field

Request = dict[str, object]
RunReply = Callable[[Request], tuple[list[tuple[str, bytes]], int]]


def _empty_run(request: Request) -> tuple[list[tuple[str, bytes]], int]:
    return [], 0


@dataclass
class FakeHostops:
    socket_path: str = "hostops.sock"
    containers: list[dict[str, object]] = field(default_factory=list)
    images: list[dict[str, object]] = field(default_factory=list)
    files: dict[tuple[str, str], bytes] = field(default_factory=dict)  # (container, path) -> content
    run: RunReply = _empty_run
    job_exit_code: int = 0
    reboot_required: bool = False
    refused: set[str] = field(default_factory=set)  # the operations that get not-granted
    requests: list[Request] = field(default_factory=list)
    _server: socket.socket | None = None
    _thread: threading.Thread | None = None
    _stopped: threading.Event = field(default_factory=threading.Event)

    def start(self) -> None:
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(self.socket_path)
        server.listen(8)
        self._server = server
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stopped.set()
        if self._thread is not None:
            self._thread.join(5)
        if self._server is not None:
            self._server.close()

    def _serve(self) -> None:
        server = self._server
        if server is None:
            return
        server.settimeout(0.05)
        while not self._stopped.is_set():
            try:
                conn, _ = server.accept()
            except TimeoutError:
                continue
            except OSError:
                return
            conn.settimeout(None)
            with conn:
                with conn.makefile("rb") as lines:
                    line = lines.readline()
                request = json.loads(line)
                self.requests.append(request)
                for answer in self._answers(request):
                    conn.sendall(json.dumps(answer).encode() + b"\n")

    def _answers(self, request: Request) -> list[dict[str, object]]:
        op = str(request.get("op"))
        if op in self.refused:
            return [{"ok": False, "error": "not-granted"}]
        if op == "list-containers":
            return [{"ok": True, "result": self.containers}]
        if op == "list-images":
            return [{"ok": True, "result": self.images}]
        if op == "read-container-file":
            data = self.files.get((str(request.get("container")), str(request.get("path"))))
            if data is None:
                return [{"ok": False, "error": "not-granted"}]
            return [{"ok": True, "result": {"data": base64.b64encode(data).decode()}}]
        if op == "run-container":
            frames, code = self.run(request)
            answers: list[dict[str, object]] = [{"stream": stream, "data": base64.b64encode(data).decode()}
                                                for stream, data in frames]
            return [*answers, {"ok": True, "exit_code": code}]
        if op in ("upgrade-packages", "autoremove-packages"):
            return [{"ok": True, "result": {"exit_code": self.job_exit_code, "output": "done\n",
                                            "reboot_required": self.reboot_required}}]
        if op == "update-compose-services":
            return [{"ok": True, "result": {"exit_code": self.job_exit_code, "output": "done\n"}}]
        return [{"ok": False, "error": "invalid-request"}]


def list_container(name: str, image_id: str, image: str, project: str = "", service: str = "",
                   ports: list[dict[str, object]] | None = None, network_mode: str = "bridge") -> dict[str, object]:
    """One item of list-containers, in the list format of the Docker Engine API."""
    labels: dict[str, str] = {}
    if project:
        labels = {"com.docker.compose.project": project, "com.docker.compose.service": service,
                  "com.docker.compose.project.working_dir": f"/home/u/containers/{project}",
                  "com.docker.compose.project.config_files": f"/home/u/containers/{project}/compose.yaml"}
    return {"Id": name * 4, "Names": [f"/{name}"], "Image": image, "ImageID": image_id, "Labels": labels,
            "State": "running", "Ports": ports or [], "Mounts": [], "HostConfig": {"NetworkMode": network_mode}}

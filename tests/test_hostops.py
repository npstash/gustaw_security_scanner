"""The hostops implementation of the host access, against a fake hostops; the grants file and the compose files."""
from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
import yaml
from fake_hostops import FakeHostops, Request, list_container
from fakes import settings, trivy_report

from gustaw_security_scanner.config import Folders
from gustaw_security_scanner.executor import Executor
from gustaw_security_scanner.exposure import annotate
from gustaw_security_scanner.hostops import HostopsHost
from gustaw_security_scanner.inventory import collect
from gustaw_security_scanner.models import ActionStatus, FixAction, FixKind, Impact, Risk, ScanMethod, Target, TargetKind
from gustaw_security_scanner.trivy import TrivyScanner

PROJECT = Path(__file__).resolve().parent.parent
HOST_CACHE_HOME = "/home/gustaw/.cache"
DIGEST = "sha256:" + "1" * 64
LOCAL_ID = "sha256:" + "2" * 64
BASE = "ubuntu:26.04@sha256:" + "d" * 64
HOST = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeHostops]:
    monkeypatch.chdir(tmp_path)
    hostops = FakeHostops()
    hostops.start()
    yield hostops
    hostops.stop()


def folders(tmp_path: Path) -> Folders:
    return Folders(tmp_path / "c", tmp_path / "d", tmp_path / "s", tmp_path / "k",
                   f"{HOST_CACHE_HOME}/gustaw_security_scanner-trivy")


def action(kind: FixKind, packages: tuple[str, ...] = (), targets: tuple[str, ...] = ("host",)) -> FixAction:
    return FixAction(id="a1" * 8, run_id="r1", key="k", kind=kind, target_ids=targets, packages=packages,
                     risk=Risk.HIGH, impact=Impact.MEDIUM, summary="s", effect="e", manual_steps=(), finding_keys=(),
                     status=ActionStatus.APPROVED)


def inventory(fake: FakeHostops) -> None:
    fake.containers = [
        list_container("ollama", DIGEST, "ollama/ollama", "ollama", "ollama",
                       ports=[{"IP": "0.0.0.0", "PrivatePort": 11434, "PublicPort": 11434, "Type": "tcp"},
                              {"PrivatePort": 9999, "Type": "tcp"}]),
        # The tag of the image now names another image: Docker gives the image ID in "Image".
        list_container("app", LOCAL_ID, LOCAL_ID, "app", "web", network_mode="host"),
    ]
    fake.containers[1]["Names"] = ["/app", "/other/alias"]
    fake.images = [{"Id": DIGEST, "RepoTags": ["ollama/ollama:latest"], "RepoDigests": [f"ollama/ollama@{DIGEST}"]},
                   {"Id": LOCAL_ID, "RepoTags": ["app:abc123"], "RepoDigests": [],
                    "Labels": {"gustaw.base.image": BASE}},
                   {"Id": "sha256:" + "9" * 64, "RepoTags": ["unused:1"], "RepoDigests": []}]


def test_inventory_from_list_containers_and_list_images(fake: FakeHostops) -> None:
    inventory(fake)
    targets = {t.name: t for t in collect(HostopsHost(fake.socket_path))}
    assert set(targets) == {"host", "ollama/ollama", "app:abc123"}
    ollama = targets["ollama/ollama"]
    assert ollama.method is ScanMethod.REMOTE and ollama.digest_ref == f"ollama/ollama@{DIGEST}"
    assert ollama.ports == ("0.0.0.0:11434",) and ollama.containers == ("ollama",)
    assert ollama.compose[0].project == "ollama" and ollama.compose[0].working_dir == "/home/u/containers/ollama"
    app = targets["app:abc123"]
    assert app.method is ScanMethod.ARCHIVE and app.image_id == LOCAL_ID and app.ports == ("host network",)
    assert app.containers == ("app",)
    assert app.base_image == BASE and ollama.base_image == ""  # the label gustaw.base.image of list-images
    assert [r["op"] for r in fake.requests] == ["list-containers", "list-images"]


def test_trivy_runs_through_run_container(fake: FakeHostops, tmp_path: Path) -> None:
    def run(request: Request) -> tuple[list[tuple[str, bytes]], int]:
        report = trivy_report(("CVE-1", "openssl", "1", "2", "HIGH")).encode()
        return [("stderr", b"warning\n"), ("stdout", report[:10]), ("stdout", report[10:])], 0

    fake.run = run
    scanner = TrivyScanner(HostopsHost(fake.socket_path), settings().trivy, folders(tmp_path))
    result = scanner.scan(HOST)
    assert result.ok and [f.package for f in result.findings] == ["openssl"]
    [request] = fake.requests
    assert request["op"] == "run-container" and request["network"] == "bridge" and request["timeout_s"] == 3600
    assert str(request["image"]).startswith("aquasec/trivy:0.76.2@sha256:") and "user" not in request
    assert request["mounts"] == [
        {"source": f"{HOST_CACHE_HOME}/gustaw_security_scanner-trivy", "target": "/home/trivy/.cache/trivy",
         "mode": "rw"},
        {"source": "/", "target": "/host", "mode": "ro"}]
    assert request["tmpfs"] == ["/home/trivy", "/tmp", "/host/home", "/host/var/lib/docker"]
    assert request["env"] == {"HOME": "/home/trivy"}
    args = request["args"]
    assert isinstance(args, list) and args[0] == "rootfs" and args[-1] == "/host"


def test_a_local_image_is_an_image_mount(fake: FakeHostops, tmp_path: Path) -> None:
    fake.run = lambda request: ([("stdout", trivy_report().encode())], 0)
    target = Target(id="image-app", kind=TargetKind.IMAGE, name="app:1", method=ScanMethod.ARCHIVE, image_id=LOCAL_ID)
    assert TrivyScanner(HostopsHost(fake.socket_path), settings().trivy, folders(tmp_path)).scan(target).ok
    mounts = fake.requests[0]["mounts"]
    assert isinstance(mounts, list) and mounts[1] == {"source": f"image:{LOCAL_ID}", "target": "/images/image-app.tar",
                                                      "mode": "ro"}
    args = fake.requests[0]["args"]
    assert isinstance(args, list) and args[:3] == ["image", "--input", "/images/image-app.tar"]


def test_a_refused_scan_is_a_failed_target(fake: FakeHostops, tmp_path: Path) -> None:
    fake.refused = {"run-container"}
    result = TrivyScanner(HostopsHost(fake.socket_path), settings().trivy, folders(tmp_path)).scan(HOST)
    assert not result.ok and "not-granted" in result.error


def test_the_exposure_reads_the_caddyfile(fake: FakeHostops) -> None:
    fake.files[("caddy", "/etc/caddy/Caddyfile")] = b"a.example.org {\n\treverse_proxy host.docker.internal:11434\n}\n"
    target = Target(id="i", kind=TargetKind.IMAGE, name="o", method=ScanMethod.REMOTE, ports=("0.0.0.0:11434",))
    [found] = annotate([target], HostopsHost(fake.socket_path), settings().exposure)
    assert found.exposure.startswith("public via the reverse proxy: a.example.org")
    assert fake.requests[-1] == {"op": "read-container-file", "container": "caddy", "path": "/etc/caddy/Caddyfile"}
    fake.files.clear()                                       # not granted: only the ports count
    [found] = annotate([target], HostopsHost(fake.socket_path), settings().exposure)
    assert found.exposure == "port 11434 on all interfaces (LAN)"


def test_apt_fix_runs_upgrade_packages_and_reports_the_reboot(fake: FakeHostops) -> None:
    executor = Executor(HostopsHost(fake.socket_path))
    fix = action(FixKind.APT_UPGRADE, ("openssl", "libssl3t64"))
    fake.reboot_required = True
    outcome = executor.execute(fix, executor.prepare(fix))
    assert outcome.ok, outcome.text
    assert fake.requests == [{"op": "upgrade-packages", "packages": ["openssl", "libssl3t64"]}]
    assert outcome.text.splitlines() == ["ok: hostops upgrade-packages: apt-get update, then apt-get install "
                                         "--only-upgrade openssl libssl3t64", "A reboot is necessary."]


def test_a_kernel_fix_runs_autoremove_after_the_upgrade(fake: FakeHostops) -> None:
    executor = Executor(HostopsHost(fake.socket_path))
    fix = action(FixKind.APT_UPGRADE, ("linux-generic", "linux-image-generic"))
    outcome = executor.execute(fix, executor.prepare(fix))
    assert [r["op"] for r in fake.requests] == ["upgrade-packages", "autoremove-packages"]
    assert outcome.ok and outcome.text.splitlines()[-1] == "No reboot is necessary."
    assert sum("reboot" in line for line in outcome.text.splitlines()) == 1


def test_remove_old_kernels_runs_autoremove_packages(fake: FakeHostops) -> None:
    executor = Executor(HostopsHost(fake.socket_path))
    fix = action(FixKind.REMOVE_OLD_KERNELS)
    outcome = executor.execute(fix, executor.prepare(fix))
    assert fake.requests == [{"op": "autoremove-packages"}] and outcome.ok
    fake.job_exit_code = 100
    failed = executor.execute(fix, executor.prepare(fix))
    assert not failed.ok and failed.text.startswith("failed (100): hostops autoremove-packages") and "done" in failed.text


def test_pull_recreate_runs_update_compose_services(fake: FakeHostops) -> None:
    inventory(fake)
    executor = Executor(HostopsHost(fake.socket_path))
    fix = action(FixKind.PULL_RECREATE, targets=("image-ollama-ollama",))
    steps = executor.prepare(fix)
    assert [s.display for s in steps] == ["hostops update-compose-services: project ollama, services ollama "
                                          "(docker compose pull, then up --detach)"]
    assert executor.execute(fix, steps).ok
    assert fake.requests[-1] == {"op": "update-compose-services", "project": "ollama", "services": ["ollama"]}


def test_a_refused_fix_fails(fake: FakeHostops) -> None:
    fake.refused = {"upgrade-packages"}
    executor = Executor(HostopsHost(fake.socket_path))
    fix = action(FixKind.APT_UPGRADE, ("openssl",))
    outcome = executor.execute(fix, executor.prepare(fix))
    assert not outcome.ok and "not-granted" in outcome.text


def test_no_hostops_gives_an_error_and_no_hang(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = TrivyScanner(HostopsHost("missing.sock"), settings().trivy, folders(tmp_path)).scan(HOST)
    assert not result.ok and "not reachable" in result.error


# -- the grants file and the compose files ------------------------------------------------------

def grants() -> dict[str, object]:
    text = (PROJECT / "hostops-grants.yaml").read_text().replace("${HOST_CACHE_HOME}", HOST_CACHE_HOME)
    loaded = yaml.safe_load(text)
    assert isinstance(loaded, dict)
    return {str(k): v for k, v in loaded.items()}


def covered(request: Request, entries: object) -> bool:
    """The match of DESIGN 7.4 of gustaw_vaultkeeper: one single entry gives each power argument."""
    image = str(request["image"]).split("@", 1)[0].rsplit(":", 1)[0]
    mounts = request["mounts"]
    assert isinstance(entries, list) and isinstance(mounts, list)
    for entry in entries:
        granted = {(m["source"], m["mode"]) for m in entry["mounts"]}
        if (entry["image"] == image and request["network"] in entry["networks"]
                and int(str(request["timeout_s"])) <= entry["max_timeout_s"] and "user" not in request
                and all(("image:*" if str(m["source"]).startswith("image:") else m["source"], m["mode"]) in granted
                        for m in mounts)):
            return True
    return False


def test_the_project_grants_cover_each_request(fake: FakeHostops, tmp_path: Path) -> None:
    fake.run = lambda request: ([("stdout", trivy_report().encode())], 0)
    inventory(fake)
    host = HostopsHost(fake.socket_path)
    scanner = TrivyScanner(host, settings().trivy, folders(tmp_path))
    for target in collect(host):
        scanner.scan(target)
    scanner.scan(Target(id="up", kind=TargetKind.IMAGE, name="x", method=ScanMethod.REMOTE, digest_ref=f"x@{DIGEST}"))
    executor = Executor(host)
    for fix in (action(FixKind.APT_UPGRADE, ("linux-image-generic",)), action(FixKind.REMOVE_OLD_KERNELS),
                action(FixKind.PULL_RECREATE, targets=("image-ollama-ollama",))):
        executor.execute(fix, executor.prepare(fix))
    granted = grants()
    runs = [r for r in fake.requests if r["op"] == "run-container"]
    assert len(runs) == 4 and all(covered(r, granted["run-container"]) for r in runs)
    assert {str(r["op"]) for r in fake.requests} - {"run-container"} <= set(granted)
    assert granted["update-compose-services"] == [{"project": "*"}]
    assert "read-container-file" not in granted               # the deployment project grants the Caddyfile
    assert "control-container" not in granted and "run-deploy-script" not in granted


def compose(name: str) -> dict[str, object]:
    loaded = yaml.safe_load((PROJECT / name).read_text())
    assert isinstance(loaded, dict)
    service = loaded["services"]["gustaw_security_scanner"]
    assert isinstance(service, dict)
    return {str(k): v for k, v in service.items()}


def test_the_compose_file_has_no_docker_socket() -> None:
    service = compose("compose.yaml")
    text = json.dumps(service)
    security, tmpfs = service["security_opt"], service["tmpfs"]
    assert isinstance(security, list) and isinstance(tmpfs, list)
    assert service["read_only"] is True and "no-new-privileges:true" in security
    assert "group_add" not in service and "docker.sock" not in text and "DOCKER" not in text
    assert any(str(t).startswith("/tmp:") for t in tmpfs)
    assert "gustaw_security_scanner-trivy" in text and ".cache/gustaw_security_scanner\"" not in text
    assert not (PROJECT / "compose.docker-socket.yaml").exists()


def test_the_image_has_no_docker_cli() -> None:
    dockerfile = (PROJECT / "Dockerfile").read_text()
    lines = dockerfile.splitlines()
    assert [line for line in lines if line.startswith("FROM ")] == ["FROM ${BASE_IMAGE}"]
    assert [line for line in lines if line.startswith("ARG BASE_IMAGE")] == [
        line for line in lines if line.startswith("ARG BASE_IMAGE=ubuntu:")] + ["ARG BASE_IMAGE"]
    assert "LABEL gustaw.base.image=${BASE_IMAGE}" in lines
    assert "COPY --from" not in dockerfile and "docker-compose" not in dockerfile


def test_folders_give_the_host_folder_of_the_trivy_cache() -> None:
    found = Folders.from_env({"HOME": "/h", "GUSTAW_SECURITY_SCANNER_TRIVY_CACHE_DIR": "/c/gustaw_security_scanner-trivy"})
    assert found.trivy_cache == "/c/gustaw_security_scanner-trivy" and found.cache == Path("/h/.cache/gustaw_security_scanner")

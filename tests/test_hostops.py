"""The hostops implementation of the host access, against the verified fake of the hostops client; the grants file
and the compose files."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from fakes import settings, trivy_report
from gustaw_hostops_client import DockerObject, JsonValue, PackageJobResult, RunSpec, StreamData
from gustaw_hostops_client.fake import FakeHost, fake_hostops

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
def fake() -> FakeHost:
    return FakeHost()


def host(fake: FakeHost) -> HostopsHost:
    return HostopsHost(fake_hostops(fake))


def list_container(name: str, image_id: str, image: str, project: str = "", service: str = "",
                   ports: list[JsonValue] | None = None, network_mode: str = "bridge",
                   names: list[JsonValue] | None = None) -> DockerObject:
    """One item of containers.list, in the list format of the Docker Engine API."""
    labels: dict[str, JsonValue] = {}
    if project:
        labels = {"com.docker.compose.project": project, "com.docker.compose.service": service,
                  "com.docker.compose.project.working_dir": f"/home/u/containers/{project}",
                  "com.docker.compose.project.config_files": f"/home/u/containers/{project}/compose.yaml"}
    return {"Id": name * 4, "Names": names or [f"/{name}"], "Image": image, "ImageID": image_id, "Labels": labels,
            "State": "running", "Ports": ports or [], "Mounts": [], "HostConfig": {"NetworkMode": network_mode}}


def folders(tmp_path: Path) -> Folders:
    return Folders(tmp_path / "c", tmp_path / "d", tmp_path / "s", tmp_path / "k",
                   f"{HOST_CACHE_HOME}/gustaw_security_scanner-trivy")


def action(kind: FixKind, packages: tuple[str, ...] = (), targets: tuple[str, ...] = ("host",)) -> FixAction:
    return FixAction(id="a1" * 8, run_id="r1", key="k", kind=kind, target_ids=targets, packages=packages,
                     risk=Risk.HIGH, impact=Impact.MEDIUM, summary="s", effect="e", manual_steps=(), finding_keys=(),
                     status=ActionStatus.APPROVED)


def methods(fake: FakeHost) -> list[str]:
    return [method for method, _ in fake.calls]


def runs(fake: FakeHost) -> list[RunSpec]:
    return [spec for method, params in fake.calls if method == "containers.run"
            for spec in [params["spec"]] if isinstance(spec, RunSpec)]


def inventory(fake: FakeHost) -> None:
    fake.containers = [
        list_container("ollama", DIGEST, "ollama/ollama", "ollama", "ollama",
                       ports=[{"IP": "0.0.0.0", "PrivatePort": 11434, "PublicPort": 11434, "Type": "tcp"},
                              {"PrivatePort": 9999, "Type": "tcp"}]),
        # The tag of the image now names another image: Docker gives the image ID in "Image".
        list_container("app", LOCAL_ID, LOCAL_ID, "app", "web", network_mode="host", names=["/app", "/other/alias"]),
    ]
    fake.images = [{"Id": DIGEST, "RepoTags": ["ollama/ollama:latest"], "RepoDigests": [f"ollama/ollama@{DIGEST}"]},
                   {"Id": LOCAL_ID, "RepoTags": ["app:abc123"], "RepoDigests": [],
                    "Labels": {"gustaw.base.image": BASE}},
                   {"Id": "sha256:" + "9" * 64, "RepoTags": ["unused:1"], "RepoDigests": []}]


def test_inventory_from_containers_list_and_images_list(fake: FakeHost) -> None:
    inventory(fake)
    targets = {t.name: t for t in collect(host(fake))}
    assert set(targets) == {"host", "ollama/ollama", "app:abc123"}
    ollama = targets["ollama/ollama"]
    assert ollama.method is ScanMethod.REMOTE and ollama.digest_ref == f"ollama/ollama@{DIGEST}"
    assert ollama.ports == ("0.0.0.0:11434",) and ollama.containers == ("ollama",)
    assert ollama.compose[0].project == "ollama" and ollama.compose[0].working_dir == "/home/u/containers/ollama"
    app = targets["app:abc123"]
    assert app.method is ScanMethod.ARCHIVE and app.image_id == LOCAL_ID and app.ports == ("host network",)
    assert app.containers == ("app",)
    assert app.base_image == BASE and ollama.base_image == ""  # the label gustaw.base.image of images.list
    assert methods(fake) == ["containers.list", "images.list"]


def test_trivy_runs_through_containers_run(fake: FakeHost, tmp_path: Path) -> None:
    report = trivy_report(("CVE-1", "openssl", "1", "2", "HIGH")).encode()
    fake.run_output = [StreamData("stderr", b"warning\n"), StreamData("stdout", report[:10]),
                       StreamData("stdout", report[10:])]
    scanner = TrivyScanner(host(fake), settings().trivy, folders(tmp_path))
    result = scanner.scan(HOST)
    assert result.ok and [f.package for f in result.findings] == ["openssl"]
    [spec] = runs(fake)
    assert spec.network == "bridge" and spec.timeout_s == 3600 and spec.user is None
    assert spec.image.startswith("aquasec/trivy:0.76.2@sha256:")
    assert [(m.source, m.target, m.mode) for m in spec.mounts] == [
        (f"{HOST_CACHE_HOME}/gustaw_security_scanner-trivy", "/home/trivy/.cache/trivy", "rw"),
        ("/", "/host", "ro")]
    assert list(spec.tmpfs) == ["/home/trivy", "/tmp", "/host/home", "/host/var/lib/docker"]
    assert dict(spec.env) == {"HOME": "/home/trivy"}
    assert spec.args[0] == "rootfs" and spec.args[-1] == "/host"


def test_a_local_image_is_an_image_mount(fake: FakeHost, tmp_path: Path) -> None:
    fake.run_output = [StreamData("stdout", trivy_report().encode())]
    target = Target(id="image-app", kind=TargetKind.IMAGE, name="app:1", method=ScanMethod.ARCHIVE, image_id=LOCAL_ID)
    assert TrivyScanner(host(fake), settings().trivy, folders(tmp_path)).scan(target).ok
    [spec] = runs(fake)
    assert (spec.mounts[1].source, spec.mounts[1].target, spec.mounts[1].mode) == (
        f"image:{LOCAL_ID}", "/images/image-app.tar", "ro")
    assert list(spec.args[:3]) == ["image", "--input", "/images/image-app.tar"]


def test_a_refused_scan_is_a_failed_target(fake: FakeHost, tmp_path: Path) -> None:
    fake.not_granted = {"containers.run"}
    result = TrivyScanner(host(fake), settings().trivy, folders(tmp_path)).scan(HOST)
    assert not result.ok and "not granted" in result.error


def test_the_exposure_reads_the_caddyfile(fake: FakeHost) -> None:
    fake.files[("caddy", "/etc/caddy/Caddyfile")] = b"a.example.org {\n\treverse_proxy host.docker.internal:11434\n}\n"
    target = Target(id="i", kind=TargetKind.IMAGE, name="o", method=ScanMethod.REMOTE, ports=("0.0.0.0:11434",))
    [found] = annotate([target], host(fake), settings().exposure)
    assert found.exposure.startswith("public via the reverse proxy: a.example.org")
    assert fake.calls[-1] == ("containers.read_file", {"container": "caddy", "path": "/etc/caddy/Caddyfile"})
    fake.files.clear()                                       # no file: only the ports count
    [found] = annotate([target], host(fake), settings().exposure)
    assert found.exposure == "port 11434 on all interfaces (LAN)"


def test_apt_fix_runs_packages_upgrade_and_reports_the_reboot(fake: FakeHost) -> None:
    executor = Executor(host(fake))
    fix = action(FixKind.APT_UPGRADE, ("openssl", "libssl3t64"))
    fake.package_job = PackageJobResult(0, "done\n", True)
    outcome = executor.execute(fix, executor.prepare(fix))
    assert outcome.ok, outcome.text
    assert fake.calls == [("packages.upgrade", {"packages": ["openssl", "libssl3t64"]})]
    assert outcome.text.splitlines() == ["ok: hostops packages.upgrade: apt-get update, then apt-get install "
                                         "--only-upgrade openssl libssl3t64", "A reboot is necessary."]


def test_a_kernel_fix_runs_autoremove_after_the_upgrade(fake: FakeHost) -> None:
    executor = Executor(host(fake))
    fix = action(FixKind.APT_UPGRADE, ("linux-generic", "linux-image-generic"))
    outcome = executor.execute(fix, executor.prepare(fix))
    assert methods(fake) == ["packages.upgrade", "packages.autoremove"]
    assert outcome.ok and outcome.text.splitlines()[-1] == "No reboot is necessary."
    assert sum("reboot" in line for line in outcome.text.splitlines()) == 1


def test_remove_old_kernels_runs_packages_autoremove(fake: FakeHost) -> None:
    executor = Executor(host(fake))
    fix = action(FixKind.REMOVE_OLD_KERNELS)
    outcome = executor.execute(fix, executor.prepare(fix))
    assert fake.calls == [("packages.autoremove", {})] and outcome.ok
    fake.package_job = PackageJobResult(100, "done\n")
    failed = executor.execute(fix, executor.prepare(fix))
    assert not failed.ok and failed.text.startswith("failed (100): hostops packages.autoremove") and "done" in failed.text


def test_pull_recreate_runs_compose_update_services(fake: FakeHost) -> None:
    inventory(fake)
    executor = Executor(host(fake))
    fix = action(FixKind.PULL_RECREATE, targets=("image-ollama-ollama",))
    steps = executor.prepare(fix)
    assert [s.display for s in steps] == ["hostops compose.update_services: project ollama, services ollama "
                                          "(docker compose pull, then up --detach --no-deps)"]
    assert executor.execute(fix, steps).ok
    assert fake.calls[-1] == ("compose.update_services", {"project": "ollama", "services": ["ollama"]})


def test_a_refused_fix_fails(fake: FakeHost) -> None:
    fake.not_granted = {"packages.upgrade"}
    executor = Executor(host(fake))
    fix = action(FixKind.APT_UPGRADE, ("openssl",))
    outcome = executor.execute(fix, executor.prepare(fix))
    assert not outcome.ok and "not granted" in outcome.text


# -- the grants file and the compose files ------------------------------------------------------

def grants() -> dict[str, object]:
    text = (PROJECT / "hostops-grants.yaml").read_text().replace("${HOST_CACHE_HOME}", HOST_CACHE_HOME)
    loaded = yaml.safe_load(text)
    assert isinstance(loaded, dict)
    return {str(k): v for k, v in loaded.items()}


def covered(spec: RunSpec, entries: object) -> bool:
    """The match of the grants of hostops: one single entry gives each power argument."""
    image = spec.image.split("@", 1)[0].rsplit(":", 1)[0]
    assert isinstance(entries, list)
    for entry in entries:
        granted = {(m["source"], m["mode"]) for m in entry["mounts"]}
        if (entry["image"] == image and spec.network in entry["networks"] and spec.timeout_s is not None
                and spec.timeout_s <= entry["max_timeout_s"] and spec.user is None
                and all(("image:*" if m.source.startswith("image:") else m.source, m.mode) in granted
                        for m in spec.mounts)):
            return True
    return False


def test_the_project_grants_cover_each_request(fake: FakeHost, tmp_path: Path) -> None:
    inventory(fake)
    access = host(fake)
    scanner = TrivyScanner(access, settings().trivy, folders(tmp_path))
    for target in collect(access):
        fake.run_output = [StreamData("stdout", trivy_report().encode())]
        scanner.scan(target)
    fake.run_output = [StreamData("stdout", trivy_report().encode())]
    scanner.scan(Target(id="up", kind=TargetKind.IMAGE, name="x", method=ScanMethod.REMOTE, digest_ref=f"x@{DIGEST}"))
    executor = Executor(access)
    for fix in (action(FixKind.APT_UPGRADE, ("linux-image-generic",)), action(FixKind.REMOVE_OLD_KERNELS),
                action(FixKind.PULL_RECREATE, targets=("image-ollama-ollama",))):
        executor.execute(fix, executor.prepare(fix))
    granted = grants()
    specs = runs(fake)
    assert len(specs) == 4 and all(covered(spec, granted["containers.run"]) for spec in specs)
    assert set(methods(fake)) - {"containers.run"} <= set(granted)
    assert granted["compose.update_services"] == [{"project": "*"}]
    assert "containers.read_file" not in granted              # the deployment project grants the Caddyfile
    assert "containers.control" not in granted and "deploy.run_script" not in granted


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

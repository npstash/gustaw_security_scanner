"""Inventory, Trivy commands and Trivy output, with the Docker CLI implementation of the host access."""
from __future__ import annotations

from pathlib import Path

from fakes import FakeRunner, cli_host, container, docker_inventory, settings, trivy_report

from security_scanner.config import Folders
from security_scanner.host import ContainerInfo, ImageInfo
from security_scanner.inventory import collect, image_ref_of
from security_scanner.models import ScanMethod, Target, TargetKind
from security_scanner.runner import CommandResult
from security_scanner.trivy import TrivyScanner, parse_report

HOST = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)


def folders(tmp_path: Path) -> Folders:
    return Folders(config=tmp_path / "c", data=tmp_path / "d", state=tmp_path / "s", cache=tmp_path / "k",
                   host_cache="/hostcache/gustaw/security_scanner",
                   trivy_cache="/hostcache/gustaw/security_scanner-trivy")


def scanner(runner: FakeRunner, tmp_path: Path) -> TrivyScanner:
    return TrivyScanner(cli_host(runner, folders(tmp_path)), settings().trivy, folders(tmp_path))


def test_inventory_groups_containers_by_image() -> None:
    runner = FakeRunner()
    docker_inventory(runner, [
        container("ollama", "sha256:1", "ollama/ollama", "ollama", "ollama"),
        container("agent_broker", "sha256:2", "agent_broker:latest", "agent_broker", "broker"),
        container("mattermost", "sha256:3", "mattermost/mattermost-team-edition:11.7.15", "mattermost", "server"),
    ], [
        {"Id": "sha256:1", "RepoDigests": ["ollama/ollama@sha256:" + "1" * 64]},
        {"Id": "sha256:2", "RepoDigests": []},
        {"Id": "sha256:3", "RepoDigests": ["mattermost/mattermost-team-edition@sha256:" + "3" * 64]},
    ])
    targets = {t.name: t for t in collect(cli_host(runner, folders(Path("/x"))))}
    assert targets["host"].kind is TargetKind.HOST
    assert targets["ollama/ollama"].method is ScanMethod.REMOTE
    assert targets["ollama/ollama"].digest_ref.startswith("ollama/ollama@sha256:")
    assert targets["agent_broker:latest"].method is ScanMethod.ARCHIVE
    assert targets["mattermost/mattermost-team-edition:11.7.15"].compose[0].service == "server"


def test_a_container_without_a_reference_gets_a_name_of_its_image() -> None:
    bare = ContainerInfo(name="x", image_ref="", image_id="sha256:9", labels={}, ports=())
    tagged = ImageInfo("sha256:9", ("app:1.2",), ("app@sha256:" + "9" * 64,))
    untagged = ImageInfo("sha256:9", (), ("app@sha256:" + "9" * 64,))
    assert image_ref_of(bare, tagged) == "app:1.2"
    assert image_ref_of(bare, untagged) == "app@sha256:" + "9" * 64
    assert image_ref_of(bare, None) == "sha256:9"
    assert image_ref_of(ContainerInfo("x", "app:latest", "sha256:9", {}, ()), tagged) == "app:latest"


def test_host_scan_hides_paths_and_mounts_root_read_only(tmp_path: Path) -> None:
    runner = FakeRunner()
    run = scanner(runner, tmp_path).container(HOST)
    argv = cli_host(runner, folders(tmp_path)).run_argv(run, {})
    joined = " ".join(argv)
    assert "type=bind,source=/,target=/host,readonly,bind-recursive=disabled" in joined
    assert "type=tmpfs,target=/host/home" in joined
    assert "type=tmpfs,target=/host/var/lib/docker" in joined
    assert "source=/hostcache/gustaw/security_scanner-trivy,target=/home/trivy/.cache/trivy," in joined
    assert "/var/run/docker.sock" not in joined
    assert "--user 1000:1000" in joined and "--network bridge" in joined
    assert argv[-1] == "/host" and "rootfs" in argv


def test_remote_scan_uses_the_digest(tmp_path: Path) -> None:
    target = Target(id="i", kind=TargetKind.IMAGE, name="x", method=ScanMethod.REMOTE, digest_ref="x@sha256:abc")
    run = scanner(FakeRunner(), tmp_path).container(target)
    assert run.args[-1] == "x@sha256:abc"
    assert "--image-src" in run.args and not any(m.target == "/host" for m in run.mounts)


def test_archive_scan_saves_and_deletes_the_tar(tmp_path: Path) -> None:
    runner = FakeRunner()
    saved: list[Path] = []

    def save(argv: list[str], stdin: str | None) -> CommandResult:
        path = Path(argv[argv.index("-o") + 1])
        path.write_text("tar")
        saved.append(path)
        return CommandResult(tuple(argv), 0, "", "")

    runner.on_call(["docker", "image", "save"], save)
    runner.on(["docker", "run"], trivy_report(("CVE-1", "openssl", "1", "2", "HIGH"), package_type="debian"))
    target = Target(id="image-local", kind=TargetKind.IMAGE, name="local:latest", method=ScanMethod.ARCHIVE,
                    image_id="sha256:9")
    result = scanner(runner, tmp_path).scan(target)
    assert result.ok and len(result.findings) == 1
    assert saved and not saved[0].exists()
    assert runner.calls[0][-1] == "sha256:9"                      # docker image save of the image ID
    joined = " ".join(runner.calls[-1])
    assert "--input /images/image-local.tar" in joined
    assert "source=/hostcache/gustaw/security_scanner/images/image-local.tar,target=/images/image-local.tar," \
           "readonly" in joined


def test_parse_report_counts_each_package_and_vulnerability_once() -> None:
    text = trivy_report(("CVE-1", "openssl", "1", "2", "HIGH"), ("CVE-1", "openssl", "1", "2", "HIGH"),
                        ("CVE-2", "zlib", "1", "", "LOW"))
    findings = parse_report("host", text)
    assert len(findings) == 2
    assert {f.fixable for f in findings} == {True, False}


def test_an_image_that_the_registry_does_not_have_is_local(tmp_path: Path) -> None:
    runner = FakeRunner()

    def save(argv: list[str], stdin: str | None) -> CommandResult:
        Path(argv[argv.index("-o") + 1]).write_text("tar")
        return CommandResult(tuple(argv), 0, "", "")

    def trivy(argv: list[str], stdin: str | None) -> CommandResult:
        if "remote" in argv:
            return CommandResult(tuple(argv), 1, "", "UNAUTHORIZED: repository not found")
        return CommandResult(tuple(argv), 0, trivy_report(("CVE-1", "x", "1", "2", "LOW")), "")

    runner.on_call(["docker", "image", "save"], save)
    runner.on_call(["docker", "run"], trivy)
    target = Target(id="image-claude", kind=TargetKind.IMAGE, name="claude_server:latest", method=ScanMethod.REMOTE,
                    image_ref="claude_server:latest", image_id="sha256:5", digest_ref="claude_server@sha256:5")
    result = scanner(runner, tmp_path).scan(target)
    assert result.ok and result.target.method is ScanMethod.ARCHIVE and result.target.digest_ref == ""

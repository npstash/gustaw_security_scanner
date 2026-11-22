"""Inventory, Trivy commands and Trivy output."""
from __future__ import annotations

from pathlib import Path

from fakes import FakeRunner, container, docker_inventory, settings, trivy_report

from security_scanner.config import Folders
from security_scanner.inventory import collect
from security_scanner.models import ScanMethod, Target, TargetKind
from security_scanner.runner import CommandResult
from security_scanner.trivy import TrivyScanner, parse_report


def folders(tmp_path: Path) -> Folders:
    return Folders(config=tmp_path / "c", data=tmp_path / "d", state=tmp_path / "s", cache=tmp_path / "k",
                   host_cache="/hostcache/gustaw/security_scanner")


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
    targets = {t.name: t for t in collect(runner)}
    assert targets["host"].kind is TargetKind.HOST
    assert targets["ollama/ollama"].method is ScanMethod.REMOTE
    assert targets["ollama/ollama"].digest_ref.startswith("ollama/ollama@sha256:")
    assert targets["agent_broker:latest"].method is ScanMethod.ARCHIVE
    assert targets["mattermost/mattermost-team-edition:11.7.15"].compose[0].service == "server"


def test_host_scan_hides_paths_and_mounts_root_read_only(tmp_path: Path) -> None:
    scanner = TrivyScanner(FakeRunner(), settings().trivy, folders(tmp_path), uid=1000, gid=1000)
    argv = scanner.docker_args(Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS))
    joined = " ".join(argv)
    assert "type=bind,source=/,target=/host,readonly,bind-recursive=disabled" in joined
    assert "type=tmpfs,target=/host/home" in joined
    assert "type=tmpfs,target=/host/var/lib/docker" in joined
    assert "/var/run/docker.sock" not in joined
    assert "--user 1000:1000" in joined
    assert argv[-1] == "/host" and "rootfs" in argv


def test_remote_scan_uses_the_digest(tmp_path: Path) -> None:
    scanner = TrivyScanner(FakeRunner(), settings().trivy, folders(tmp_path), uid=1, gid=1)
    target = Target(id="i", kind=TargetKind.IMAGE, name="x", method=ScanMethod.REMOTE, digest_ref="x@sha256:abc")
    argv = scanner.docker_args(target)
    assert argv[-1] == "x@sha256:abc"
    assert "--image-src" in argv and "target=/host" not in " ".join(argv)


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
    scanner = TrivyScanner(runner, settings().trivy, folders(tmp_path), uid=1, gid=1)
    target = Target(id="image-local", kind=TargetKind.IMAGE, name="local:latest", method=ScanMethod.ARCHIVE,
                    image_id="sha256:9")
    result = scanner.scan(target)
    assert result.ok and len(result.findings) == 1
    assert saved and not saved[0].exists()
    assert "--input" in runner.calls[-1]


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
    scanner = TrivyScanner(runner, settings().trivy, folders(tmp_path), uid=1, gid=1)
    target = Target(id="image-claude", kind=TargetKind.IMAGE, name="claude_server:latest", method=ScanMethod.REMOTE,
                    image_ref="claude_server:latest", image_id="sha256:5", digest_ref="claude_server@sha256:5")
    result = scanner.scan(target)
    assert result.ok and result.target.method is ScanMethod.ARCHIVE and result.target.digest_ref == ""

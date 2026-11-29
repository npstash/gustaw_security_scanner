"""Inventory, Trivy containers and Trivy output, with the fake host access."""
from __future__ import annotations

import json
from pathlib import Path

from fakes import FakeHost, settings, trivy_report

from gustaw_security_scanner.config import Folders
from gustaw_security_scanner.host import ContainerInfo, ContainerRun, ImageInfo
from gustaw_security_scanner.inventory import collect, image_ref_of
from gustaw_security_scanner.models import ScanMethod, Target, TargetKind
from gustaw_security_scanner.runner import CommandResult
from gustaw_security_scanner.trivy import TrivyScanner, parse_report

HOST = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)


def folders(tmp_path: Path) -> Folders:
    return Folders(config=tmp_path / "c", data=tmp_path / "d", state=tmp_path / "s", cache=tmp_path / "k",
                   trivy_cache="/hostcache/gustaw_security_scanner-trivy")


def scanner(host: FakeHost, tmp_path: Path) -> TrivyScanner:
    return TrivyScanner(host, settings().trivy, folders(tmp_path))


def test_inventory_groups_containers_by_image() -> None:
    host = FakeHost()
    host.add("ollama", "sha256:1", "ollama/ollama", "ollama", "ollama", digests=("ollama/ollama@sha256:" + "1" * 64,))
    host.add("gustaw_agent_broker", "sha256:2", "gustaw_agent_broker:latest", "gustaw_agent_broker", "broker")
    host.add("mattermost", "sha256:3", "mattermost/mattermost-team-edition:11.7.15", "mattermost", "server",
             digests=("mattermost/mattermost-team-edition@sha256:" + "3" * 64,))
    host.add("ollama2", "sha256:1", "ollama/ollama", "ollama", "ollama2")
    targets = {t.name: t for t in collect(host)}
    assert targets["host"].kind is TargetKind.HOST
    assert targets["ollama/ollama"].method is ScanMethod.REMOTE
    assert targets["ollama/ollama"].digest_ref.startswith("ollama/ollama@sha256:")
    assert targets["ollama/ollama"].containers == ("ollama", "ollama2")
    assert targets["gustaw_agent_broker:latest"].method is ScanMethod.ARCHIVE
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
    run = scanner(FakeHost(), tmp_path).container(HOST)
    assert [(m.source, m.target, m.read_only) for m in run.mounts] == [
        ("/hostcache/gustaw_security_scanner-trivy", "/home/trivy/.cache/trivy", False), ("/", "/host", True)]
    assert run.empty_tmpfs == ("/host/home", "/host/var/lib/docker")
    assert run.network == "bridge" and run.args[0] == "rootfs" and run.args[-1] == "/host"


def test_remote_scan_uses_the_digest(tmp_path: Path) -> None:
    target = Target(id="i", kind=TargetKind.IMAGE, name="x", method=ScanMethod.REMOTE, digest_ref="x@sha256:abc")
    run = scanner(FakeHost(), tmp_path).container(target)
    assert run.args[-1] == "x@sha256:abc"
    assert "--image-src" in run.args and not any(m.target == "/host" for m in run.mounts)


def test_parse_report_counts_each_package_and_vulnerability_once() -> None:
    text = trivy_report(("CVE-1", "openssl", "1", "2", "HIGH"), ("CVE-1", "openssl", "1", "2", "HIGH"),
                        ("CVE-2", "zlib", "1", "", "LOW"))
    findings = parse_report("host", text)
    assert len(findings) == 2
    assert {f.fixable for f in findings} == {True, False}


def test_parse_report_keeps_the_file_of_each_finding() -> None:
    vuln = {"VulnerabilityID": "CVE-1", "PkgName": "golang.org/x/net", "InstalledVersion": "0.1.0",
            "FixedVersion": "0.2.0", "Severity": "HIGH"}
    text = json.dumps({"Results": [
        {"Target": "usr/local/bin/a", "Type": "gobinary", "Vulnerabilities": [vuln]},
        {"Target": "usr/local/bin/b", "Type": "gobinary", "Vulnerabilities": [vuln]},
        {"Target": "Java", "Type": "jar", "Vulnerabilities": [
            {**vuln, "PkgName": "log4j", "PkgPath": "opt/app/lib/log4j.jar"}]},
        {"Target": "Python", "Type": "python-pkg", "Vulnerabilities": [{**vuln, "PkgName": "requests"}]}]})
    by_package = {f.package: f for f in parse_report("i", text)}
    assert len(by_package) == 3
    assert by_package["golang.org/x/net"].locations == ("usr/local/bin/a", "usr/local/bin/b")
    assert by_package["log4j"].locations == ("opt/app/lib/log4j.jar",)
    assert by_package["requests"].locations == ("Python",) and by_package["requests"].package_type == "python-pkg"


def test_an_image_that_the_registry_does_not_have_is_local(tmp_path: Path) -> None:
    def trivy(run: ContainerRun) -> CommandResult:
        argv = ("hostops", "run-container", run.image)
        if "remote" in run.args:
            return CommandResult(argv, 1, "", "UNAUTHORIZED: repository not found")
        return CommandResult(argv, 0, trivy_report(("CVE-1", "x", "1", "2", "LOW")), "")

    host = FakeHost(scan=trivy)
    target = Target(id="image-claude", kind=TargetKind.IMAGE, name="gustaw_claude_server:latest", method=ScanMethod.REMOTE,
                    image_ref="gustaw_claude_server:latest", image_id="sha256:5", digest_ref="gustaw_claude_server@sha256:5")
    result = scanner(host, tmp_path).scan(target)
    assert result.ok and result.target.method is ScanMethod.ARCHIVE and result.target.digest_ref == ""
    assert any(m.source == "image:sha256:5" for m in host.runs[-1].mounts)

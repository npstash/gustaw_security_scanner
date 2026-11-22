"""Scan the targets with Trivy in a separate container, and read its JSON output.

The Trivy container runs as the user of this service. It has no Docker socket. The root file system of the host
is mounted read-only at /host, without the mounts below it; the paths in trivy.hidden_paths are covered with empty
tmpfs mounts.
"""
from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, replace
from pathlib import Path

from .config import Folders, TrivySettings
from .jsonutil import as_dict, as_list, as_str, opt_str
from .models import Finding, ScanMethod, Target
from .runner import CommandRunner

log = logging.getLogger(__name__)

TRIVY_HOME = "/home/trivy"
TRIVY_CACHE = f"{TRIVY_HOME}/.cache/trivy"
HOST_ROOT = "/host"
ARCHIVE_DIR = "/images"
SCAN_ARGS = ["--scanners", "vuln", "--pkg-types", "os,library", "--format", "json", "--quiet",
             "--cache-dir", TRIVY_CACHE]


@dataclass(frozen=True)
class ScanResult:
    target: Target
    ok: bool
    raw: str  # the JSON output of Trivy, or empty
    error: str
    findings: tuple[Finding, ...]


class TrivyScanner:
    def __init__(self, runner: CommandRunner, settings: TrivySettings, folders: Folders,
                 uid: int | None = None, gid: int | None = None) -> None:
        self._runner = runner
        self._settings = settings
        self._folders = folders
        self._uid = os.getuid() if uid is None else uid
        self._gid = os.getgid() if gid is None else gid

    def docker_args(self, target: Target, archive_name: str = "") -> list[str]:
        """The `docker run` command of one scan."""
        owner = f"uid={self._uid},gid={self._gid}"
        argv = [
            "docker", "run", "--rm", "--read-only",
            "--user", f"{self._uid}:{self._gid}",
            "--security-opt", "no-new-privileges:true",
            "--cap-drop", "ALL",
            "--tmpfs", f"{TRIVY_HOME}:{owner},mode=0700",
            "--tmpfs", f"/tmp:{owner},mode=1777",
            "--env", f"HOME={TRIVY_HOME}",
            "--mount", f"type=bind,source={self._folders.host_cache}/trivy,target={TRIVY_CACHE}",
        ]
        if target.method is ScanMethod.ROOTFS:
            # Only the root file system: no data drive or other mount below it (Docker 25 or newer).
            argv += ["--mount", f"type=bind,source=/,target={HOST_ROOT},readonly,bind-recursive=disabled"]
            for path in self._settings.hidden_paths:
                argv += ["--mount", f"type=tmpfs,target={HOST_ROOT}{path},tmpfs-mode=0555"]
        elif target.method is ScanMethod.ARCHIVE:
            argv += ["--mount", f"type=bind,source={self._folders.host_cache}/images/{archive_name},"
                                f"target={ARCHIVE_DIR}/{archive_name},readonly"]
        argv.append(self._settings.image)
        argv += self._trivy_args(target, archive_name)
        return argv

    def _trivy_args(self, target: Target, archive_name: str) -> list[str]:
        common = [*SCAN_ARGS, "--timeout", self._settings.timeout]
        if target.method is ScanMethod.ROOTFS:
            return ["rootfs", *common, HOST_ROOT]
        if target.method is ScanMethod.REMOTE:
            return ["image", "--image-src", "remote", *common, target.digest_ref]
        return ["image", "--input", f"{ARCHIVE_DIR}/{archive_name}", *common]

    def scan(self, target: Target) -> ScanResult:
        """Scan the target. If the registry does not have an image, scan its archive and mark the image as local.

        With the containerd image store, a local build also has a RepoDigest. Only a successful remote scan shows
        that the registry has the image.
        """
        result = self._scan(target)
        if result.ok or target.method is not ScanMethod.REMOTE:
            return result
        local = replace(target, method=ScanMethod.ARCHIVE, digest_ref="")
        fallback = self._scan(local)
        if fallback.ok:
            log.info("scan %s: not in the registry; scanned as a local image", target.id)
            return fallback
        return ScanResult(target, False, "", f"{result.error}; archive: {fallback.error}", ())

    def _scan(self, target: Target) -> ScanResult:
        archive_name = ""
        archive_path: Path | None = None
        if target.method is ScanMethod.ARCHIVE:
            archive_name = f"{target.id}.tar"
            archive_path = self._folders.cache / "images" / archive_name
            archive_path.parent.mkdir(parents=True, exist_ok=True)
            saved = self._runner.run(["docker", "image", "save", "-o", str(archive_path), target.image_id],
                                     timeout=3600)
            if not saved.ok:
                archive_path.unlink(missing_ok=True)
                return ScanResult(target, False, "", f"docker image save failed: {saved.tail()}", ())
        try:
            (self._folders.cache / "trivy").mkdir(parents=True, exist_ok=True)
            result = self._runner.run(self.docker_args(target, archive_name), timeout=7200)
        finally:
            if archive_path is not None:
                archive_path.unlink(missing_ok=True)
        if not result.ok:
            return ScanResult(target, False, "", f"trivy failed ({result.returncode}): {result.tail()}", ())
        try:
            findings = parse_report(target.id, result.stdout)
        except ValueError as exc:
            return ScanResult(target, False, result.stdout, f"cannot read the trivy output: {exc}", ())
        log.info("scan %s: %d findings", target.id, len(findings))
        return ScanResult(target, True, result.stdout, "", tuple(findings))


def parse_report(target_id: str, text: str) -> list[Finding]:
    """The findings of a Trivy JSON report. The same package and vulnerability count one time."""
    report = as_dict(json.loads(text), "report")
    findings: dict[tuple[str, str, str], Finding] = {}
    for index, result_raw in enumerate(as_list(report.get("Results"), "Results")):
        result = as_dict(result_raw, f"Results[{index}]")
        package_type = opt_str(result.get("Type"), "Type") or ""
        for vuln_raw in as_list(result.get("Vulnerabilities"), "Vulnerabilities"):
            vuln = as_dict(vuln_raw, "Vulnerability")
            finding = Finding(
                target_id=target_id,
                vuln_id=as_str(vuln.get("VulnerabilityID"), "VulnerabilityID"),
                package=as_str(vuln.get("PkgName"), "PkgName"),
                package_type=package_type,
                installed=opt_str(vuln.get("InstalledVersion"), "InstalledVersion") or "",
                fixed=opt_str(vuln.get("FixedVersion"), "FixedVersion") or "",
                severity=opt_str(vuln.get("Severity"), "Severity") or "UNKNOWN",
                title=(opt_str(vuln.get("Title"), "Title") or "")[:200],
            )
            findings.setdefault((finding.package, finding.vuln_id, finding.installed), finding)
    return list(findings.values())

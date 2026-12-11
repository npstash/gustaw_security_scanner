"""Scan the targets with Trivy in a separate container, and read its JSON output.

The Trivy container runs as the user of this service, with a read-only rootfs and no Docker socket. hostops starts
it with containers.run. The root file system of the host is mounted read-only at /host, without the
mounts below it; the paths in trivy.hidden_paths are covered with empty tmpfs mounts. A local image is mounted as a
tar file (mount source image:<id>). The Trivy cache is the host folder Folders.trivy_cache: the scanner container
does not mount it.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, replace

from .config import Folders, TrivySettings
from .host import IMAGE_SOURCE, ContainerRun, HostAccess, Mount
from .jsonutil import as_dict, as_list, as_str, opt_str
from .models import Finding, ScanMethod, Target
from .runner import CommandResult

log = logging.getLogger(__name__)

TRIVY_HOME = "/home/trivy"
TRIVY_CACHE = f"{TRIVY_HOME}/.cache/trivy"
HOST_ROOT = "/host"
ARCHIVE_DIR = "/images"
NETWORK = "bridge"  # Trivy loads its database and reads the registries
RUN_TIMEOUT_S = 3600  # the time limit of one Trivy container: max_timeout_s of the grant of hostops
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
    def __init__(self, host: HostAccess, settings: TrivySettings, folders: Folders) -> None:
        self._host = host
        self._settings = settings
        self._folders = folders

    def container(self, target: Target) -> ContainerRun:
        """The Trivy container of one scan."""
        mounts = [Mount(self._folders.trivy_cache, TRIVY_CACHE, read_only=False)]
        hidden: tuple[str, ...] = ()
        if target.method is ScanMethod.ROOTFS:
            # Only the root file system: no data drive or other mount below it.
            mounts.append(Mount("/", HOST_ROOT))
            hidden = tuple(f"{HOST_ROOT}{path}" for path in self._settings.hidden_paths)
        elif target.method is ScanMethod.ARCHIVE:
            mounts.append(Mount(f"{IMAGE_SOURCE}{target.image_id}", self._archive(target)))
        return ContainerRun(
            image=self._settings.image,
            args=tuple(self._trivy_args(target)),
            env={"HOME": TRIVY_HOME},
            network=NETWORK,
            mounts=tuple(mounts),
            private_tmpfs=((TRIVY_HOME, "0700"), ("/tmp", "1777")),
            empty_tmpfs=hidden,
            timeout_s=RUN_TIMEOUT_S,
        )

    @staticmethod
    def _archive(target: Target) -> str:
        return f"{ARCHIVE_DIR}/{target.id}.tar"

    def _trivy_args(self, target: Target) -> list[str]:
        common = [*SCAN_ARGS, "--timeout", self._settings.timeout]
        if target.method is ScanMethod.ROOTFS:
            return ["rootfs", *common, HOST_ROOT]
        if target.method is ScanMethod.REMOTE:
            return ["image", "--image-src", "remote", *common, target.digest_ref]
        return ["image", "--input", self._archive(target), *common]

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
        result: CommandResult = self._host.run_container(self.container(target))
        if not result.ok:
            return ScanResult(target, False, "", f"trivy failed ({result.returncode}): {result.tail()}", ())
        try:
            findings = parse_report(target.id, result.stdout)
        except ValueError as exc:
            return ScanResult(target, False, result.stdout, f"cannot read the trivy output: {exc}", ())
        log.info("scan %s: %d findings", target.id, len(findings))
        return ScanResult(target, True, result.stdout, "", tuple(findings))


def parse_report(target_id: str, text: str) -> list[Finding]:
    """The findings of a Trivy JSON report. The same package and vulnerability count one time.

    The locations of a finding are the files of each result with this package and vulnerability. A finding is in the
    base image if the Layer.DiffID of each of its vulnerabilities is the first entry of Metadata.DiffIDs. A finding is
    vendored if each of its packages has AnalyzedBy "sbom" in the Packages of its result: see _sbom_packages.
    """
    report = as_dict(json.loads(text), "report")
    base_layer = _base_layer(report)
    findings: dict[tuple[str, str, str], Finding] = {}
    for index, result_raw in enumerate(as_list(report.get("Results"), "Results")):
        result = as_dict(result_raw, f"Results[{index}]")
        package_type = opt_str(result.get("Type"), "Type") or ""
        result_target = opt_str(result.get("Target"), "Target") or ""
        sbom = _sbom_packages(result)
        for vuln_raw in as_list(result.get("Vulnerabilities"), "Vulnerabilities"):
            vuln = as_dict(vuln_raw, "Vulnerability")
            location = opt_str(vuln.get("PkgPath"), "PkgPath") or result_target
            finding = Finding(
                target_id=target_id,
                vuln_id=as_str(vuln.get("VulnerabilityID"), "VulnerabilityID"),
                package=as_str(vuln.get("PkgName"), "PkgName"),
                package_type=package_type,
                installed=opt_str(vuln.get("InstalledVersion"), "InstalledVersion") or "",
                fixed=opt_str(vuln.get("FixedVersion"), "FixedVersion") or "",
                severity=opt_str(vuln.get("Severity"), "Severity") or "UNKNOWN",
                title=(opt_str(vuln.get("Title"), "Title") or "")[:200],
                locations=(location,) if location else (),
                in_base_image=base_layer != "" and _layer(vuln) == base_layer,
                vendored=_vendored(vuln, sbom),
            )
            key = (finding.package, finding.vuln_id, finding.installed)
            earlier = findings.get(key)
            if earlier is None:
                findings[key] = finding
            else:
                locations = earlier.locations
                if location and location not in locations:
                    locations = (*locations, location)
                findings[key] = replace(earlier, locations=locations,
                                        in_base_image=earlier.in_base_image and finding.in_base_image,
                                        vendored=earlier.vendored and finding.vendored)
    return list(findings.values())


def _base_layer(report: dict[str, object]) -> str:
    """The DiffID of the first layer of the image: Metadata.DiffIDs[0]. Empty for a report without layers."""
    metadata = report.get("Metadata")
    if not isinstance(metadata, dict):
        return ""
    diff_ids = metadata.get("DiffIDs")
    if not isinstance(diff_ids, list) or not diff_ids or not isinstance(diff_ids[0], str):
        return ""
    return diff_ids[0]


def _layer(vuln: dict[str, object]) -> str:
    """The Layer.DiffID of a vulnerability, or empty."""
    layer = vuln.get("Layer")
    if not isinstance(layer, dict):
        return ""
    diff_id = layer.get("DiffID")
    return diff_id if isinstance(diff_id, str) else ""


@dataclass(frozen=True)
class SbomPackages:
    """The packages of one result that an SBOM lists (AnalyzedBy "sbom"), by each key of a vulnerability.

    ``uids``: Identifier.UID. ``ids``: ID, e.g. certifi@2026.6.17. ``names``: Name and Version.
    ``known_uids``: the UID of each package of the result, also of a package from another analyzer.
    """

    uids: frozenset[str]
    ids: frozenset[str]
    names: frozenset[tuple[str, str]]
    known_uids: frozenset[str]


def _sbom_packages(result: dict[str, object]) -> SbomPackages:
    """The packages of the result that an SBOM lists. A report without Packages gives none."""
    uids: set[str] = set()
    ids: set[str] = set()
    names: set[tuple[str, str]] = set()
    known: set[str] = set()
    for index, package_raw in enumerate(as_list(result.get("Packages"), "Packages")):
        package = as_dict(package_raw, f"Packages[{index}]")
        uid = _uid(package.get("Identifier"))
        if uid:
            known.add(uid)
        if package.get("AnalyzedBy") != "sbom":
            continue
        if uid:
            uids.add(uid)
        package_id = opt_str(package.get("ID"), "ID") or ""
        if package_id:
            ids.add(package_id)
        names.add((opt_str(package.get("Name"), "Name") or "", opt_str(package.get("Version"), "Version") or ""))
    return SbomPackages(frozenset(uids), frozenset(ids), frozenset(names), frozenset(known))


def _vendored(vuln: dict[str, object], sbom: SbomPackages) -> bool:
    """True if the package of the vulnerability is in the SBOM packages: by PkgIdentifier.UID, else by PkgID, else by
    PkgName and InstalledVersion. A UID of another package of the result does not use the fallback."""
    uid = _uid(vuln.get("PkgIdentifier"))
    if uid and uid in sbom.known_uids:
        return uid in sbom.uids
    package_id = opt_str(vuln.get("PkgID"), "PkgID") or ""
    if package_id:
        return package_id in sbom.ids
    name = opt_str(vuln.get("PkgName"), "PkgName") or ""
    return (name, opt_str(vuln.get("InstalledVersion"), "InstalledVersion") or "") in sbom.names


def _uid(identifier: object) -> str:
    """The UID of an Identifier or a PkgIdentifier, or empty."""
    if not isinstance(identifier, dict):
        return ""
    uid = identifier.get("UID")
    return uid if isinstance(uid, str) else ""

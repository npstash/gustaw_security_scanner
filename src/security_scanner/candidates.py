"""Make the fix candidates from the findings. The rules give the lowest impact of each candidate.

The planner can raise the risk and the impact of a candidate, but not lower them. It cannot add a candidate.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable

from .config import DockerSettings
from .models import Candidate, Finding, FixKind, Impact, Risk, Target, TargetKind, finding_key, max_risk

OS_PACKAGE_TYPES = frozenset({"ubuntu", "debian"})
KERNEL = re.compile(r"^linux(-(image|modules|headers|generic|signed|tools|cloud-tools|hwe|lowlatency)[a-z0-9.+-]*)?$")
REBOOT = re.compile(r"^(libc6|libc-bin|systemd|dbus|dbus-daemon|dbus-system-bus-common)$")
DOCKER_ENGINE = re.compile(r"^(docker-ce|docker\.io|docker-engine|containerd|containerd\.io|runc)$")
PACKAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,99}$")
MOVING_TAGS = frozenset({"latest", "stable", "main"})


def _hash(parts: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(sorted(parts)).encode()).hexdigest()[:12]


def _tag(image_ref: str) -> str:
    name = image_ref.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    return last.split(":", 1)[1] if ":" in last else "latest"


def build(targets: list[Target], findings: list[Finding], docker: DockerSettings) -> list[Candidate]:
    by_target: dict[str, list[Finding]] = {}
    for finding in findings:
        if finding.fixable:
            by_target.setdefault(finding.target_id, []).append(finding)
    result: list[Candidate] = []
    aio_targets: list[Target] = []
    for target in targets:
        fixable = by_target.get(target.id, [])
        if not fixable:
            continue
        if target.kind is TargetKind.HOST:
            result += _host_candidates(target, fixable)
        elif target.image_ref.startswith(docker.aio_image_prefix):
            aio_targets.append(target)
        else:
            result.append(_image_candidate(target, fixable))
    if aio_targets:
        aio_findings = [f for t in aio_targets for f in by_target[t.id]]
        result.append(Candidate(
            key=f"aio_update:{_hash(t.image_id for t in aio_targets)}",
            kind=FixKind.AIO_UPDATE,
            target_ids=tuple(t.id for t in aio_targets),
            packages=(),
            finding_keys=tuple(finding_key(f) for f in aio_findings),
            risk=max_risk(*(f.risk for f in aio_findings)),
            impact=Impact.MEDIUM,
            reason="The Nextcloud AIO update stops and starts the Nextcloud containers.",
            default_summary="Update Nextcloud AIO with its mastercontainer",
        ))
    return result


def _host_candidates(target: Target, fixable: list[Finding]) -> list[Candidate]:
    groups: dict[str, list[Finding]] = {}
    manual: list[Finding] = []
    for finding in fixable:
        if finding.package_type not in OS_PACKAGE_TYPES or not PACKAGE_NAME.match(finding.package):
            manual.append(finding)
        elif KERNEL.match(finding.package) or REBOOT.match(finding.package):
            groups.setdefault("reboot", []).append(finding)
        elif DOCKER_ENGINE.match(finding.package):
            groups.setdefault("docker", []).append(finding)
        else:
            groups.setdefault("packages", []).append(finding)
    rules: dict[str, tuple[Impact, str, str]] = {
        "packages": (Impact.LOW, "The services keep running. needrestart only lists the processes to restart.",
                     "Upgrade host packages"),
        "docker": (Impact.MEDIUM, "The upgrade restarts dockerd: each container, Nextcloud included, stops for a time.",
                   "Upgrade the Docker engine of the host"),
        "reboot": (Impact.HIGH, "The fix is active only after a reboot of the host. The reboot is a manual step.",
                   "Upgrade the kernel or core libraries of the host"),
    }
    result: list[Candidate] = []
    for group, members in groups.items():
        impact, reason, summary = rules[group]
        packages = tuple(sorted({f.package for f in members}))
        result.append(Candidate(
            key=f"apt_upgrade:{target.id}:{group}:{_hash(f'{f.package}={f.fixed}' for f in members)}",
            kind=FixKind.APT_UPGRADE,
            target_ids=(target.id,),
            packages=packages,
            finding_keys=tuple(finding_key(f) for f in members),
            risk=max_risk(*(f.risk for f in members)),
            impact=impact,
            reason=reason,
            default_summary=f"{summary}: {', '.join(packages[:8])}{' …' if len(packages) > 8 else ''}",
        ))
    if manual:
        packages = tuple(sorted({f.package for f in manual}))
        result.append(Candidate(
            key=f"manual:{target.id}:libraries:{_hash(f'{f.package}={f.fixed}' for f in manual)}",
            kind=FixKind.MANUAL,
            target_ids=(target.id,),
            packages=packages,
            finding_keys=tuple(finding_key(f) for f in manual),
            risk=max_risk(*(f.risk for f in manual)),
            impact=Impact.HIGH,
            reason="These packages are not from apt. The pipeline has no automatic fix for them.",
            default_summary=f"Update the non-apt packages on the host: {', '.join(packages[:8])}",
        ))
    return result


def _image_candidate(target: Target, fixable: list[Finding]) -> Candidate:
    risk: Risk = max_risk(*(f.risk for f in fixable))
    keys = tuple(finding_key(f) for f in fixable)
    containers = ", ".join(target.containers)
    if not target.digest_ref:
        return Candidate(
            key=f"manual:{target.id}:rebuild:{target.image_id[-12:]}",
            kind=FixKind.MANUAL, target_ids=(target.id,), packages=(), finding_keys=keys, risk=risk,
            impact=Impact.HIGH,
            reason="The image is a local build. A new build needs a change of the project and its deploy.sh.",
            default_summary=f"Rebuild the local image {target.image_ref} ({containers})",
        )
    if _tag(target.image_ref) in MOVING_TAGS and target.compose:
        return Candidate(
            key=f"pull_recreate:{target.id}:{target.image_id[-12:]}",
            kind=FixKind.PULL_RECREATE, target_ids=(target.id,), packages=(), finding_keys=keys, risk=risk,
            impact=Impact.MEDIUM,
            reason=f"The pull and the new container stop {containers} for a time.",
            default_summary=f"Pull {target.image_ref} again and create {containers} again",
        )
    return Candidate(
        key=f"manual:{target.id}:tag:{target.image_id[-12:]}",
        kind=FixKind.MANUAL, target_ids=(target.id,), packages=(), finding_keys=keys, risk=risk,
        impact=Impact.HIGH,
        reason="The image tag is pinned. A newer tag needs a change of the deployment project.",
        default_summary=f"Raise the pinned tag of {target.image_ref} ({containers})",
    )

"""Make the fix candidates from the findings. The rules give the lowest impact of each candidate.

The planner can raise the risk and the impact of a candidate, but not lower them. It cannot add a candidate.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable

from .config import Settings
from .models import Candidate, Finding, FixKind, Impact, Risk, Target, TargetKind, finding_key, max_risk
from .registry import RegistryError, parse_reference
from .steps import host_library_steps, kernel_steps, library_steps, rebuild_steps, tag_steps
from .upstream import ImageUpdate

APT_PACKAGE_TYPES = frozenset({"ubuntu", "debian"})
KERNEL = re.compile(r"^linux(-(image|modules|headers|generic|signed|tools|cloud-tools|hwe|lowlatency)[a-z0-9.+-]*)?$")
# A package of one kernel version, e.g. linux-headers-7.0.0-43-generic: it never gets a newer version. Group 1 is the
# version, group 2 the flavour.
VERSIONED_KERNEL = re.compile(r"^linux-[a-z0-9-]+?-(\d+\.\d+\.\d+-\d+)(?:-([a-z]+))?$")
# The kind of each kernel meta package: linux-<flavour> and linux-<kind>-<flavour> install the newest kernel.
KERNEL_META_KINDS = ("", "image-", "headers-", "tools-")
REBOOT = re.compile(r"^(libc6|libc-bin|systemd|dbus|dbus-daemon|dbus-system-bus-common)$")
DOCKER_ENGINE = re.compile(r"^(docker-ce|docker\.io|docker-engine|containerd|containerd\.io|runc)$")
PACKAGE_NAME = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,99}$")


def _hash(parts: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(sorted(parts)).encode()).hexdigest()[:12]


def build(targets: list[Target], findings: list[Finding], settings: Settings,
          updates: dict[str, ImageUpdate], running_kernel: str = "") -> list[Candidate]:
    """The fix candidates. ``running_kernel``: the release of the host kernel, e.g. 7.0.0-44-generic; empty: unknown."""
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
            result += _host_candidates(target, fixable, settings, running_kernel)
        elif target.image_ref.startswith(settings.docker.aio_image_prefix):
            aio_targets.append(target)
        elif not target.digest_ref:
            result += _local_candidates(target, fixable, settings)
        else:
            result += _registry_candidates(target, fixable, settings, updates.get(target.id))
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


def kernel_version(text: str) -> tuple[int, ...] | None:
    """The version of a kernel release or package as numbers, e.g. (7, 0, 0, 44) for 7.0.0-44-generic."""
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)-(\d+)", text)
    return tuple(int(part) for part in match.groups()) if match is not None else None


def _old_kernel(package: str, running: tuple[int, ...] | None) -> bool:
    """True for a package of a kernel version older than the running kernel."""
    match = VERSIONED_KERNEL.match(package)
    version = kernel_version(match.group(1)) if match is not None else None
    return running is not None and version is not None and version < running


def _host_candidates(target: Target, fixable: list[Finding], settings: Settings,
                     running_kernel: str = "") -> list[Candidate]:
    groups: dict[str, list[Finding]] = {}
    manual: list[Finding] = []
    old_kernels: list[Finding] = []
    running = kernel_version(running_kernel)
    for finding in fixable:
        if finding.package_type not in APT_PACKAGE_TYPES or not PACKAGE_NAME.match(finding.package):
            manual.append(finding)
        elif _old_kernel(finding.package, running):
            old_kernels.append(finding)
        elif KERNEL.match(finding.package) or VERSIONED_KERNEL.match(finding.package) or REBOOT.match(finding.package):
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
        packages = upgrade_packages([f.package for f in members])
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
            steps=kernel_steps(settings.deployment) if group == "reboot" else (),
        ))
    if old_kernels:
        versions = sorted({m.group(1) for f in old_kernels if (m := VERSIONED_KERNEL.match(f.package)) is not None},
                          key=lambda v: kernel_version(v) or ())
        result.append(Candidate(
            key=f"remove_old_kernels:{target.id}:{_hash(versions)}",
            kind=FixKind.REMOVE_OLD_KERNELS,
            target_ids=(target.id,),
            packages=(),
            finding_keys=tuple(finding_key(f) for f in old_kernels),
            risk=max_risk(*(f.risk for f in old_kernels)),
            impact=Impact.LOW,
            reason="The packages belong to kernels that do not run. The fix only purges them: no service stops, "
                   "no reboot is necessary.",
            default_summary=f"Remove the old kernels of the host: {', '.join(versions)}",
            facts=(f"The running kernel is {running_kernel}. The findings are in older kernel versions: "
                   f"{', '.join(versions)}. The fix purges their packages; it installs nothing and needs no reboot.",),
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
            steps=host_library_steps(manual, settings.deployment),
        ))
    return result


def kernel_meta(flavour: str) -> tuple[str, ...]:
    return tuple(f"linux-{kind}{flavour}" for kind in KERNEL_META_KINDS)


def upgrade_packages(names: list[str]) -> tuple[str, ...]:
    """The packages to upgrade. A package of one kernel version becomes the kernel meta packages of its flavour."""
    packages: set[str] = set()
    for name in names:
        match = VERSIONED_KERNEL.match(name)
        if match is None:
            packages.add(name)
        else:
            packages.update(kernel_meta(match.group(2) or "generic"))
    return tuple(sorted(packages))


def covers(package: str, chosen: set[str]) -> bool:
    """True if an apt fix of the chosen packages fixes a finding of the package."""
    if package in chosen:
        return True
    match = VERSIONED_KERNEL.match(package)
    return match is not None and kernel_meta(match.group(2) or "generic")[0] in chosen


def _repository(image_ref: str) -> str:
    try:
        return parse_reference(image_ref).name.rsplit("/", 1)[-1]
    except RegistryError:
        return ""


def _local_candidates(target: Target, fixable: list[Finding], settings: Settings) -> list[Candidate]:
    """A local build: OS packages need a new base image; libraries need new pins in the project."""
    name = _repository(target.image_ref)
    local = settings.deployment.local_images.get(name)
    is_self = name == _repository(settings.docker.self_image)
    containers = ", ".join(target.containers)
    result: list[Candidate] = []
    os_findings = [f for f in fixable if f.os_layer]
    lib_findings = [f for f in fixable if not f.os_layer]
    if os_findings:
        keys = tuple(finding_key(f) for f in os_findings)
        risk = max_risk(*(f.risk for f in os_findings))
        steps = rebuild_steps(target, local, settings.deployment) if local is not None else ()
        if local is not None and not is_self:
            result.append(Candidate(
                key=f"rebuild:{target.id}:{target.image_id[-12:]}", kind=FixKind.REBUILD, target_ids=(target.id,),
                packages=(), finding_keys=keys, risk=risk, impact=Impact.MEDIUM,
                reason=f"The new image replaces {containers}: the service stops for a moment.",
                default_summary=f"Build {target.image_ref} again with the newest base image ({containers})",
                steps=steps, facts=("the OS packages of the base image have fixes",),
            ))
        else:
            why = ("The service would stop its own fix." if is_self
                   else "The image is not in deployment.local_images of the configuration.")
            result.append(Candidate(
                key=f"manual:{target.id}:rebuild:{target.image_id[-12:]}", kind=FixKind.MANUAL,
                target_ids=(target.id,), packages=(), finding_keys=keys, risk=risk, impact=Impact.HIGH,
                reason=why, default_summary=f"Build {target.image_ref} again with the newest base image",
                steps=steps,
            ))
    if lib_findings:
        result.append(Candidate(
            key=f"manual:{target.id}:libraries:{_hash(f'{f.package}={f.fixed}' for f in lib_findings)}",
            kind=FixKind.MANUAL, target_ids=(target.id,), packages=(),
            finding_keys=tuple(finding_key(f) for f in lib_findings),
            risk=max_risk(*(f.risk for f in lib_findings)), impact=Impact.HIGH,
            reason="The libraries are pinned in the project: new pins are a change of the code.",
            default_summary=f"Raise the pinned libraries of {target.image_ref}",
            steps=library_steps(target, lib_findings, local, settings.deployment) if local is not None else (),
        ))
    return result


def _registry_candidates(target: Target, fixable: list[Finding], settings: Settings,
                         update: ImageUpdate | None) -> list[Candidate]:
    """An image from a registry: a pull of the rebuilt tag, a newer tag, or nothing yet."""
    containers = ", ".join(target.containers)
    ids = {(f.package, f.vuln_id): f for f in fixable}
    result: list[Candidate] = []
    covered: set[tuple[str, str]] = set()
    if update is not None and update.rebuilt and target.compose:
        fixed = [ids[i] for i in sorted(update.rebuilt_fixes) if i in ids]
        covered |= update.rebuilt_fixes
        result.append(Candidate(
            key=f"pull_recreate:{target.id}:{update.rebuilt[7:19]}", kind=FixKind.PULL_RECREATE,
            target_ids=(target.id,), packages=(), finding_keys=tuple(finding_key(f) for f in fixed),
            risk=max_risk(*(f.risk for f in fixed)), impact=Impact.MEDIUM,
            reason=f"The pull and the new container stop {containers} for a moment.",
            default_summary=f"Pull the rebuilt {target.image_ref} and create {containers} again",
            facts=(f"the same tag was rebuilt upstream; the new image fixes {len(fixed)} of {len(ids)} findings",),
        ))
    rest = [f for key, f in ids.items() if key not in covered]
    if not rest:
        return result
    if update is not None and update.image is not None and update.patch_tag and update.patch_fixes - covered:
        fixed = [ids[i] for i in sorted(update.patch_fixes - covered) if i in ids]
        result.append(Candidate(
            key=f"manual:{target.id}:tag:{update.patch_tag}", kind=FixKind.MANUAL, target_ids=(target.id,),
            packages=(), finding_keys=tuple(finding_key(f) for f in fixed), risk=max_risk(*(f.risk for f in fixed)),
            impact=Impact.HIGH, reason="A new tag is a change of the deployment project.",
            default_summary=f"Raise {target.image_ref} to {update.patch_tag} ({containers})",
            steps=tag_steps(target, update.image, update.patch_tag, settings.deployment, minor=False),
            facts=(f"newer patch tag {update.patch_tag} fixes {len(fixed)} findings",),
        ))
        return result
    if update is not None and update.image is not None and update.other_tag:
        result.append(Candidate(
            key=f"manual:{target.id}:upgrade:{update.other_tag}", kind=FixKind.MANUAL, target_ids=(target.id,),
            packages=(), finding_keys=tuple(finding_key(f) for f in rest), risk=max_risk(*(f.risk for f in rest)),
            impact=Impact.HIGH, reason="No patch fixes the findings. A minor or major upgrade needs a decision.",
            default_summary=f"Decide on an upgrade of {target.image_ref} to {update.other_tag} ({containers})",
            steps=tag_steps(target, update.image, update.other_tag, settings.deployment, minor=True),
            facts=(f"no patch fix; newer version {update.other_tag} is not scanned"
                   + (f"; newest major version {update.major_tag}" if update.major_tag
                      and update.major_tag != update.other_tag else ""),),
        ))
        return result
    reason = f"The registry could not be read: {update.error}" if update is not None and update.error \
        else "The registry has no image that fixes the findings yet."
    result.append(Candidate(
        key=f"waiting:{target.id}:{target.image_id[-12:]}", kind=FixKind.WAITING, target_ids=(target.id,),
        packages=(), finding_keys=tuple(finding_key(f) for f in rest), risk=max_risk(*(f.risk for f in rest)),
        impact=Impact.LOW, reason=reason, default_summary=f"Wait for an upstream fix of {target.image_ref}",
    ))
    return result

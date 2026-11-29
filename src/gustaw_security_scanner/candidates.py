"""Make the fix candidates from the findings. The rules give the lowest impact of each candidate.

The planner can raise the risk and the impact of a candidate, but not lower them. It cannot add a candidate.
"""
from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .config import DeploymentSettings, LocalImage, Settings
from .models import Candidate, Finding, FixKind, Impact, Risk, Target, TargetKind, finding_key, max_risk
from .registry import RegistryError, parse_reference
from .steps import (PYTHON_PACKAGE_TYPES, SEED_PACKAGES, aio_steps, base_image_steps, build_file_steps,
                    go_binary_steps, host_library_steps, host_library_summary, kernel_steps, library_summary,
                    library_tail, python_library_steps, snapshot_steps, tag_steps, vendored_steps)
from .upstream import BaseImageCheck, ImageUpdate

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
          updates: dict[str, ImageUpdate], running_kernel: str = "",
          bases: dict[str, BaseImageCheck] | None = None) -> list[Candidate]:
    """The fix candidates. ``running_kernel``: the release of the host kernel, e.g. 7.0.0-44-generic; empty: unknown.

    ``bases``: the registry check of the base image of a local image, by target ID.
    """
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
            result += _local_candidates(target, fixable, settings, (bases or {}).get(target.id))
        else:
            result += _registry_candidates(target, fixable, settings, updates.get(target.id))
    return result + _aio_candidates(aio_targets, by_target, updates, settings)


def _aio_candidates(targets: list[Target], by_target: dict[str, list[Finding]],
                    updates: dict[str, ImageUpdate], settings: Settings) -> list[Candidate]:
    """Nextcloud AIO: a manual update, if the registry has a newer image of an AIO container that fixes findings.

    The update is manual: in the AIO interface, or automatic by AIO. Each finding that no newer image fixes waits for
    an upstream fix.
    """
    fixed: list[Finding] = []
    updated: list[Target] = []
    result: list[Candidate] = []
    for target in targets:
        update = updates.get(target.id)
        fixes = update.rebuilt_fixes if update is not None and update.rebuilt else frozenset()
        mine = [f for f in by_target[target.id] if (f.package, f.vuln_id) in fixes]
        rest = [f for f in by_target[target.id] if (f.package, f.vuln_id) not in fixes]
        if mine:
            fixed += mine
            updated.append(target)
        if rest:
            result.append(_waiting(target, rest, update))
    if fixed:
        result.insert(0, Candidate(
            key=f"manual:aio_update:{_hash(updates[t.id].rebuilt for t in updated)}", kind=FixKind.MANUAL,
            target_ids=tuple(t.id for t in updated), packages=(), finding_keys=tuple(finding_key(f) for f in fixed),
            risk=max_risk(*(f.risk for f in fixed)), impact=Impact.HIGH,
            reason="The Nextcloud AIO update is manual, in the AIO interface, or automatic by AIO. It stops and "
                   "starts the Nextcloud containers.",
            default_summary="Update Nextcloud AIO in its interface",
            steps=aio_steps(updated, settings.docker.aio_mastercontainer, settings.deployment),
            facts=(f"the registry has newer images of {', '.join(t.name for t in updated)}; they fix "
                   f"{len(fixed)} findings",),
        ))
    return result


def _waiting(target: Target, findings: list[Finding], update: ImageUpdate | None) -> Candidate:
    reason = f"The registry could not be read: {update.error}" if update is not None and update.error \
        else "The registry has no image that fixes the findings yet."
    return Candidate(
        key=f"waiting:{target.id}:{target.image_id[-12:]}", kind=FixKind.WAITING, target_ids=(target.id,),
        packages=(), finding_keys=tuple(finding_key(f) for f in findings), risk=max_risk(*(f.risk for f in findings)),
        impact=Impact.LOW, reason=reason, default_summary=f"Wait for an upstream fix of {target.image_ref}",
    )


KernelVersion = tuple[int, ...] | None


def kernel_version(text: str) -> KernelVersion:
    """The version of a kernel release or package as numbers, e.g. (7, 0, 0, 44) for 7.0.0-44-generic."""
    match = re.match(r"^(\d+)\.(\d+)\.(\d+)-(\d+)", text)
    return tuple(int(part) for part in match.groups()) if match is not None else None


def _old_kernel(package: str, running: KernelVersion) -> bool:
    """True for a package of a kernel version older than the running kernel."""
    match = VERSIONED_KERNEL.match(package)
    version = kernel_version(match.group(1)) if match is not None else None
    return running is not None and version is not None and version < running


@dataclass(frozen=True)
class HostGroup:
    """A group of host findings with one fix. ``matches`` takes a finding and the running kernel version."""

    name: str
    matches: Callable[[Finding, KernelVersion], bool]
    build: Callable[[Target, list[Finding], Settings, str], Candidate]


@dataclass(frozen=True)
class AptGroup:
    """An apt upgrade of a group of host packages."""

    name: str
    impact: Impact
    reason: str
    summary: str
    reboot: bool = False  # true: the manual steps of a reboot

    def build(self, target: Target, members: list[Finding], settings: Settings, running_kernel: str) -> Candidate:
        packages = upgrade_packages([f.package for f in members])
        return Candidate(
            key=f"apt_upgrade:{target.id}:{self.name}:{_hash(f'{f.package}={f.fixed}' for f in members)}",
            kind=FixKind.APT_UPGRADE, target_ids=(target.id,), packages=packages,
            finding_keys=tuple(finding_key(f) for f in members), risk=max_risk(*(f.risk for f in members)),
            impact=self.impact, reason=self.reason,
            default_summary=f"{self.summary}: {', '.join(packages[:8])}{' …' if len(packages) > 8 else ''}",
            steps=kernel_steps(settings.deployment) if self.reboot else (),
        )


def _old_kernels(target: Target, members: list[Finding], settings: Settings, running_kernel: str) -> Candidate:
    versions = sorted({m.group(1) for f in members if (m := VERSIONED_KERNEL.match(f.package)) is not None},
                      key=lambda v: kernel_version(v) or ())
    return Candidate(
        key=f"remove_old_kernels:{target.id}:{_hash(versions)}", kind=FixKind.REMOVE_OLD_KERNELS,
        target_ids=(target.id,), packages=(), finding_keys=tuple(finding_key(f) for f in members),
        risk=max_risk(*(f.risk for f in members)), impact=Impact.LOW,
        reason="The packages belong to kernels that do not run. The fix runs apt-get autoremove --purge: it removes "
               "each package that apt marks as removable, the old kernels included. No service stops, no reboot is "
               "necessary.",
        default_summary=f"Remove the old kernels and the other removable packages of the host: {', '.join(versions)}",
        facts=(f"The running kernel is {running_kernel}. The findings are in older kernel versions: "
               f"{', '.join(versions)}. The fix runs apt-get autoremove --purge: apt removes each package that it "
               f"marks as removable, these kernels included. apt keeps the running kernel and the newest kernels: "
               f"their packages stay. The fix installs nothing and needs no reboot.",),
    )


def _host_libraries(target: Target, members: list[Finding], settings: Settings, running_kernel: str) -> Candidate:
    packages = tuple(sorted({f.package for f in members}))
    return Candidate(
        key=f"manual:{target.id}:libraries:{_hash(f'{f.package}={f.fixed}' for f in members)}",
        kind=FixKind.MANUAL, target_ids=(target.id,), packages=packages,
        finding_keys=tuple(finding_key(f) for f in members), risk=max_risk(*(f.risk for f in members)),
        impact=Impact.HIGH, reason="These packages are not from apt. The pipeline has no automatic fix for them.",
        default_summary=host_library_summary(settings.deployment.host_name, members),
        steps=host_library_steps(members, settings.deployment),
        facts=_vendored_fact([f for f in members if f.vendored]) + _seed_fact(members),
        fixed_summary=True,
    )


def _apt(finding: Finding) -> bool:
    return finding.package_type in APT_PACKAGE_TYPES and PACKAGE_NAME.match(finding.package) is not None


def _reboot(package: str) -> bool:
    return any(rule.match(package) for rule in (KERNEL, VERSIONED_KERNEL, REBOOT))


PACKAGES = AptGroup("packages", Impact.LOW, "The services keep running. needrestart only lists the processes to "
                    "restart.", "Upgrade host packages")
DOCKER = AptGroup("docker", Impact.MEDIUM, "The upgrade restarts dockerd: each container, Nextcloud included, stops "
                  "for a time.", "Upgrade the Docker engine of the host")
REBOOT_GROUP = AptGroup("reboot", Impact.HIGH, "The fix is active only after a reboot of the host. The reboot is a "
                        "manual step.", "Upgrade the kernel or core libraries of the host", reboot=True)
# The first group that matches a finding gets it.
HOST_GROUPS: tuple[HostGroup, ...] = (
    HostGroup("libraries", lambda f, running: not _apt(f), _host_libraries),
    HostGroup("old_kernels", lambda f, running: _old_kernel(f.package, running), _old_kernels),
    HostGroup("reboot", lambda f, running: _reboot(f.package), REBOOT_GROUP.build),
    HostGroup("docker", lambda f, running: DOCKER_ENGINE.match(f.package) is not None, DOCKER.build),
    HostGroup("packages", lambda f, running: True, PACKAGES.build),
)


def _host_candidates(target: Target, fixable: list[Finding], settings: Settings,
                     running_kernel: str = "") -> list[Candidate]:
    """One fix for each group of host findings, in the order of HOST_GROUPS."""
    running = kernel_version(running_kernel)
    members: dict[str, list[Finding]] = {}
    for finding in fixable:
        group = next(g for g in HOST_GROUPS if g.matches(finding, running))
        members.setdefault(group.name, []).append(finding)
    return [g.build(target, members[g.name], settings, running_kernel) for g in HOST_GROUPS if g.name in members]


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


def apt_snapshot_now() -> str:
    """The apt snapshot of now, e.g. 20261124T101500Z: it has each fix that the scan knows."""
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _repository(image_ref: str) -> str:
    try:
        return parse_reference(image_ref).name.rsplit("/", 1)[-1]
    except RegistryError:
        return ""


def _local_candidates(target: Target, fixable: list[Finding], settings: Settings,
                      base: BaseImageCheck | None = None) -> list[Candidate]:
    """A local build. Its Dockerfile pins the OS packages to an apt snapshot, and the project pins the libraries:
    each fix is a change of the code."""
    local = settings.deployment.local_images.get(_repository(target.image_ref))
    result: list[Candidate] = []
    os_findings = [f for f in fixable if f.os_layer]
    lib_findings = [f for f in fixable if not f.os_layer]
    if os_findings:
        snapshot = apt_snapshot_now()
        result.append(Candidate(
            key=f"manual:{target.id}:snapshot:{_hash(f'{f.package}={f.fixed}' for f in os_findings)}",
            kind=FixKind.MANUAL, target_ids=(target.id,), packages=(),
            finding_keys=tuple(finding_key(f) for f in os_findings),
            risk=max_risk(*(f.risk for f in os_findings)), impact=Impact.HIGH,
            reason="The Dockerfile pins the OS packages to an apt snapshot: a newer snapshot is a change of the code."
            if local is not None else "The image is not in deployment.local_images of the configuration.",
            default_summary=f"Raise the apt snapshot of {target.image_ref} to {snapshot}",
            steps=snapshot_steps(target, local, settings.deployment, snapshot) if local is not None else (),
            facts=("the Ubuntu archive has the fixed OS packages; a newer apt snapshot installs them",),
        ))
    groups: dict[str, list[Finding]] = {}
    for finding in lib_findings:
        groups.setdefault(library_group(finding.package_type), []).append(finding)
    for name in sorted(groups):
        result.append(_library_candidate(target, name, groups[name], local, settings.deployment, base))
    return result


GO_BINARY_TYPES = frozenset({"gobinary"})
PYTHON_GROUP = "python"
GO_GROUP = "go"
OwnSteps = Callable[[list[Finding], LocalImage], tuple[str, ...]]


def library_group(package_type: str) -> str:
    """The group of a library finding of a local image: python, go, or its Trivy type, e.g. node-pkg."""
    if package_type in PYTHON_PACKAGE_TYPES:
        return PYTHON_GROUP
    if package_type in GO_BINARY_TYPES:
        return GO_GROUP
    return re.sub(r"[^a-z0-9_.-]+", "-", package_type.lower()).strip("-") or "unknown"


def _base_fact(base: BaseImageCheck | None) -> tuple[str, ...]:
    if base is None or base.image is None:
        return ()
    tag = base.image.with_tag(base.image.tag)
    if base.incomplete:
        return (f"the base image label {base.reference} is incomplete: {base.error}; the registry was not asked",)
    if base.error:
        return (f"the registry check of the base image {tag} failed",)
    if base.newer:
        return (f"the registry has a newer digest of the base image {tag}; it is not scanned",)
    return (f"the registry has no newer digest of the base image {tag}",)


def library_facts(own: list[Finding], base_files: list[Finding], base: BaseImageCheck | None,
                  vendored: list[Finding] | None = None) -> tuple[str, ...]:
    """The facts of a library fix for the planner: where the files come from, and which packages are build tools.

    ``vendored``: the findings of the packages that an SBOM lists. They do not give the fact of a build tool.
    """
    facts: list[str] = []
    if base_files:
        facts.append(f"file of the base image: {', '.join(sorted({f.package for f in base_files}))}")
        facts += _base_fact(base)
    if own:
        facts.append(f"file of the project's build: {', '.join(sorted({f.package for f in own}))}")
    return tuple(facts) + _vendored_fact(vendored or []) + _seed_fact([*own, *base_files])


def _vendored_fact(vendored: list[Finding]) -> tuple[str, ...]:
    """The fact for the planner that an SBOM lists the packages: copies inside another package, e.g. pip."""
    names = sorted({f.package for f in vendored})
    return (f"vendored copy listed by an SBOM (e.g. in pip): {', '.join(names)}; a pin does not change them",) \
        if names else ()


def _seed_fact(findings: list[Finding]) -> tuple[str, ...]:
    """The fact for the planner that the venv seed packages are build tools. A vendored package is not one."""
    seed = sorted({f.package for f in findings if not f.vendored and f.package in SEED_PACKAGES
                   and f.package_type in PYTHON_PACKAGE_TYPES})
    return (f"build tool, not run by the service: {', '.join(seed)}",) if seed else ()


def _library_candidate(target: Target, group: str, members: list[Finding], local: LocalImage | None,
                       deployment: DeploymentSettings, base: BaseImageCheck | None = None) -> Candidate:
    """One manual fix for each group of the libraries of a local image.

    The key of the Python group is manual:<target>:libraries:<hash>. The key of each other group is
    manual:<target>:libraries-<group>:<hash>. The files of the base image (layer) and the vendored packages stay in
    the group of their type. A vendored package does not count as a file of the base image.
    The summary comes from the fixed versions: the plan does not change it.
    """
    own_steps: OwnSteps
    if group == PYTHON_GROUP:
        part, own_steps, prefix = "libraries", python_library_steps, ""
        reason = "The libraries are pinned in the project: new pins are a change of the code."
    elif group == GO_GROUP:
        part, own_steps, prefix = f"libraries-{group}", go_binary_steps, "Go "
        reason = "The Go binaries come from the image build: a newer source is a change of the Dockerfile."
    else:
        part, own_steps, prefix = f"libraries-{group}", build_file_steps, ""
        reason = "The files come from the image build: a newer source is a change of the Dockerfile."
    vendored = [f for f in members if f.vendored]
    base_files = [f for f in members if f.in_base_image and not f.vendored]
    own = [f for f in members if not f.in_base_image and not f.vendored]
    if base_files and not own:
        reason = "The files come from the base image: a removal or a new base image is a change of the Dockerfile."
    if vendored and not own and not base_files:
        reason = "The packages are copies inside another package: a removal of that package is a change of the " \
                 "Dockerfile."
    steps: tuple[str, ...] = ()
    if local is not None:
        steps = ((own_steps(own, local) if own else ())
                 + (base_image_steps(base_files, local, base) if base_files else ())
                 + (vendored_steps(vendored, "in the image", "the image") if vendored else ())
                 + library_tail(target, local, deployment))
    return Candidate(
        key=f"manual:{target.id}:{part}:{_hash(f'{f.package}={f.fixed}' for f in members)}",
        kind=FixKind.MANUAL, target_ids=(target.id,), packages=(),
        finding_keys=tuple(finding_key(f) for f in members),
        risk=max_risk(*(f.risk for f in members)), impact=Impact.HIGH,
        reason=reason if local is not None else "The image is not in deployment.local_images of the configuration.",
        default_summary=library_summary(_repository(target.image_ref) or target.name, prefix, own, base_files,
                                        vendored),
        steps=steps,
        facts=library_facts(own, base_files, base, vendored),
        fixed_summary=True,
    )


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
    result.append(_waiting(target, rest, update))
    return result

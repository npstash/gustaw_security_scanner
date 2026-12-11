"""The data of a scan run: targets, findings, fix candidates and fix actions."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Risk(Enum):
    """How dangerous a problem is.

    LOW: a compromise soon is unlikely. HIGH: a compromise is likely, but an immediate action is not necessary.
    CRITICAL: a compromise can occur at any time.
    """

    LOW = "low"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RISK_RANK[self]


_RISK_RANK: dict[Risk, int] = {Risk.LOW: 0, Risk.HIGH: 1, Risk.CRITICAL: 2}


class Impact(Enum):
    """What a fix does to the services.

    LOW: automatic, no interruption of a service. MEDIUM: automatic after an approval, a service stops for a time.
    HIGH: a reboot or a manual step is necessary.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return _IMPACT_RANK[self]


_IMPACT_RANK: dict[Impact, int] = {Impact.LOW: 0, Impact.MEDIUM: 1, Impact.HIGH: 2}


def max_risk(*values: Risk) -> Risk:
    return max(values, key=lambda value: value.rank)


def max_impact(*values: Impact) -> Impact:
    return max(values, key=lambda value: value.rank)


def risk_from_severity(severity: str) -> Risk:
    """The risk of a Trivy severity: CRITICAL is critical, HIGH is high, each other severity is low."""
    upper = severity.upper()
    if upper == "CRITICAL":
        return Risk.CRITICAL
    if upper == "HIGH":
        return Risk.HIGH
    return Risk.LOW


class TargetKind(Enum):
    HOST = "host"
    IMAGE = "image"


class ScanMethod(Enum):
    """How Trivy reads a target."""

    ROOTFS = "rootfs"  # the host file system, read-only
    REMOTE = "remote"  # the image from its registry, by digest
    ARCHIVE = "archive"  # the local image as a tar file: the containers.run mount source image:<id>


@dataclass(frozen=True)
class ComposeRef:
    """The Compose labels of a container."""

    project: str
    service: str
    working_dir: str
    config_files: tuple[str, ...]


@dataclass(frozen=True)
class Target:
    """One thing that Trivy scans: the host, or one image."""

    id: str
    kind: TargetKind
    name: str
    method: ScanMethod
    image_ref: str = ""  # the reference that the containers use, e.g. ollama/ollama:latest
    image_id: str = ""
    digest_ref: str = ""  # repository@sha256:..., for ScanMethod.REMOTE
    containers: tuple[str, ...] = ()
    compose: tuple[ComposeRef, ...] = ()
    ports: tuple[str, ...] = ()  # the published ports, e.g. 0.0.0.0:4096, or "host network"
    exposure: str = ""  # how the containers are reachable, for the planner
    base_image: str = ""  # the label gustaw.base.image of a local image, e.g. ubuntu:26.04@sha256:...; else empty


@dataclass(frozen=True)
class Finding:
    """One vulnerability of one package in one target."""

    target_id: str
    vuln_id: str
    package: str
    package_type: str  # e.g. ubuntu, debian, alpine, python-pkg, node-pkg, gobinary
    installed: str
    fixed: str  # empty if no fix is known
    severity: str
    title: str = ""
    # The files of the package in the target: PkgPath of Trivy, else the Target of its result, e.g.
    # usr/local/bin/hostops for a Go binary. Empty if Trivy gives none.
    locations: tuple[str, ...] = ()
    # True if the layer of the package is the first layer of the image: the package comes from the base image.
    in_base_image: bool = False
    # True if an SBOM in the target lists the package, e.g. pip/_vendor/bom.cdx.json of pip (Trivy AnalyzedBy
    # "sbom"): the package is a copy inside another package. A pin does not change it.
    vendored: bool = False

    @property
    def risk(self) -> Risk:
        return risk_from_severity(self.severity)

    @property
    def fixable(self) -> bool:
        return self.fixed != ""

    @property
    def os_layer(self) -> bool:
        """A package of the operating system, not a library of a language."""
        return self.package_type in OS_PACKAGE_TYPES


OS_PACKAGE_TYPES = frozenset({"ubuntu", "debian", "alpine", "wolfi", "chainguard", "redhat", "centos", "rocky",
                              "alma", "amazon", "oracle", "photon", "suse", "opensuse", "opensuse.leap",
                              "opensuse.tumbleweed", "azurelinux", "cbl-mariner", "bitnami"})


class FixKind(Enum):
    """The fix kinds of the pipeline. Each kind has a fixed command template in the executor."""

    APT_UPGRADE = "apt_upgrade"  # upgrade installed packages of the host
    PULL_RECREATE = "pull_recreate"  # pull the image tag again and create its Compose services again
    REMOVE_OLD_KERNELS = "remove_old_kernels"  # apt-get autoremove --purge: the removable packages, old kernels included
    MANUAL = "manual"  # no command: a person does the steps
    WAITING = "waiting"  # no fix is available upstream yet; nothing to do


@dataclass(frozen=True)
class Candidate:
    """A fix that the pipeline can do, made from the findings. The planner selects and describes candidates."""

    key: str
    kind: FixKind
    target_ids: tuple[str, ...]
    packages: tuple[str, ...]
    finding_keys: tuple[str, ...]
    risk: Risk
    impact: Impact
    reason: str  # why the impact has this value
    default_summary: str
    steps: tuple[str, ...] = ()  # the manual steps, exact commands where possible
    facts: tuple[str, ...] = ()  # facts for the planner, e.g. "the same tag was rebuilt upstream"
    fixed_summary: bool = False  # true: the plan keeps default_summary and ignores the summary of the agent


class ActionStatus(Enum):
    PLANNED = "planned"
    AUTO = "auto"  # runs without an approval
    AWAITING = "awaiting"  # waits for an approval in Mattermost
    MANUAL = "manual"  # a person must do it; the pipeline runs nothing
    APPROVED = "approved"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"
    SUPERSEDED = "superseded"  # a later scan found another fix of the same kind for the same target
    RESOLVED = "resolved"  # a later scan did not find it any more
    IGNORED = "ignored"  # a person ignores it: a later scan does not post it again


# The first states of a fix: its root post shows its description and no status line.
FIRST_STATES = (ActionStatus.PLANNED, ActionStatus.AUTO, ActionStatus.AWAITING, ActionStatus.MANUAL)


@dataclass
class FixAction:
    """A fix of a run, after the plan and the classification."""

    id: str
    run_id: str
    key: str  # the same fix in two runs has the same key
    kind: FixKind
    target_ids: tuple[str, ...]
    packages: tuple[str, ...]
    risk: Risk
    impact: Impact
    summary: str
    effect: str
    manual_steps: tuple[str, ...]
    finding_keys: tuple[str, ...]
    status: ActionStatus = ActionStatus.PLANNED
    remark: str = ""  # a remark of the planner, e.g. that the fix has little value
    post_id: str = ""  # the root post of the fix in Mattermost
    dry: bool = False  # a fix of a dry run: it runs no command
    approved_line: str = ""  # the approval, e.g. "Approved at … by …"; empty without an approval
    status_line: str = ""  # the last other state change, e.g. "Done at …"; empty in the first state
    description_post_id: str = ""  # the reply with the description, after the fix left its first state
    target_name: str = ""  # the short name for the header, e.g. host or nextcloud-aio (9 containers)
    target_text: str = ""  # each container of the targets
    token: str = ""
    approved_by: str = ""
    approved_at: str = ""  # ISO 8601, UTC
    result: str = ""


def finding_key(finding: Finding) -> str:
    return f"{finding.target_id}|{finding.package}|{finding.vuln_id}"

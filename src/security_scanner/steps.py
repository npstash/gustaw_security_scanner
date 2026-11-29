"""The manual steps of a fix: exact files, lines and commands, for a person or for a coding agent."""
from __future__ import annotations

import posixpath
from dataclasses import dataclass

from .config import DeploymentSettings, LocalImage
from .models import Finding, Target
from .registry import ImageName
from .upstream import BaseImageCheck
from .versions import compare, fix_version

MAX_PACKAGES = 12
GO_TYPES = frozenset({"gobinary"})


def deploy_folder(target: Target) -> str:
    """The folder of the service in the deployment project: the name of the deploy folder on the host."""
    for ref in target.compose:
        return posixpath.basename(ref.working_dir.rstrip("/"))
    return ""


def _check(target: Target) -> str:
    return _check_names(target.containers)


def _check_names(containers: tuple[str, ...]) -> str:
    names = " ".join(f"--filter name=^{c}$" for c in containers)
    return f"Check: `docker ps {names} --format '{{{{.Names}}}} {{{{.Image}}}} {{{{.Status}}}}'` shows each container Up."


def _deploy(d: DeploymentSettings, folder: str, options: str = "") -> str:
    return (f"On {d.host_name}: `git -C {d.host_clone} pull --ff-only && {d.host_clone}/{folder}/deploy.sh"
            f"{' ' + options if options else ''}`")


def tag_steps(target: Target, image: ImageName, new_tag: str, d: DeploymentSettings, minor: bool) -> tuple[str, ...]:
    folder = deploy_folder(target)
    new_ref = image.with_tag(new_tag)
    steps: list[str] = []
    if minor:
        steps.append(f"Decide first: {image.tag} → {new_tag} is a minor or major upgrade. Read the release notes of "
                     f"{image.name}. It can change the data, e.g. a database migration. Back up the data folders "
                     f"that `{d.workspace_folder}/{folder}/README.md` lists.")
    steps += [
        f"In the workspace, in `{d.workspace_folder}/{folder}/compose.yaml`: change `image: {target.image_ref}` "
        f"to `image: {new_ref}`. If `{folder}/README.md` names the version, change it too.",
        f"Commit and push only these files: `git -C {d.workspace_folder} commit -m \"{folder}: {image.name} {new_tag}\" "
        f"-- {folder}/compose.yaml {folder}/README.md && git -C {d.workspace_folder} push`",
        _deploy(d, folder),
        _check(target),
    ]
    return tuple(steps)


SEED_PACKAGES = frozenset({"pip", "setuptools", "wheel"})  # the venv seed of `python3 -m venv` (ensurepip)
SUMMARY_ITEMS = 4  # the packages or files that a summary names


@dataclass(frozen=True)
class Bump:
    """The fixed version of one package: the highest of the fixed versions that its findings need."""

    package: str
    installed: str
    fixed: str


def bumps(findings: list[Finding]) -> list[Bump]:
    """The fixed version of each package of the library findings, sorted by the package.

    Each finding gives the fixed version of the release line of the installed version. The highest of these
    versions fixes each finding of the package.
    """
    result: dict[str, Bump] = {}
    for finding in findings:
        if finding.fixable and not finding.os_layer:
            fixed = fix_version(finding.installed, finding.fixed)
            old = result.get(finding.package)
            if old is None or compare(fixed, old.fixed) > 0:
                result[finding.package] = Bump(finding.package, finding.installed, fixed)
    return [result[name] for name in sorted(result)]


def _bumps(findings: list[Finding]) -> str:
    """The fixed version of each package: e.g. "`requests` 2.31.0 → 2.32.4", and a note if the list is long."""
    items = bumps(findings)
    listed = ", ".join(f"`{b.package}` {b.installed} → {b.fixed}" for b in items[:MAX_PACKAGES])
    more = f" and {len(items) - MAX_PACKAGES} more (see the Trivy report)" if len(items) > MAX_PACKAGES else ""
    return listed + more


def _paths(findings: list[Finding]) -> list[str]:
    """The files of the findings as paths in the image, sorted. A location without a slash is the name of a
    language, e.g. Python, not a file."""
    return sorted({path if path.startswith("/") else f"/{path}" for f in findings for path in f.locations
                   if "/" in path})


def _files(findings: list[Finding]) -> str:
    """The files of the findings as paths in the image, e.g. "`/usr/local/bin/hostops`"."""
    paths = _paths(findings)
    if not paths:
        return "(the Trivy report gives the paths)"
    more = f" and {len(paths) - MAX_PACKAGES} more (see the Trivy report)" if len(paths) > MAX_PACKAGES else ""
    return ", ".join(f"`{path}`" for path in paths[:MAX_PACKAGES]) + more


def build_folder(local: LocalImage) -> str:
    """The folder that builds the image: the folder of its Dockerfile, e.g. a component of the project."""
    folder = posixpath.dirname(local.dockerfile)
    return posixpath.join(local.project_folder, folder) if folder else local.project_folder


def _dockerfile(local: LocalImage) -> str:
    return f"{local.project_folder}/{local.dockerfile}"


def _stdlib(findings: list[Finding]) -> str:
    return (" The module `stdlib` is the Go version that built the binary."
            if any(f.package == "stdlib" and f.package_type in GO_TYPES for f in findings) else "")


def _release(target: Target, local: LocalImage, d: DeploymentSettings) -> tuple[str, ...]:
    return (f"Commit and push `{local.project_folder}`.", _deploy(d, local.deploy_folder), _check(target))


def library_tail(target: Target, local: LocalImage, d: DeploymentSettings) -> tuple[str, ...]:
    """The steps after each change of the libraries: the tests, then the release."""
    return (f"Run `./run.sh test` in `{build_folder(local)}`.", *_release(target, local, d))


def python_library_steps(findings: list[Finding], local: LocalImage) -> tuple[str, ...]:
    """The Python packages of the project build: the project pins them. The venv seed packages get a new pin."""
    folder = build_folder(local)
    pinned = [f for f in findings if f.package not in SEED_PACKAGES]
    seed = [f for f in findings if f.package in SEED_PACKAGES]
    steps: list[str] = []
    if pinned:
        steps.append(f"In the workspace, in `{folder}`: raise the pins in `requirements.txt` or `pyproject.toml`: "
                     f"{_bumps(pinned)}. A package that is not pinned comes from another package: raise that one.")
    if seed:
        pins = ", ".join(f"`{b.package}=={b.fixed}`" for b in bumps(seed))
        steps.append(f"In the workspace, in `{folder}`: add {pins} to `requirements.txt`. The venv seed "
                     f"(`python3 -m venv`) installs these packages, not a pin: pip upgrades itself during the build.")
    return tuple(steps)


def go_binary_steps(findings: list[Finding], local: LocalImage) -> tuple[str, ...]:
    """The Go binaries of the project build: they come from the image build."""
    return (
        f"The Go binaries {_files(findings)} come from the image build, e.g. a `COPY --from` of another image or a "
        f"download. In the workspace, in `{_dockerfile(local)}`: raise their source to a version with these modules: "
        f"{_bumps(findings)}.{_stdlib(findings)}",
    )


def build_file_steps(findings: list[Finding], local: LocalImage) -> tuple[str, ...]:
    """The packages of another type in the project build, e.g. node-pkg or jar: they come from the image build."""
    return (
        f"The files {_files(findings)} come from the image build. In the workspace, raise their source in "
        f"`{_dockerfile(local)}`. The fixed versions: {_bumps(findings)}.",
    )


def base_image_steps(findings: list[Finding], local: LocalImage, base: BaseImageCheck | None) -> tuple[str, ...]:
    """The library files of the base image: remove them, or raise the base image.

    ``base`` is the registry check of the label gustaw.base.image; None without the label.
    """
    dockerfile = _dockerfile(local)
    paths = _paths(findings)[:MAX_PACKAGES]
    remove = (f"remove them in `{dockerfile}`, e.g. `RUN rm -f {' '.join(paths)}`" if paths
              else f"remove them in `{dockerfile}`")
    first = (f"The files {_files(findings)} come from the base image: the `FROM` of `{dockerfile}`. The fixed "
             f"versions: {_bumps(findings)}.{_stdlib(findings)}")
    if base is not None and base.image is not None and base.newer:
        new_ref = f"{base.image.with_tag(base.image.tag)}@{base.current}"
        return (first,
                f"Option 1: set `FROM`/`BASE_IMAGE` to `{new_ref}`. Not checked: the new image may still contain "
                f"the finding.",
                f"Option 2: if the service does not use these files, {remove}.")
    if base is not None and base.image is not None and not base.error:
        tag = base.image.with_tag(base.image.tag)
        return (first,
                f"The registry has no newer base image yet: `{tag}` still has the digest of `BASE_IMAGE`.",
                f"Option 1: if the service does not use these files, {remove}.",
                f"Option 2: raise `BASE_IMAGE` later: when the publisher ships a fix, set it to the new digest of "
                f"`{tag}`.")
    return (first,
            f"Option 1: if the service does not use these files, {remove}.",
            "Option 2: raise the digest of `FROM` when the publisher ships a fix.")


def _join(items: list[str]) -> str:
    """"a", "a and b", "a, b and c"; after SUMMARY_ITEMS items, "and N more"."""
    shown = items[:SUMMARY_ITEMS]
    if len(items) > SUMMARY_ITEMS:
        return f"{', '.join(shown)} and {len(items) - SUMMARY_ITEMS} more"
    return " and ".join([", ".join(shown[:-1]), shown[-1]]) if len(shown) > 1 else "".join(shown)


def library_summary(image: str, prefix: str, own: list[Finding], base: list[Finding]) -> str:
    """The summary of a library fix, from the fixed versions, e.g. "Raise aiohttp to 3.14.4 in the x image".

    ``prefix`` names the language of the packages, e.g. "Go "; empty for none.
    """
    parts: list[str] = []
    if own:
        parts.append("Raise " + _join([f"{prefix}{b.package} to {b.fixed}" for b in bumps(own)]))
    if base:
        files = _join(_paths(base)) or "the files"
        versions = ", ".join(f"{prefix}{b.package} {b.installed} → {b.fixed}" for b in bumps(base)[:SUMMARY_ITEMS])
        parts.append(f"{'r' if parts else 'R'}emove or update {files} ({versions}) of the base image")
    joined = parts[0] if len(parts) == 1 else f"{parts[0]}, and {parts[1]},"
    return f"{joined} in the {image} image"[:200]


def snapshot_steps(target: Target, local: LocalImage, d: DeploymentSettings, snapshot: str) -> tuple[str, ...]:
    """Raise the apt snapshot of a local image: its build then installs the fixed OS packages."""
    dockerfile = f"{local.project_folder}/{local.dockerfile}"
    return (
        f"In the workspace, in `{dockerfile}`: set `ARG APT_SNAPSHOT=` to `{snapshot}`.",
        f"Commit and push only this file: `git -C {local.project_folder} commit -m \"Raise the apt snapshot to "
        f"{snapshot}\" -- {local.dockerfile} && git -C {local.project_folder} push`",
        _deploy(d, local.deploy_folder),
        _check(target),
    )


def kernel_steps(d: DeploymentSettings) -> tuple[str, ...]:
    return (
        "Approve the fix: it installs the new kernel packages.",
        f"Reboot {d.host_name} at a quiet time: `sudo systemctl reboot`. Each service stops until the boot ends.",
        "Check after the boot: `uname -r` shows the new kernel version, and `docker ps` shows each container Up.",
    )


def aio_steps(targets: list[Target], mastercontainer: str, d: DeploymentSettings) -> tuple[str, ...]:
    """The Nextcloud AIO update is manual: in the AIO interface, or automatic by AIO with its daily backup."""
    containers = tuple(sorted({c for t in targets for c in t.containers}))
    return (
        f"Open the Nextcloud AIO interface of {d.host_name}. The mastercontainer `{mastercontainer}` serves it, by "
        f"default on port 8080 of the host.",
        "If the interface offers a new version of the mastercontainer, update it first. Then click \"Stop "
        "containers\", then \"Start and update containers\". The Nextcloud containers stop for a time.",
        "Or let AIO do it: with automatic updates in its daily backup, AIO updates the containers at the time of "
        "the backup. Then mark this fix done after the next backup.",
        _check_names(containers),
    )


def host_library_steps(findings: list[Finding], d: DeploymentSettings) -> tuple[str, ...]:
    names = sorted({f"{f.package} ({f.package_type})" for f in findings if f.fixable})[:MAX_PACKAGES]
    return (
        f"On {d.host_name}: update these packages with the tool that installed them (pip, npm, …): "
        f"{', '.join(names)}. The Trivy report of the host gives the paths.",
    )

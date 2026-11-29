"""The manual steps of a fix: exact files, lines and commands, for a person or for a coding agent."""
from __future__ import annotations

import posixpath

from .config import DeploymentSettings, LocalImage
from .models import Finding, Target
from .registry import ImageName

MAX_PACKAGES = 12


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


def _bumps(findings: list[Finding]) -> str:
    """The fixed version of each package: e.g. "`requests` 2.31.0 → 2.32.4", and a note if the list is long."""
    bumps: dict[str, tuple[str, str]] = {}
    for finding in findings:
        if finding.fixable and not finding.os_layer:
            old = bumps.get(finding.package)
            if old is None or finding.fixed > old[1]:
                bumps[finding.package] = (finding.installed, finding.fixed)
    items = sorted(bumps.items())[:MAX_PACKAGES]
    listed = ", ".join(f"`{name}` {old} → {new}" for name, (old, new) in items)
    more = f" and {len(bumps) - MAX_PACKAGES} more (see the Trivy report)" if len(bumps) > MAX_PACKAGES else ""
    return listed + more


def _files(findings: list[Finding]) -> str:
    """The files of the findings as paths in the image, e.g. "`/usr/local/bin/hostops`".

    A location without a slash is the name of a language, e.g. Python, not a file.
    """
    paths = sorted({path if path.startswith("/") else f"/{path}" for f in findings for path in f.locations
                    if "/" in path})
    if not paths:
        return "(the Trivy report gives the paths)"
    more = f" and {len(paths) - MAX_PACKAGES} more (see the Trivy report)" if len(paths) > MAX_PACKAGES else ""
    return ", ".join(f"`{path}`" for path in paths[:MAX_PACKAGES]) + more


def _has_components(local: LocalImage) -> bool:
    """True if the project has components. The scanner cannot see the project: only a Dockerfile in components/
    shows them."""
    return local.dockerfile.startswith("components/")


def _release(target: Target, local: LocalImage, d: DeploymentSettings) -> tuple[str, ...]:
    return (f"Commit and push `{local.project_folder}`.", _deploy(d, local.deploy_folder), _check(target))


def python_library_steps(target: Target, findings: list[Finding], local: LocalImage, d: DeploymentSettings
                         ) -> tuple[str, ...]:
    """The Python packages of a local image: the project pins them."""
    where = " of each component" if _has_components(local) else ""
    test = (f"Run `./run.sh test` in each changed component of `{local.project_folder}`." if where
            else f"Run `./run.sh test` in `{local.project_folder}`.")
    return (
        f"In the workspace, in `{local.project_folder}`: raise the pins in `requirements.txt` or `pyproject.toml`"
        f"{where}: {_bumps(findings)}. A package that is not pinned comes from another package: raise that one.",
        test,
        *_release(target, local, d),
    )


def go_binary_steps(target: Target, findings: list[Finding], local: LocalImage, d: DeploymentSettings
                    ) -> tuple[str, ...]:
    """The Go binaries of a local image: they come from the image build."""
    dockerfile = f"{local.project_folder}/{local.dockerfile}"
    stdlib = (" The module `stdlib` is the Go version that built the binary."
              if any(f.package == "stdlib" for f in findings) else "")
    return (
        f"The Go binaries {_files(findings)} come from the image build, e.g. a `COPY --from` of another image or a "
        f"download. In the workspace, in `{dockerfile}`: raise their source to a version with these modules: "
        f"{_bumps(findings)}.{stdlib}",
        *_release(target, local, d),
    )


def build_file_steps(target: Target, findings: list[Finding], local: LocalImage, d: DeploymentSettings
                     ) -> tuple[str, ...]:
    """The packages of another type in a local image, e.g. node-pkg or jar: they come from the image build."""
    dockerfile = f"{local.project_folder}/{local.dockerfile}"
    return (
        f"The files {_files(findings)} come from the image build. In the workspace, raise their source in "
        f"`{dockerfile}`. The fixed versions: {_bumps(findings)}.",
        *_release(target, local, d),
    )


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

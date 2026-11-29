"""The manual steps of a fix: exact files, lines and commands, for a person or for a coding agent."""
from __future__ import annotations

import posixpath
from dataclasses import dataclass

from .config import DeploymentSettings, LocalImage
from .models import Finding, Target
from .registry import ImageName
from .upstream import BaseImageCheck
from .versions import compare, fix_version, upgrade_kind

MAX_PACKAGES = 12
GO_TYPES = frozenset({"gobinary"})
PYTHON_PACKAGE_TYPES = frozenset({"python-pkg", "pip", "pipenv", "poetry", "uv"})
POSTGRES = "postgres"  # the last part of the repository of the PostgreSQL image
VENV = ".venv"  # the name of the venv folder of a project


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


def postgres_steps(target: Target, d: DeploymentSettings) -> tuple[str, str]:
    """The dump before and the restore after a major upgrade of PostgreSQL.

    The new major version cannot read the data folder of the old version.
    """
    container = target.containers[0] if target.containers else "<container>"
    dump = f"{container}-dump.sql"
    return (
        f"On {d.host_name}, before the upgrade: stop each other container of the compose project, so that no "
        f"write comes after the dump. Dump each database with "
        f"`docker exec {container} pg_dumpall -U <user> > {dump}`. `<user>` is the database user of the compose "
        f"file. The new major version cannot read the old data folder. Stop `{container}`, then move its data "
        f"folder away: the new version then starts with an empty data folder.",
        f"On {d.host_name}, after the upgrade: restore the dump into the new version with "
        f"`docker exec -i {container} psql -U <user> -d postgres < {dump}`. Keep the old data folder until the "
        f"service works.",
    )


def tag_steps(target: Target, image: ImageName, new_tag: str, d: DeploymentSettings, minor: bool) -> tuple[str, ...]:
    folder = deploy_folder(target)
    new_ref = image.with_tag(new_tag)
    steps: list[str] = []
    dump = restore = ""
    if minor:
        kind, old_numbers, new_numbers = upgrade_kind(image.tag, new_tag)
        notes = (f"This is a {kind} upgrade ({old_numbers} → {new_numbers}). Read the release notes of {image.name}."
                 if kind else f"Read the release notes of {image.name} before the upgrade ({image.tag} → {new_tag}).")
        steps.append(f"{notes} It can change the data, e.g. a database migration. Back up the data folders "
                     f"that `{d.workspace_folder}/{folder}/README.md` lists.")
        if kind == "major" and image.repository.rsplit("/", 1)[-1] == POSTGRES:
            dump, restore = postgres_steps(target, d)
    if dump:
        steps.append(dump)
    steps += [
        f"In the workspace, in `{d.workspace_folder}/{folder}/compose.yaml`: change `image: {target.image_ref}` "
        f"to `image: {new_ref}`. If `{folder}/README.md` names the version, change it too.",
        f"Commit and push only these files: `git -C {d.workspace_folder} commit -m \"{folder}: {image.name} {new_tag}\" "
        f"-- {folder}/compose.yaml {folder}/README.md && git -C {d.workspace_folder} push`",
        _deploy(d, folder),
    ]
    if restore:
        steps.append(restore)
    steps.append(_check(target))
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
    return _listed(paths) if paths else "(the Trivy report gives the paths)"


def _listed(paths: list[str]) -> str:
    """The paths in backticks, and a note if the list is long."""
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


def vendored_steps(findings: list[Finding], where: str, source: str) -> tuple[str, ...]:
    """The packages that an SBOM lists: copies inside another package. A pin does not change them.

    ``where`` is e.g. "in the image" or "on nuc". ``source`` is e.g. "the image" or "the venv".
    """
    return (f"The packages {_bumps(findings)} are copies inside another package: an SBOM {where} lists them, e.g. "
            f"`pip/_vendor/bom.cdx.json` of pip. A pin does not change them. Only a new release of that package fixes "
            f"them. If the service does not need that package, remove it from {source}.",)


def python_library_steps(findings: list[Finding], local: LocalImage) -> tuple[str, ...]:
    """The Python packages of the project build: the project pins them. The venv seed packages get a new pin.

    The caller removes the vendored findings: see vendored_steps.
    """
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


def _vendored_part(prefix: str, vendored: list[Finding]) -> str:
    """E.g. "copies of certifi and urllib3 inside another package (e.g. pip)"."""
    return f"copies of {_join([f'{prefix}{b.package}' for b in bumps(vendored)])} inside another package (e.g. pip)"


def _parts(parts: list[str], where: str) -> str:
    """The parts of a summary and the place: "A where", "A, and B, where", "A, B, and C, where"; the first letter
    in upper case. No parts give "Update the packages where"."""
    if not parts:
        parts = ["update the packages"]
    joined = parts[0] if len(parts) == 1 else f"{', '.join(parts[:-1])}, and {parts[-1]},"
    text = f"{joined} {where}"
    return text[:1].upper() + text[1:]


def library_summary(image: str, prefix: str, own: list[Finding], base: list[Finding],
                    vendored: list[Finding] | None = None) -> str:
    """The summary of a library fix, from the fixed versions, e.g. "Raise aiohttp to 3.14.4 in the x image".

    ``prefix`` names the language of the packages, e.g. "Go "; empty for none. ``vendored``: the findings of the
    packages that an SBOM lists.
    """
    parts: list[str] = []
    if own:
        parts.append("raise " + _join([f"{prefix}{b.package} to {b.fixed}" for b in bumps(own)]))
    if base:
        files = _join(_paths(base)) or "the files"
        versions = ", ".join(f"{prefix}{b.package} {b.installed} → {b.fixed}" for b in bumps(base)[:SUMMARY_ITEMS])
        parts.append(f"remove or update {files} ({versions}) of the base image")
    if vendored:
        parts.append(_vendored_part(prefix, vendored))
    return _parts(parts, f"in the {image} image")[:200]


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


def host_path(path: str) -> str:
    """The path of a host finding with a leading slash; inside a `.venv` folder, the path of the venv.

    E.g. `/opt/x/.venv` for `opt/x/.venv/lib/python3.14/site-packages/pip-25.1.1.dist-info/METADATA`.
    """
    path = path if path.startswith("/") else f"/{path}"
    parts = path.split("/")
    return "/".join(parts[:parts.index(VENV) + 1]) if VENV in parts else path


def _host_paths(findings: list[Finding]) -> list[str]:
    return sorted({host_path(path) for path in _paths(findings)})


def venv_seed(finding: Finding) -> bool:
    """True for a venv seed package (pip, setuptools, wheel) of the Python types in a `.venv` folder.

    A vendored package is not a seed package.
    """
    return (not finding.vendored and finding.package in SEED_PACKAGES and finding.package_type in PYTHON_PACKAGE_TYPES
            and any(VENV in host_path(path).split("/") for path in _paths([finding])))


def host_library_steps(findings: list[Finding], d: DeploymentSettings) -> tuple[str, ...]:
    """The library packages of the host, e.g. pip in a venv: the steps name the fixed versions and the paths.

    A venv seed package in a `.venv` folder gets a new pin in the project that makes the venv. A vendored package
    gets the steps of vendored_steps.
    """
    fixable = [f for f in findings if f.fixable]
    vendored = [f for f in fixable if f.vendored]
    seed = [f for f in fixable if venv_seed(f)]
    other = [f for f in fixable if not venv_seed(f) and not f.vendored]
    steps: list[str] = []
    for venv in _host_paths(seed):
        pins = ", ".join(f"`{b.package}=={b.fixed}`" for b in bumps([f for f in seed if venv in _host_paths([f])]))
        steps.append(f"Add {pins} to the `requirements.txt` of the project that makes the venv `{venv}` on "
                     f"{d.host_name}. Then run the script of the project that makes the venv, e.g. `install.sh` "
                     f"or `run.sh`: it upgrades the venv when `requirements.txt` changes.")
    if other:
        paths = _host_paths(other)
        where = f" The paths: {_listed(paths)}." if paths else " The Trivy report of the host gives the paths."
        steps.append(f"On {d.host_name}: update these packages with the tool that installed them (pip, npm, …): "
                     f"{_bumps(other)}.{where}")
    if vendored:
        steps += vendored_steps(vendored, f"on {d.host_name}", "the venv")
    return tuple(steps)


def host_library_summary(host: str, findings: list[Finding]) -> str:
    """The summary of a library fix of the host, from the fixed versions, e.g. "Raise pip to 26.2.0 on nuc"."""
    own = bumps([f for f in findings if not f.vendored])
    vendored = [f for f in findings if f.vendored]
    parts = [f"raise {_join([f'{b.package} to {b.fixed}' for b in own])}"] if own else []
    if vendored:
        parts.append(_vendored_part("", vendored))
    return _parts(parts, f"on {host}")[:200]

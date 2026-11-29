"""The targets of a scan: the host, and the image of each container (running or stopped)."""
from __future__ import annotations

import re

from .host import ContainerInfo, HostAccess, HostError, ImageInfo
from .models import ComposeRef, ScanMethod, Target, TargetKind

HOST_TARGET_ID = "host"
BASE_IMAGE_LABEL = "gustaw.base.image"  # the base image of a local build: <name>:<tag>@sha256:<digest>


class InventoryError(RuntimeError):
    pass


def _safe_id(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-")[:80] or "image"


def image_ref_of(container: ContainerInfo, image: ImageInfo | None) -> str:
    """The reference of the container. Without one: a tag of the image, else a digest reference, else the ID."""
    if container.image_ref:
        return container.image_ref
    if image is not None and image.repo_tags:
        return image.repo_tags[0]
    if image is not None and image.repo_digests:
        return image.repo_digests[0]
    return container.image_id


def collect(host: HostAccess) -> list[Target]:
    """The host target, then one target for each image that a container uses."""
    targets: list[Target] = [Target(id=HOST_TARGET_ID, kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)]
    try:
        containers = host.containers()
        if not containers:
            return targets
        by_image: dict[str, list[ContainerInfo]] = {}
        for container in containers:
            by_image.setdefault(container.image_id, []).append(container)
        image_ids = sorted(by_image)
        image_info = host.images(image_ids)
    except HostError as exc:
        raise InventoryError(str(exc)) from exc

    used_ids: set[str] = set()
    for image_id in image_ids:
        members = by_image[image_id]
        info = image_info.get(image_id)
        image_ref = image_ref_of(members[0], info)
        digest_ref = _matching_digest(image_ref, list(info.repo_digests) if info is not None else [])
        names = tuple(sorted(member.name for member in members))
        compose = tuple(ref for ref in (_compose_ref(member) for member in members) if ref is not None)
        ports = tuple(sorted({port for member in members for port in member.ports}))
        target_id = _safe_id(f"image-{image_ref}")
        while target_id in used_ids:
            target_id += "-1"
        used_ids.add(target_id)
        targets.append(Target(
            id=target_id,
            kind=TargetKind.IMAGE,
            name=image_ref,
            method=ScanMethod.REMOTE if digest_ref else ScanMethod.ARCHIVE,
            image_ref=image_ref,
            image_id=image_id,
            digest_ref=digest_ref,
            containers=names,
            compose=compose,
            ports=ports,
            base_image=info.labels.get(BASE_IMAGE_LABEL, "") if info is not None else "",
        ))
    return targets


def _repository(image_ref: str) -> str:
    """The repository of a reference, without tag and digest. Docker Hub names keep their short form."""
    name = image_ref.split("@", 1)[0]
    last = name.rsplit("/", 1)[-1]
    if ":" in last:
        name = name[: len(name) - len(last)] + last.split(":", 1)[0]
    return name


def _matching_digest(image_ref: str, digests: list[str]) -> str:
    """The RepoDigest of the repository of image_ref, or the first one, or empty for a local build."""
    repository = _repository(image_ref)
    for digest in digests:
        if digest.split("@", 1)[0] in (repository, f"docker.io/{repository}", f"docker.io/library/{repository}"):
            return digest
    return digests[0] if digests else ""


def _compose_ref(container: ContainerInfo) -> ComposeRef | None:
    labels = container.labels
    project = labels.get("com.docker.compose.project")
    service = labels.get("com.docker.compose.service")
    working_dir = labels.get("com.docker.compose.project.working_dir")
    files = labels.get("com.docker.compose.project.config_files", "")
    if project is None or service is None or working_dir is None:
        return None
    config_files = tuple(part for part in files.split(",") if part)
    return ComposeRef(project=project, service=service, working_dir=working_dir, config_files=config_files)

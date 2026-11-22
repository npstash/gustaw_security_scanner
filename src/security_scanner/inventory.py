"""The targets of a scan: the host, and the image of each container (running or stopped)."""
from __future__ import annotations

import json
import re

from .jsonutil import as_dict, as_list, as_str, str_list
from .models import ComposeRef, ScanMethod, Target, TargetKind
from .runner import CommandRunner

HOST_TARGET_ID = "host"


class InventoryError(RuntimeError):
    pass


def _safe_id(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", text).strip("-")[:80] or "image"


def collect(runner: CommandRunner) -> list[Target]:
    """The host target, then one target for each image that a container uses."""
    listed = runner.run(["docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}"])
    if not listed.ok:
        raise InventoryError(f"docker ps failed: {listed.tail()}")
    ids = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
    targets: list[Target] = [Target(id=HOST_TARGET_ID, kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)]
    if not ids:
        return targets
    inspected = runner.run(["docker", "container", "inspect", *ids])
    if not inspected.ok:
        raise InventoryError(f"docker container inspect failed: {inspected.tail()}")
    containers = [as_dict(item, "container") for item in as_list(json.loads(inspected.stdout), "containers")]

    by_image: dict[str, list[dict[str, object]]] = {}
    for container in containers:
        image_id = as_str(container.get("Image"), "Image")
        by_image.setdefault(image_id, []).append(container)

    image_ids = sorted(by_image)
    images = runner.run(["docker", "image", "inspect", *image_ids])
    if not images.ok:
        raise InventoryError(f"docker image inspect failed: {images.tail()}")
    image_info = {as_str(as_dict(item, "image").get("Id"), "Id"): as_dict(item, "image")
                  for item in as_list(json.loads(images.stdout), "images")}

    used_ids: set[str] = set()
    for image_id in image_ids:
        members = by_image[image_id]
        config = as_dict(members[0].get("Config"), "Config")
        image_ref = as_str(config.get("Image"), "Config.Image")
        info = image_info.get(image_id, {})
        digests = str_list(info.get("RepoDigests"), "RepoDigests")
        digest_ref = _matching_digest(image_ref, digests)
        names = tuple(sorted(as_str(member.get("Name"), "Name").lstrip("/") for member in members))
        compose = tuple(ref for ref in (_compose_ref(member) for member in members) if ref is not None)
        ports = tuple(sorted({port for member in members for port in published_ports(member)}))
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


def _compose_ref(container: dict[str, object]) -> ComposeRef | None:
    config = as_dict(container.get("Config"), "Config")
    labels_raw = config.get("Labels")
    labels = as_dict(labels_raw, "Labels") if labels_raw is not None else {}
    project = labels.get("com.docker.compose.project")
    service = labels.get("com.docker.compose.service")
    working_dir = labels.get("com.docker.compose.project.working_dir")
    files = labels.get("com.docker.compose.project.config_files")
    if not (isinstance(project, str) and isinstance(service, str) and isinstance(working_dir, str)):
        return None
    config_files = tuple(part for part in (files.split(",") if isinstance(files, str) else []) if part)
    return ComposeRef(project=project, service=service, working_dir=working_dir, config_files=config_files)


def published_ports(container: dict[str, object]) -> list[str]:
    """The ports of the container on the host, e.g. 0.0.0.0:4096, or "host network"."""
    host_config = container.get("HostConfig")
    if isinstance(host_config, dict) and host_config.get("NetworkMode") == "host":
        return ["host network"]
    settings = container.get("NetworkSettings")
    ports = settings.get("Ports") if isinstance(settings, dict) else None
    result: list[str] = []
    if isinstance(ports, dict):
        for bindings in ports.values():
            for binding in bindings if isinstance(bindings, list) else []:
                if isinstance(binding, dict):
                    ip, port = binding.get("HostIp"), binding.get("HostPort")
                    if isinstance(ip, str) and isinstance(port, str) and port:
                        result.append(f"{ip or '0.0.0.0'}:{port}")
    return result

"""Read an image registry without a login: the digest of a tag, and the tags of a repository.

Docker Hub, GHCR and other registries of the OCI distribution API work with an anonymous bearer token.
"""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass

from .jsonutil import as_dict, str_list

MANIFEST_TYPES = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])
MAX_TAG_PAGES = 20


class RegistryError(RuntimeError):
    pass


@dataclass(frozen=True)
class ImageName:
    registry: str  # e.g. docker.io, ghcr.io
    repository: str  # e.g. library/postgres, qdm12/ddns-updater
    tag: str
    name: str  # the reference without tag and digest, as the containers use it, e.g. postgres

    def with_tag(self, tag: str) -> str:
        return f"{self.name}:{tag}"

    def with_digest(self, digest: str) -> str:
        return f"{self.name}@{digest}"


def parse_reference(reference: str) -> ImageName:
    """The parts of an image reference, e.g. postgres:18.7-alpine or ghcr.io/qdm12/ddns-updater:v2.10.0."""
    ref = reference.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    tag = "latest"
    if ":" in last:
        tag = last.split(":", 1)[1]
        ref = ref[: len(ref) - len(last)] + last.split(":", 1)[0]
    first = ref.split("/", 1)[0]
    if "/" in ref and ("." in first or ":" in first or first == "localhost"):
        registry, repository = first, ref.split("/", 1)[1]
    else:
        registry, repository = "docker.io", ref if "/" in ref else f"library/{ref}"
    if not re.fullmatch(r"[a-z0-9]+(?:[._/-][a-z0-9]+)*", repository):
        raise RegistryError(f"not a valid repository: {repository!r}")
    return ImageName(registry=registry, repository=repository, tag=tag, name=ref)


class Registry(ABC):
    @abstractmethod
    def digest(self, image: ImageName, tag: str) -> str:
        """The digest of the tag (the index digest of a multi-platform image)."""

    @abstractmethod
    def tags(self, image: ImageName) -> list[str]:
        """The tags of the repository."""


class HttpRegistry(Registry):
    def __init__(self, timeout: float = 30.0) -> None:
        self._timeout = timeout
        self._tokens: dict[str, str] = {}

    @staticmethod
    def _host(image: ImageName) -> str:
        return "registry-1.docker.io" if image.registry == "docker.io" else image.registry

    def _token(self, challenge: str) -> str:
        """An anonymous token for a WWW-Authenticate: Bearer realm=...,service=...,scope=... challenge."""
        fields = dict(re.findall(r'(\w+)="([^"]*)"', challenge))
        realm = fields.pop("realm", "")
        if not realm.startswith("https://"):
            raise RegistryError("the registry asks for an unknown authentication")
        url = realm + "?" + urllib.parse.urlencode(fields)
        if url not in self._tokens:
            with urllib.request.urlopen(url, timeout=self._timeout) as response:
                data = as_dict(json.load(response), "token")
            token = data.get("token") or data.get("access_token")
            if not isinstance(token, str):
                raise RegistryError("the registry gave no token")
            self._tokens[url] = token
        return self._tokens[url]

    def _request(self, url: str, method: str, accept: str) -> tuple[dict[str, str], bytes]:
        headers = {"Accept": accept}
        for attempt in range(2):
            request = urllib.request.Request(url, method=method, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=self._timeout) as response:
                    return {k.lower(): v for k, v in response.headers.items()}, response.read()
            except urllib.error.HTTPError as exc:
                challenge = exc.headers.get("WWW-Authenticate", "")
                if exc.code == 401 and attempt == 0 and challenge.lower().startswith("bearer"):
                    headers["Authorization"] = f"Bearer {self._token(challenge)}"
                    continue
                raise RegistryError(f"{method} {url}: HTTP {exc.code}") from None
            except (urllib.error.URLError, OSError) as exc:
                raise RegistryError(f"{method} {url}: {type(exc).__name__}") from None
        raise RegistryError(f"{method} {url}: no access")

    def digest(self, image: ImageName, tag: str) -> str:
        url = f"https://{self._host(image)}/v2/{image.repository}/manifests/{urllib.parse.quote(tag)}"
        headers, _ = self._request(url, "HEAD", MANIFEST_TYPES)
        digest = headers.get("docker-content-digest", "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise RegistryError(f"no digest for {image.name}:{tag}")
        return digest

    def tags(self, image: ImageName) -> list[str]:
        url = f"https://{self._host(image)}/v2/{image.repository}/tags/list?n=1000"
        result: list[str] = []
        for _ in range(MAX_TAG_PAGES):
            headers, body = self._request(url, "GET", "application/json")
            result += str_list(as_dict(json.loads(body), "tags").get("tags"), "tags")
            link = re.search(r"<([^>]+)>;\s*rel=\"next\"", headers.get("link", ""))
            if link is None:
                break
            url = urllib.parse.urljoin(url, link.group(1))
        return result


@dataclass(frozen=True)
class Version:
    prefix: str  # e.g. "v"
    numbers: tuple[int, ...]
    suffix: str  # e.g. "-alpine"


def parse_version(tag: str) -> Version | None:
    match = re.fullmatch(r"(v?)(\d+(?:\.\d+)*)([-_.][A-Za-z][A-Za-z0-9._-]*)?", tag)
    if match is None:
        return None
    return Version(match.group(1), tuple(int(n) for n in match.group(2).split(".")), match.group(3) or "")


@dataclass(frozen=True)
class NewerTags:
    patch: str  # the newest tag that changes only the last number; empty if none
    other: str  # the newest tag of the same major version with a higher number before the last one; else the
                # newest tag of a higher major version; empty if none
    major: str  # the newest tag of a higher major version; empty if none


def newer_tags(current: str, tags: list[str]) -> NewerTags:
    """Newer tags of the same form, e.g. 2.11.9-alpine -> patch 2.11.10-alpine, other 2.12.0-alpine."""
    base = parse_version(current)
    if base is None:
        return NewerTags("", "", "")
    patch: tuple[tuple[int, ...], str] | None = None
    minor: tuple[tuple[int, ...], str] | None = None
    major: tuple[tuple[int, ...], str] | None = None
    for tag in tags:
        version = parse_version(tag)
        if (version is None or version.prefix != base.prefix or version.suffix != base.suffix
                or len(version.numbers) != len(base.numbers) or version.numbers <= base.numbers):
            continue
        if version.numbers[:-1] == base.numbers[:-1]:
            if patch is None or version.numbers > patch[0]:
                patch = (version.numbers, tag)
        elif version.numbers[0] == base.numbers[0]:
            if minor is None or version.numbers > minor[0]:
                minor = (version.numbers, tag)
        elif major is None or version.numbers > major[0]:
            major = (version.numbers, tag)
    other = minor or major
    return NewerTags(patch[1] if patch else "", other[1] if other else "", major[1] if major else "")

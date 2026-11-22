"""What the registry offers for an image with fixable findings: the same tag rebuilt, or a newer tag.

A Trivy scan of the new image shows which findings it fixes. A new image that fixes nothing gives no fix.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from .models import Finding, ScanMethod, Target, TargetKind
from .registry import ImageName, Registry, RegistryError, newer_tags, parse_reference
from .trivy import TrivyScanner

log = logging.getLogger(__name__)

FindingId = tuple[str, str]  # (package, vulnerability)


@dataclass(frozen=True)
class ImageUpdate:
    target_id: str
    image: ImageName | None
    rebuilt: str  # the new digest of the same tag, if it fixes findings; else empty
    rebuilt_fixes: frozenset[FindingId]
    patch_tag: str  # the newest patch tag, if it fixes findings; else empty
    patch_fixes: frozenset[FindingId]
    other_tag: str  # the newest tag of the same major version, else of a higher one; not scanned
    error: str = ""
    major_tag: str = ""  # the newest tag of a higher major version; not scanned


def _local_digest(target: Target) -> str:
    return target.digest_ref.split("@", 1)[1] if "@" in target.digest_ref else ""


class UpstreamChecker:
    def __init__(self, registry: Registry, scanner: TrivyScanner) -> None:
        self._registry = registry
        self._scanner = scanner

    def _fixes(self, target: Target, reference: str, fixable: set[FindingId]) -> frozenset[FindingId]:
        """The findings that the remote image `reference` does not have any more."""
        probe = Target(id=f"{target.id}-upstream", kind=TargetKind.IMAGE, name=reference, method=ScanMethod.REMOTE,
                       image_ref=reference, digest_ref=reference)
        result = self._scanner.scan(probe)
        if not result.ok:
            log.warning("upstream %s: scan failed: %s", reference, result.error[:200])
            return frozenset()
        remaining = {(f.package, f.vuln_id) for f in result.findings}
        return frozenset(fixable - remaining)

    def check(self, target: Target, findings: list[Finding]) -> ImageUpdate:
        fixable = {(f.package, f.vuln_id) for f in findings if f.target_id == target.id and f.fixable}
        try:
            image = parse_reference(target.image_ref)
        except RegistryError as exc:
            return ImageUpdate(target.id, None, "", frozenset(), "", frozenset(), "", str(exc))
        rebuilt, rebuilt_fixes, patch, patch_fixes, other, major, error = "", frozenset[FindingId](), "", \
            frozenset[FindingId](), "", "", ""
        try:
            remote = self._registry.digest(image, image.tag)
            if remote != _local_digest(target):
                rebuilt_fixes = self._fixes(target, image.with_digest(remote), fixable)
                rebuilt = remote if rebuilt_fixes else ""
            newer = newer_tags(image.tag, self._registry.tags(image))
            other, major = newer.other, newer.major
            if newer.patch:
                digest = self._registry.digest(image, newer.patch)
                patch_fixes = self._fixes(target, image.with_digest(digest), fixable)
                patch = newer.patch if patch_fixes else ""
        except RegistryError as exc:
            error = str(exc)
            log.warning("upstream %s: %s", target.image_ref, error)
        return ImageUpdate(target.id, image, rebuilt, rebuilt_fixes, patch, patch_fixes, other, error, major)

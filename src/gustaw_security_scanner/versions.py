"""Compare the versions of library packages, and choose the fixed version of a finding.

packaging.version reads the usual forms, e.g. 1.27.3, v1.27.3 or 2.0.0rc1. Another form, e.g. a Go pseudo-version,
falls back to its leading numbers, then to the text.
"""
from __future__ import annotations

import re
from functools import cmp_to_key

from packaging.version import InvalidVersion, Version

_NUMBERS = re.compile(r"v?(\d+(?:\.\d+)*)")


def _parsed(text: str) -> Version | None:
    try:
        return Version(text.strip())
    except InvalidVersion:
        return None


def release(text: str) -> tuple[int, ...]:
    """The numbers of a version, e.g. (1, 27, 3) for v1.27.3. Empty if the text starts with no number."""
    parsed = _parsed(text)
    if parsed is not None:
        return parsed.release
    match = _NUMBERS.match(text.strip())
    return tuple(int(part) for part in match.group(1).split(".")) if match is not None else ()


def compare(left: str, right: str) -> int:
    """-1, 0 or 1: the order of two versions."""
    a, b = _parsed(left), _parsed(right)
    if a is not None and b is not None:
        return (a > b) - (a < b)
    ra, rb = release(left), release(right)
    if ra != rb and ra and rb:
        return (ra > rb) - (ra < rb)
    # Compare the text without the prefix "v": v0.0.0-2026… and 0.0.0-2026… are of the same form.
    a_text, b_text = left.strip().removeprefix("v"), right.strip().removeprefix("v")
    return (a_text > b_text) - (a_text < b_text)


def highest(versions: list[str]) -> str:
    """The highest version of the list, or empty for an empty list."""
    return max(versions, key=cmp_to_key(compare)) if versions else ""


def lowest(versions: list[str]) -> str:
    """The lowest version of the list, or empty for an empty list."""
    return min(versions, key=cmp_to_key(compare)) if versions else ""


def is_prerelease(text: str) -> bool:
    """True for a pre-release or a development release, e.g. 1.2.4rc1. A version that packaging cannot read is not."""
    parsed = _parsed(text)
    return parsed is not None and (parsed.is_prerelease or parsed.is_devrelease)


def _finals(versions: list[str]) -> list[str]:
    """The final releases of the list. If the list has none, the full list."""
    return [v for v in versions if not is_prerelease(v)] or versions


def fix_version(installed: str, fixed: str) -> str:
    """The fixed version for the installed version, from the comma-separated fixed versions of one finding.

    The lowest fixed version on the major.minor line of the installed version that is not lower than it. If the line
    has none, the highest fixed version. A final release comes before a pre-release.
    """
    versions = [part.strip() for part in fixed.split(",") if part.strip()]
    line = release(installed)[:2]
    same_line = [v for v in versions if len(line) == 2 and release(v)[:2] == line and compare(v, installed) >= 0]
    return lowest(_finals(same_line)) or highest(_finals(versions))


UPGRADE_KINDS = ("major", "minor")  # the kind of a change of the first or the second number; after them, "patch"


def upgrade_kind(old: str, new: str) -> tuple[str, str, str]:
    """The kind of an upgrade and the numbers that show it, e.g. ("minor", "11.7", "11.11") for 11.7.15 → 11.11.5.

    The kind is major if the first number differs, minor if the second differs, else patch. A missing number is 0.
    Empty texts if a version has no number or if the numbers are equal.
    """
    a, b = release(old), release(new)
    if not a or not b:
        return "", "", ""
    width = max(len(a), len(b))
    padded_a, padded_b = a + (0,) * (width - len(a)), b + (0,) * (width - len(b))
    index = next((i for i in range(width) if padded_a[i] != padded_b[i]), None)
    if index is None:
        return "", "", ""
    kind = UPGRADE_KINDS[index] if index < len(UPGRADE_KINDS) else "patch"
    shown = index + 1 if index < len(UPGRADE_KINDS) else width

    def text(numbers: tuple[int, ...]) -> str:
        return ".".join(str(n) for n in numbers[:shown])

    return kind, text(a), text(b)

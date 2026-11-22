"""Narrow parsed JSON and YAML values to typed values. Each function raises ValueError on a wrong type."""
from __future__ import annotations

from collections.abc import Mapping


def as_dict(value: object, where: str) -> dict[str, object]:
    """The value as a dict with string keys."""
    if not isinstance(value, Mapping):
        raise ValueError(f"{where}: expected an object")
    result: dict[str, object] = {}
    for key, item in value.items():
        if not isinstance(key, str):
            raise ValueError(f"{where}: expected string keys")
        result[key] = item
    return result


def as_list(value: object, where: str) -> list[object]:
    """The value as a list. None gives an empty list."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{where}: expected a list")
    return list(value)


def as_str(value: object, where: str) -> str:
    """The value as a string."""
    if not isinstance(value, str):
        raise ValueError(f"{where}: expected a string")
    return value


def opt_str(value: object, where: str) -> str | None:
    """The value as a string, or None."""
    if value is None:
        return None
    return as_str(value, where)


def as_int(value: object, where: str) -> int:
    """The value as an integer. A bool is not an integer."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{where}: expected an integer")
    return value


def as_bool(value: object, where: str) -> bool:
    """The value as a bool."""
    if not isinstance(value, bool):
        raise ValueError(f"{where}: expected true or false")
    return value


def str_list(value: object, where: str) -> list[str]:
    """The value as a list of strings."""
    return [as_str(item, f"{where}[{index}]") for index, item in enumerate(as_list(value, where))]

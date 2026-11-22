"""How each target is reachable: public host names of the reverse proxy, and published ports. Facts for the planner."""
from __future__ import annotations

import dataclasses
import logging
import re

from .config import ExposureSettings
from .models import Target, TargetKind
from .runner import CommandRunner

log = logging.getLogger(__name__)
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


def caddy_sites(text: str) -> dict[str, list[str]]:
    """The public host names of each upstream port: {"8065": ["mattermost.example.org"]}."""
    sites: dict[str, list[str]] = {}
    names: list[str] = []
    depth = 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if depth == 0 and line.endswith("{") and line != "{":
            names = [n.strip().rstrip(",") for n in line[:-1].split() if n.strip()]
        match = re.match(r"reverse_proxy\s+(?:\S+://)?[^\s:]+:(\d+)", line)
        if match is not None and depth >= 1:
            for name in names:
                sites.setdefault(match.group(1), []).append(name)
        depth += line.count("{") - line.count("}")
        if depth == 0:
            names = []
    return sites


def describe(target: Target, sites: dict[str, list[str]]) -> str:
    """One line: e.g. "public via the reverse proxy: a.example.org; port 4096 on all interfaces (LAN)"."""
    if target.kind is TargetKind.HOST:
        return "the Docker host"
    parts: list[str] = []
    public: list[str] = []
    for port in target.ports:
        if port == "host network":
            parts.append("host network: each port of the process is on the host")
            continue
        ip, _, number = port.rpartition(":")
        public += sites.get(number, [])
        if ip in ("0.0.0.0", "::", "[::]"):
            parts.append(f"port {number} on all interfaces (LAN)")
        elif ip.startswith("127.") or ip == "::1":
            parts.append(f"port {number} on localhost only")
        else:
            parts.append(f"port {number} on {ip} (Docker bridge)")
    if public:
        parts.insert(0, "public via the reverse proxy: " + ", ".join(sorted(set(public))))
    return "; ".join(dict.fromkeys(parts)) or "no published port"


def annotate(targets: list[Target], runner: CommandRunner, settings: ExposureSettings) -> list[Target]:
    """The targets with their exposure. Without the Caddyfile, only the ports count."""
    sites: dict[str, list[str]] = {}
    if settings.caddy_container and SAFE_NAME.match(settings.caddy_container):
        result = runner.run(["docker", "exec", settings.caddy_container, "cat", settings.caddyfile], timeout=60)
        if result.ok:
            sites = caddy_sites(result.stdout)
        else:
            log.warning("exposure: cannot read the Caddyfile: %s", result.tail(2))
    return [dataclasses.replace(target, exposure=describe(target, sites)) for target in targets]

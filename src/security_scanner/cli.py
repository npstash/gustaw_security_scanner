"""Command line of the service.

    python -m security_scanner serve   the daily scan, the approval listener and the fix worker (default)
    python -m security_scanner scan [--model ID] [--dry-run]
                                       one scan run now, with the reports and the automatic fixes; then stop.
                                       --model: another model of planner.models for this run.
                                       --dry-run: this run makes dry fixes; they run no command.
                                       The approvals go to the listener of the running service.
    python -m security_scanner check   load the configuration and the secret; post nothing
    python -m security_scanner clear   delete each post of the bot in the channel; the state database stays
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import logging
import signal
import sys
from pathlib import Path
from types import FrameType

from . import dependencies, secrets_proxy
from .config import ConfigError, Folders, Settings, environment, load
from .docker_cli import DockerCliHost
from .executor import Executor
from .host import HostAccess
from .hostops import HostopsHost
from .lock import HostLock
from .mattermost import ApiPoster, PostError
from .pipeline import Pipeline
from .broker import BrokerAsker
from .planner import Planner
from .registry import HttpRegistry
from .runner import SubprocessRunner
from .service import Service
from .store import Store, StoreError

log = logging.getLogger("security_scanner")
PROJECT = Path(__file__).resolve().parents[2]


def _logging(level: str, folders: Folders | None) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if folders is not None:
        folders.state.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(folders.state / "security_scanner.log", encoding="utf-8"))
    logging.basicConfig(level=level, handlers=handlers, force=True,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def _build(settings: Settings, folders: Folders) -> tuple[Store, Pipeline, ApiPoster]:
    secrets = secrets_proxy.open_secrets(settings.credentials, lambda name: dependencies.find(name, PROJECT))
    mm = settings.mattermost
    poster = ApiPoster(mm.base_url, secrets.get_secret(mm.token_secret), mm.channel)
    host = host_access(settings, folders)
    store = Store(folders.data / "state.db")
    pipeline = Pipeline(host, settings, folders, store, poster,
                        Planner(BrokerAsker(settings.planner, secrets.get_secret("broker_username"),
                                            secrets.get_secret("broker_password")), settings.planner.batch),
                        Executor(host),
                        HostLock(folders.data / "host.lock"), HttpRegistry())
    return store, pipeline, poster


def host_access(settings: Settings, folders: Folders) -> HostAccess:
    """hostops if docker.hostops gives its socket, else the Docker CLI with the Docker socket."""
    if settings.docker.hostops:
        log.info("host access: hostops at %s", settings.docker.hostops)
        return HostopsHost(settings.docker.hostops)
    log.info("host access: the Docker CLI")
    return DockerCliHost(SubprocessRunner(), settings.docker.self_image, folders.cache, folders.host_cache)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="security_scanner")
    parser.add_argument("command", nargs="?", default="serve", choices=["serve", "scan", "check", "clear"])
    parser.add_argument("--model", help="scan: the planner model of this run (agent:model), one of planner.models")
    parser.add_argument("--dry-run", action="store_true", help="scan: make dry fixes in this run; they run no command")
    args = parser.parse_args(argv)
    folders = Folders.from_env(environment())
    _logging("INFO", None)
    try:
        settings = load(folders)
        if args.model is not None:
            if args.command != "scan":
                raise ConfigError("--model works only with scan")
            settings = replace(settings, planner=settings.planner.choose(args.model))
        if args.dry_run:
            if args.command != "scan":
                raise ConfigError("--dry-run works only with scan")
            settings = replace(settings, dry_run=True)
        _logging(settings.log_level, folders)
        store, pipeline, poster = _build(settings, folders)
    except (ConfigError, secrets_proxy.SecretError, dependencies.DependencyError, PostError, StoreError,
            OSError) as exc:
        log.error("start failed: %s", exc)
        return 1
    if args.command == "check":
        try:
            bot = poster.check()
        except PostError as exc:
            log.error("check failed: %s", exc)
            return 1
        log.info("configuration and secrets are valid; Mattermost user %s, channel %s",
                 bot, settings.mattermost.channel)
        return 0
    if args.command == "clear":
        try:
            count = poster.delete_own_posts()
        except PostError as exc:
            log.error("clear failed: %s", exc)
            return 1
        log.info("deleted %d posts of the bot in the channel %s", count, settings.mattermost.channel)
        return 0
    if args.command == "scan":
        pipeline.run()
        return 0
    service = Service(settings, store, pipeline, poster)

    def stop(signum: int, frame: FrameType | None) -> None:
        log.info("stop (signal %d)", signum)
        service.stop()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    service.run()
    return 0

"""Command line of the service.

    python -m security_scanner serve   the daily scan, the approval listener and the fix worker (default)
    python -m security_scanner scan [--model ID]
                                       one scan run now, with the reports and the automatic fixes; then stop.
                                       --model: another model of planner.models for this run.
                                       The approvals go to the listener of the running service.
    python -m security_scanner check   load the configuration and the secret; post nothing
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
from .executor import Executor
from .lock import HostLock
from .mattermost import PostError, WebhookPoster, hook_url
from .pipeline import Pipeline
from .broker import BrokerAsker
from .planner import Planner
from .registry import HttpRegistry
from .runner import SubprocessRunner
from .service import Service
from .store import Store

log = logging.getLogger("security_scanner")
PROJECT = Path(__file__).resolve().parents[2]


def _logging(level: str, folders: Folders | None) -> None:
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if folders is not None:
        folders.state.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(folders.state / "security_scanner.log", encoding="utf-8"))
    logging.basicConfig(level=level, handlers=handlers, force=True,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def _build(settings: Settings, folders: Folders) -> tuple[Store, Pipeline]:
    secrets = secrets_proxy.open_secrets(settings.credentials, lambda name: dependencies.find(name, PROJECT))
    url = hook_url(secrets.get_secret(settings.mattermost.hook_secret), settings.mattermost.base_url)
    runner = SubprocessRunner()
    store = Store(folders.data / "state.db")
    pipeline = Pipeline(runner, settings, folders, store, WebhookPoster(url),
                        Planner(BrokerAsker(settings.planner, secrets.get_secret("broker_username"),
                                            secrets.get_secret("broker_password")), settings.planner.batch),
                        Executor(runner, settings.docker, settings.apply_fixes, settings.deployment),
                        HostLock(folders.data / "host.lock"), HttpRegistry())
    return store, pipeline


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="security_scanner")
    parser.add_argument("command", nargs="?", default="serve", choices=["serve", "scan", "check"])
    parser.add_argument("--model", help="scan: the planner model of this run, one of planner.models")
    args = parser.parse_args(argv)
    folders = Folders.from_env(environment())
    _logging("INFO", None)
    try:
        settings = load(folders)
        if args.model is not None:
            if args.command != "scan" or args.model not in settings.planner.models:
                raise ConfigError(f"--model works only with scan, with one of: {', '.join(settings.planner.models)}")
            settings = replace(settings, planner=replace(settings.planner, model=args.model))
        _logging(settings.log_level, folders)
        store, pipeline = _build(settings, folders)
    except (ConfigError, secrets_proxy.SecretError, dependencies.DependencyError, PostError, OSError) as exc:
        log.error("start failed: %s", exc)
        return 1
    if args.command == "check":
        log.info("configuration and secret are valid; apply_fixes=%s", settings.apply_fixes)
        return 0
    if args.command == "scan":
        pipeline.run()
        return 0
    service = Service(settings, store, pipeline)

    def stop(signum: int, frame: FrameType | None) -> None:
        log.info("stop (signal %d)", signum)
        service.stop()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    service.run()
    return 0

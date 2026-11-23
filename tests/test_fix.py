"""Fix commands, approvals, schedule and configuration."""
from __future__ import annotations

import json
import threading
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
import yaml
from fakes import FakePoster, FakeRunner, container, docker_inventory, settings

from security_scanner.approvals import Approvals
from security_scanner.config import ConfigError, parse
from security_scanner.executor import Executor, FixError
from security_scanner.models import ActionStatus, FixAction, FixKind, Impact, Risk
from security_scanner.service import next_run
from security_scanner.store import Store

PROJECT = Path(__file__).resolve().parent.parent


def action(kind: FixKind = FixKind.APT_UPGRADE, packages: tuple[str, ...] = ("openssl",),
           status: ActionStatus = ActionStatus.AWAITING, targets: tuple[str, ...] = ("host",),
           action_id: str = "a1", token: str = "tok") -> FixAction:
    return FixAction(id=action_id, run_id="r1", key=f"k-{action_id}", kind=kind, target_ids=targets,
                     packages=packages, risk=Risk.HIGH, impact=Impact.MEDIUM, summary="s", effect="e",
                     manual_steps=(), finding_keys=(), status=status, token=token, post_id=f"post-{action_id}")


def test_apt_fix_runs_only_apt_in_the_host_namespaces() -> None:
    executor = Executor(FakeRunner(), settings().docker, apply=True)
    steps = executor.steps(action(), [])
    install = list(steps[1].argv)
    assert install[:3] == ["docker", "run", "--rm"] and "--privileged" in install and "--pid=host" in install
    assert install[install.index("--") + 1:][:1] == ["env"]
    assert install[-1] == "openssl" and "--only-upgrade" in install
    assert "NEEDRESTART_MODE=l" in install


def test_apt_fix_refuses_a_bad_package_name() -> None:
    executor = Executor(FakeRunner(), settings().docker, apply=True)
    with pytest.raises(FixError):
        executor.steps(action(packages=("openssl; rm -rf /",)), [])


def test_dry_run_changes_nothing() -> None:
    runner = FakeRunner()
    outcome = Executor(runner, settings().docker, apply=False).run(action())
    assert outcome.ok and "dry run" in outcome.text and runner.calls == []
    assert "on host (root): env DEBIAN_FRONTEND=noninteractive" in outcome.text
    assert "nsenter" not in outcome.text and "--privileged" not in outcome.text


def test_pull_recreate_uses_the_compose_labels_of_the_current_containers() -> None:
    runner = FakeRunner()
    docker_inventory(runner, [container("ollama", "sha256:1", "ollama/ollama", "ollama", "ollama")],
                     [{"Id": "sha256:1", "RepoDigests": ["ollama/ollama@sha256:" + "1" * 64]}])
    runner.on(["docker", "run"], "")
    outcome = Executor(runner, settings().docker, apply=True).run(
        action(FixKind.PULL_RECREATE, (), targets=("image-ollama-ollama",)))
    assert outcome.ok, outcome.text
    host_cmds = [c[c.index("--") + 1:] for c in runner.calls if c[:2] == ["docker", "run"]]
    assert host_cmds[0][:4] == ["docker", "compose", "--project-name", "ollama"]
    assert host_cmds[0][-2:] == ["pull", "ollama"] and host_cmds[1][-4:] == ["up", "-d", "--no-deps", "ollama"]


def test_pull_recreate_stops_if_the_target_is_gone() -> None:
    runner = FakeRunner()
    docker_inventory(runner, [], [])
    outcome = Executor(runner, settings().docker, apply=True).run(
        action(FixKind.PULL_RECREATE, (), targets=("image-gone",)))
    assert not outcome.ok and "not started" in outcome.text


def test_manual_fix_has_no_command() -> None:
    with pytest.raises(FixError):
        Executor(FakeRunner(), settings().docker, apply=True).steps(action(FixKind.MANUAL, ()), [])


ORDER = threading.Lock()


def approvals(tmp_path: Path) -> tuple[Store, Approvals, list[int], FakePoster]:
    store = Store(tmp_path / "state.db")
    woken: list[int] = []
    poster = FakePoster()
    handler = Approvals(store, ("nestor",), lambda: woken.append(1), poster, ORDER, "http://cb", lambda work: work())
    return store, handler, woken, poster


def add(store: Store, poster: FakePoster, fix: FixAction) -> FixAction:
    post_id = poster.post({"text": "request"})
    store.add_action(replace(fix, post_id=post_id))
    return replace(fix, post_id=post_id)


def request(user: str, context: dict[str, object]) -> bytes:
    return json.dumps({"user_name": user, "context": context}).encode()


def test_approve_with_the_right_token(tmp_path: Path) -> None:
    store, handler, woken, poster = approvals(tmp_path)
    fix = add(store, poster, action())
    status, reply = handler.handle(request("nestor", {"op": "approve", "action_id": "a1", "token": "tok"}))
    assert status == 200 and woken and not ORDER.locked()
    first, second = poster.replies[fix.post_id]
    assert first.startswith("Approved at ") and first.endswith(" by nestor.") and second.startswith("Queued at ")
    root = poster.text_of(fix.post_id)
    assert "Queued at " in root and '"actions"' not in root          # the button is gone
    approved = store.get("a1")
    assert approved is not None and approved.status is ActionStatus.APPROVED and approved.approved_by == "nestor"
    status, reply = handler.handle(request("nestor", {"op": "approve", "action_id": "a1", "token": "tok"}))
    assert "Not changed" in json.dumps(reply) and not ORDER.locked() and len(poster.replies[fix.post_id]) == 2


def test_approve_refuses_a_wrong_token_and_other_users(tmp_path: Path) -> None:
    store, handler, woken, poster = approvals(tmp_path)
    add(store, poster, action())
    status, _ = handler.handle(request("nestor", {"op": "approve", "action_id": "a1", "token": "bad"}))
    assert status == 403 and not ORDER.locked()
    status, _ = handler.handle(request("mallory", {"op": "approve", "action_id": "a1", "token": "tok"}))
    stored = store.get("a1")
    assert stored is not None and stored.status is ActionStatus.AWAITING and not woken and not poster.replies
    status, _ = handler.handle(request("nestor", {"op": "approve_all", "action_id": "a1", "token": "tok"}))
    assert status == 400


def test_mark_done_ticks_a_manual_fix(tmp_path: Path) -> None:
    store, handler, woken, poster = approvals(tmp_path)
    fix = add(store, poster, action(kind=FixKind.MANUAL, status=ActionStatus.MANUAL))
    status, _ = handler.handle(request("nestor", {"op": "approve", "action_id": "a1", "token": "tok"}))
    assert "Not changed" in json.dumps(_) and not poster.replies     # a manual fix has no approval
    status, _ = handler.handle(request("nestor", {"op": "mark_done", "action_id": "a1", "token": "tok"}))
    assert status == 200 and not woken and not ORDER.locked()
    assert poster.replies[fix.post_id][0].startswith("Marked done at ")
    root = json.loads(poster.text_of(fix.post_id))
    assert root["attachments"][0]["title"].startswith("✅ ") and "actions" not in root["attachments"][0]
    done = store.get("a1")
    assert done is not None and done.status is ActionStatus.DONE


def test_next_run_is_today_or_tomorrow() -> None:
    assert next_run(datetime(2026, 11, 22, 21, 0), 22, 0) == datetime(2026, 11, 22, 22, 0)
    assert next_run(datetime(2026, 11, 22, 22, 0), 22, 0) == datetime(2026, 11, 23, 22, 0)


def test_example_configuration_needs_a_digest() -> None:
    raw = yaml.safe_load((PROJECT / "config" / "config.example.yaml").read_text())
    raw["deployment"]["host_clone"] = "/home/u/repos/deployment_h"
    raw["deployment"]["host_home"] = "/home/u"
    with pytest.raises(ConfigError, match="digest"):
        parse(raw)
    raw["trivy"]["image"] = "aquasec/trivy:0.76.2@sha256:" + "b" * 64
    assert parse(raw).schedule == (22, 0)
    raw["schedule"] = "off"
    assert parse(raw).schedule is None
    planner = parse(raw).planner
    assert (planner.agent, planner.model) == ("claude", "<model>")
    raw["planner"]["model"] = "claude:haiku"
    with pytest.raises(ConfigError, match="planner.models"):
        parse(raw)


def test_planner_models_choose_agent_tools_and_effort() -> None:
    planner = settings().planner
    assert (planner.agent, planner.model, planner.effort, planner.allow_tools) == (
        "claude", "opus", "medium", ("WebSearch", "WebFetch"))
    other = planner.choose("opencode:cloudflare/@cf/openai/gpt-oss-120b")
    assert (other.agent, other.model, other.effort, other.allow_tools) == (
        "opencode", "cloudflare/@cf/openai/gpt-oss-120b", None, ("webfetch", "websearch"))
    with pytest.raises(ConfigError):
        planner.choose("opencode:other")

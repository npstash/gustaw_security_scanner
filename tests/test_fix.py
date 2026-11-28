"""Fix commands, approvals, schedule and configuration."""
from __future__ import annotations

import json
import subprocess
import threading
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
import yaml
from fakes import FakePoster, FakeRunner, container, docker_inventory, settings

from security_scanner.approvals import Approvals
from security_scanner.config import ConfigError, parse
from security_scanner.executor import REMOVE_OLD_KERNELS, Executor, FixError
from security_scanner.fixposts import FixPosts
from security_scanner.mattermost import ApiPoster
from security_scanner.models import ActionStatus, FixAction, FixKind, Impact, Risk
from security_scanner.service import next_run
from security_scanner.store import Store

PROJECT = Path(__file__).resolve().parent.parent


def action(kind: FixKind = FixKind.APT_UPGRADE, packages: tuple[str, ...] = ("openssl",),
           status: ActionStatus = ActionStatus.AWAITING, targets: tuple[str, ...] = ("host",),
           action_id: str = "a1", token: str = "tok", dry: bool = False) -> FixAction:
    return FixAction(id=action_id, run_id="r1", key=f"k-{action_id}", kind=kind, target_ids=targets,
                     packages=packages, risk=Risk.HIGH, impact=Impact.MEDIUM, summary="s", effect="e",
                     manual_steps=(), finding_keys=(), status=status, token=token, post_id=f"post-{action_id}",
                     dry=dry)


def test_apt_fix_runs_only_apt_in_the_host_namespaces() -> None:
    executor = Executor(FakeRunner(), settings().docker)
    steps = executor.steps(action(), [])
    install = list(steps[1].argv)
    assert install[:3] == ["docker", "run", "--rm"] and "--privileged" in install and "--pid=host" in install
    assert install[install.index("--") + 1:][:1] == ["env"]
    assert install[-1] == "openssl" and "--only-upgrade" in install
    assert "NEEDRESTART_MODE=l" in install


def test_a_kernel_fix_removes_the_old_kernels_and_other_apt_fixes_do_not() -> None:
    executor = Executor(FakeRunner(), settings().docker)
    kernel = [step.display for step in executor.steps(action(packages=("linux-generic", "linux-image-generic")), [])]
    assert len(kernel) == 4 and kernel[2].startswith("on host (root): env ") and "sh -c set -eu;" in kernel[2]
    assert kernel[3] == "on host (root): test -f /run/reboot-required"
    assert len(executor.steps(action(packages=("openssl",)), [])) == 3


def stub(folder: Path, name: str, script: str) -> None:
    path = folder / name
    path.write_text("#!/bin/sh\n" + script)
    path.chmod(0o755)


@pytest.mark.parametrize(("running", "removed"), [
    ("7.0.0-43-generic", "linux-headers-7.0.0-38 linux-image-7.0.0-38-generic linux-modules-7.0.0-38-generic"
                         " linux-headers-7.0.0-42 linux-image-7.0.0-42-generic"),
    ("7.0.0-38-generic", "linux-headers-7.0.0-42 linux-image-7.0.0-42-generic"),
])
def test_the_old_kernels_are_all_except_the_running_and_the_newest(tmp_path: Path, running: str, removed: str) -> None:
    installed = ["linux-headers-7.0.0-38", "linux-image-7.0.0-38-generic", "linux-modules-7.0.0-38-generic",
                 "linux-headers-7.0.0-42", "linux-image-7.0.0-42-generic",
                 "linux-image-7.0.0-43-generic", "linux-headers-7.0.0-43", "linux-headers-generic",
                 "linux-image-generic", "linux-libc-dev", "linux-tools-common", "linux-firmware"]
    lines = "\n".join(f"ii  {name}" for name in installed) + "\nrc  linux-image-7.0.0-50-generic"
    stub(tmp_path, "dpkg-query", f"printf '%s\\n' '{lines}'\n")
    stub(tmp_path, "uname", f"echo {running}\n")
    stub(tmp_path, "apt-get", f'echo "$@" > {tmp_path}/purged\n')
    result = subprocess.run(["sh", "-c", REMOVE_OLD_KERNELS], env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
                            capture_output=True, text=True, check=True)
    assert result.stdout.startswith("Remove: ")
    purged = (tmp_path / "purged").read_text().split()
    assert purged[:5] == ["purge", "-y", "-q", "-o", "DPkg::Lock::Timeout=900"]
    assert " ".join(purged[5:]) == removed


def test_apt_fix_refuses_a_bad_package_name() -> None:
    executor = Executor(FakeRunner(), settings().docker)
    with pytest.raises(FixError):
        executor.steps(action(packages=("openssl; rm -rf /",)), [])


def test_a_dry_fix_runs_no_command() -> None:
    runner = FakeRunner()
    executor = Executor(runner, settings().docker)
    fix = action(dry=True)
    steps = executor.prepare(fix)
    shown = [step.display for step in steps]
    assert shown[0].startswith("on host (root): env DEBIAN_FRONTEND=noninteractive")
    assert not any("nsenter" in line or "--privileged" in line for line in shown)
    outcome = executor.execute(fix, steps)
    assert outcome.ok and outcome.text == "none - dry run" and runner.calls == []


def test_pull_recreate_uses_the_compose_labels_of_the_current_containers() -> None:
    runner = FakeRunner()
    docker_inventory(runner, [container("ollama", "sha256:1", "ollama/ollama", "ollama", "ollama")],
                     [{"Id": "sha256:1", "RepoDigests": ["ollama/ollama@sha256:" + "1" * 64]}])
    runner.on(["docker", "run"], "")
    executor = Executor(runner, settings().docker)
    fix = action(FixKind.PULL_RECREATE, (), targets=("image-ollama-ollama",))
    outcome = executor.execute(fix, executor.prepare(fix))
    assert outcome.ok, outcome.text
    host_cmds = [c[c.index("--") + 1:] for c in runner.calls if c[:2] == ["docker", "run"]]
    assert host_cmds[0][:4] == ["docker", "compose", "--project-name", "ollama"]
    assert host_cmds[0][-2:] == ["pull", "ollama"] and host_cmds[1][-4:] == ["up", "-d", "--no-deps", "ollama"]


def test_pull_recreate_stops_if_the_target_is_gone() -> None:
    runner = FakeRunner()
    docker_inventory(runner, [], [])
    with pytest.raises(FixError, match="no Compose container"):
        Executor(runner, settings().docker).prepare(action(FixKind.PULL_RECREATE, (), targets=("image-gone",)))


def test_manual_fix_has_no_command() -> None:
    with pytest.raises(FixError):
        Executor(FakeRunner(), settings().docker).steps(action(FixKind.MANUAL, ()), [])


ORDER = threading.Lock()


def approvals(tmp_path: Path) -> tuple[Store, Approvals, list[int], FakePoster]:
    store = Store(tmp_path / "state.db")
    woken: list[int] = []
    poster = FakePoster()
    handler = Approvals(store, ("nestor",), lambda: woken.append(1), FixPosts(store, poster, "http://cb"), ORDER,
                        lambda work: work())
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
    assert poster.replies[fix.post_id] == ["risk: 🟠 high, impact: 🟠 medium, target: -\ninfo: e"]  # the description
    root = poster.attachment(fix.post_id)
    approval, queued = str(root["text"]).split("\n")
    assert approval.startswith("**Approved at ") and approval.endswith(" by nestor.**")
    assert queued.startswith("**Queued at ")
    assert "actions" not in root                                       # the button is gone
    approved = store.get("a1")
    assert approved is not None and approved.status is ActionStatus.APPROVED and approved.approved_by == "nestor"
    status, reply = handler.handle(request("nestor", {"op": "approve", "action_id": "a1", "token": "tok"}))
    assert "Not changed" in json.dumps(reply) and not ORDER.locked() and len(poster.replies[fix.post_id]) == 1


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
    assert poster.replies[fix.post_id][0].startswith("risk: ")       # only the description
    root = poster.attachment(fix.post_id)
    assert str(root["title"]).startswith("✅ ") and "actions" not in root
    assert str(root["text"]).startswith("**Marked done at ") and str(root["text"]).endswith(" by nestor.**")
    done = store.get("a1")
    assert done is not None and done.status is ActionStatus.DONE


def test_next_run_is_today_or_tomorrow() -> None:
    assert next_run(datetime(2026, 11, 22, 21, 0), 22, 0) == datetime(2026, 11, 22, 22, 0)
    assert next_run(datetime(2026, 11, 22, 22, 0), 22, 0) == datetime(2026, 11, 23, 22, 0)


def test_example_configuration_needs_a_digest() -> None:
    raw = yaml.safe_load((PROJECT / "config" / "config.example.yaml").read_text())
    raw["deployment"]["host_clone"] = "/home/u/repos/deployment_h"
    with pytest.raises(ConfigError, match="digest"):
        parse(raw)
    raw["trivy"]["image"] = "aquasec/trivy:0.76.2@sha256:" + "b" * 64
    assert parse(raw).schedule is None
    raw["schedule"] = "22:00"
    assert parse(raw).schedule == (22, 0)
    del raw["schedule"]
    assert parse(raw).schedule is None                     # the deployment sets the time
    planner = parse(raw).planner
    assert (planner.agent, planner.model) == ("claude", "<model>")
    assert planner.cert_file.endswith("/agent_broker.crt")
    raw["planner"]["model"] = "claude:haiku"
    with pytest.raises(ConfigError, match="planner.models"):
        parse(raw)
    raw["planner"]["model"] = "claude:<model>"
    del raw["planner"]["cert_file"]
    with pytest.raises(ConfigError, match="planner.cert_file"):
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


def test_a_dry_run_is_not_a_setting() -> None:
    raw = yaml.safe_load((PROJECT / "config" / "config.example.yaml").read_text())
    raw["trivy"]["image"] = "aquasec/trivy:0.76.2@sha256:" + "b" * 64
    raw["deployment"]["host_clone"] = "/home/u/repos/deployment_h"
    assert parse(raw).dry_run is False
    for removed in ("dry_run", "apply_fixes"):
        with pytest.raises(ConfigError, match="only scan --dry-run"):
            parse({**raw, removed: True})


class FakeApi(ApiPoster):
    """The REST API of Mattermost with two pages of posts: bot posts, a bot reply to a user post, user posts."""

    def __init__(self) -> None:
        super().__init__("http://mm", "token", "team:channel")
        self.deleted: list[str] = []
        self.pages = [{"posts": {"r1": {"id": "r1", "user_id": "bot", "root_id": ""},
                                 "a1": {"id": "a1", "user_id": "bot", "root_id": "r1"},
                                 "u1": {"id": "u1", "user_id": "nestor", "root_id": ""}}},
                      {"posts": {"a2": {"id": "a2", "user_id": "bot", "root_id": "u1"},
                                 "u2": {"id": "u2", "user_id": "nestor", "root_id": "r1"}}},
                      {"posts": {}}]

    def _call(self, method: str, path: str, body: object | None = None) -> object:
        if path == "/api/v4/users/me":
            return {"id": "bot", "username": "security-scan"}
        if "/teams/name/" in path:
            return {"id": "c1"}
        if method == "GET":
            return self.pages[int(path.split("page=")[1].split("&")[0])]
        assert method == "DELETE"
        self.deleted.append(path.rsplit("/", 1)[-1])
        return None


def test_clear_deletes_only_the_posts_of_the_bot() -> None:
    api = FakeApi()
    assert api.delete_own_posts() == 2
    assert api.deleted == ["r1", "a2"]                     # the reply a1 goes with its root post r1

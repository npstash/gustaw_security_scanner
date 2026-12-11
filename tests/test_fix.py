"""Fix commands, approvals, schedule and configuration."""
from __future__ import annotations

import json
import threading
from dataclasses import replace
from datetime import datetime
from pathlib import Path

import pytest
import yaml
from fakes import FakeHost, FakePoster, settings

from gustaw_security_scanner.approvals import Approvals
from gustaw_security_scanner.config import ConfigError, parse
from gustaw_security_scanner.executor import Executor, FixError
from gustaw_security_scanner.fixposts import FixPosts
from gustaw_security_scanner.mattermost import ApiPoster
from gustaw_security_scanner.models import ActionStatus, FixAction, FixKind, Impact, Risk
from gustaw_security_scanner.service import next_run
from gustaw_security_scanner.store import Store


def action(kind: FixKind = FixKind.APT_UPGRADE, packages: tuple[str, ...] = ("openssl",),
           status: ActionStatus = ActionStatus.AWAITING, targets: tuple[str, ...] = ("host",),
           action_id: str = "a1", token: str = "tok", dry: bool = False) -> FixAction:
    return FixAction(id=action_id, run_id="r1", key=f"k-{action_id}", kind=kind, target_ids=targets,
                     packages=packages, risk=Risk.HIGH, impact=Impact.MEDIUM, summary="s", effect="e",
                     manual_steps=(), finding_keys=(), status=status, token=token, post_id=f"post-{action_id}",
                     dry=dry)


def executor(host: FakeHost | None = None) -> Executor:
    return Executor(host or FakeHost())


def test_apt_fix_runs_only_the_upgrade_of_the_packages() -> None:
    host = FakeHost(reboot_required=True)
    fix = executor(host)
    outcome = fix.execute(action(), fix.steps(action(), []))
    assert outcome.ok, outcome.text
    assert host.jobs == [("upgrade-packages", "openssl")]
    assert outcome.text.splitlines()[-1] == "A reboot is necessary."


def test_a_kernel_fix_runs_autoremove_and_other_apt_fixes_do_not() -> None:
    host = FakeHost()
    fix = executor(host)
    kernel = action(packages=("linux-generic", "linux-image-generic"))
    outcome = fix.execute(kernel, fix.steps(kernel, []))
    assert host.jobs == [("upgrade-packages", "linux-generic", "linux-image-generic"), ("autoremove-packages",)]
    assert outcome.ok and sum("reboot" in line for line in outcome.text.splitlines()) == 1
    assert len(executor().steps(action(packages=("openssl",)), [])) == 1


def test_remove_old_kernels_runs_autoremove() -> None:
    host = FakeHost()
    fix = executor(host)
    old = action(FixKind.REMOVE_OLD_KERNELS, ())
    assert fix.execute(old, fix.steps(old, [])).ok and host.jobs == [("autoremove-packages",)]


def test_a_failed_step_stops_the_fix() -> None:
    host = FakeHost(job_exit_code=100)
    fix = executor(host)
    kernel = action(packages=("linux-generic",))
    outcome = fix.execute(kernel, fix.steps(kernel, []))
    assert not outcome.ok and outcome.text.startswith("failed (100): upgrade-packages")
    assert host.jobs == [("upgrade-packages", "linux-generic")]       # no autoremove after the failure


def test_apt_fix_refuses_a_bad_package_name() -> None:
    with pytest.raises(FixError):
        executor().steps(action(packages=("openssl; rm -rf /",)), [])


def test_a_dry_fix_runs_no_command() -> None:
    host = FakeHost()
    fix_executor = executor(host)
    fix = action(dry=True)
    steps = fix_executor.prepare(fix)
    assert steps[0].display.startswith("upgrade-packages: apt-get update")
    outcome = fix_executor.execute(fix, steps)
    assert outcome.ok and outcome.text == "none - dry run" and host.jobs == []


def test_pull_recreate_uses_the_compose_labels_of_the_current_containers() -> None:
    host = FakeHost()
    host.add("ollama", "sha256:1", "ollama/ollama", "ollama", "ollama", digests=("ollama/ollama@sha256:" + "1" * 64,))
    host.add("ollama-web", "sha256:1", "ollama/ollama", "ollama", "web")
    host.add("other", "sha256:1", "ollama/ollama", "other", "x")
    fix_executor = executor(host)
    fix = action(FixKind.PULL_RECREATE, (), targets=("image-ollama-ollama",))
    outcome = fix_executor.execute(fix, fix_executor.prepare(fix))
    assert outcome.ok, outcome.text
    assert host.jobs == [("update-compose-services", "ollama", "ollama", "web"),
                         ("update-compose-services", "other", "x")]


def test_pull_recreate_refuses_a_bad_project_name() -> None:
    host = FakeHost()
    host.add("x", "sha256:1", "x/x", "Bad Project", "x", digests=("x/x@sha256:" + "1" * 64,))
    with pytest.raises(FixError, match="Compose project name"):
        executor(host).prepare(action(FixKind.PULL_RECREATE, (), targets=("image-x-x",)))


def test_pull_recreate_stops_if_the_target_is_gone() -> None:
    with pytest.raises(FixError, match="no Compose container"):
        executor().prepare(action(FixKind.PULL_RECREATE, (), targets=("image-gone",)))


def test_manual_and_waiting_fixes_have_no_command() -> None:
    for kind in (FixKind.MANUAL, FixKind.WAITING):
        with pytest.raises(FixError, match="has no command"):
            executor().steps(action(kind, ()), [])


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


CONFIG = """\
schedule: "off"
limits: {approve: 20, manual: 20}
approvers: [nestor]
listen: {host: 0.0.0.0, port: 8080}
mattermost:
  base_url: http://mattermost:8065
  channel: my-team:security-alerts
  callback_url: http://gustaw_security_scanner:8080/mattermost/action
  token_secret: mattermost_token
  mention_on_critical: all
trivy:
  image: aquasec/trivy:<version>@sha256:<index digest>
  timeout: 30m
  hidden_paths: [/home, /root, /mnt, /media, /var/lib/docker, /proc, /sys, /run]
planner:
  url: https://h:38443
  cert_file: /home/gustaw_security_scanner/.config/gustaw_security_scanner/agent_broker.crt
  agents:
    claude: {tools: [WebSearch, WebFetch], effort: medium}
    opencode: {tools: [webfetch, websearch]}
  models: [claude:<model>, claude:other]
  model: claude:<model>
  workspace: gustaw_security_scanner
  batch: 5
  timeout_seconds: 1800
docker:
  hostops: /run/gustaw/hostops.sock
  aio_mastercontainer: nextcloud-aio-mastercontainer
  aio_image_prefix: ghcr.io/nextcloud-releases/
deployment:
  workspace_folder: projects/deployment_h
  host_clone: <host clone>
  host_name: h
  local_images:
    app: {project_folder: projects/g/app, deploy_folder: app}
exposure: {caddy_container: caddy, caddyfile: /etc/caddy/Caddyfile}
log_level: INFO
credentials:
  vault: vault-example
  socket: /run/example/maya-auth-vaultkeeper-daemon.sock
  secrets:
    mattermost_token: {system: Example Mattermost 01, key: token, env: GUSTAW_SECURITY_SCANNER_MATTERMOST_TOKEN}
    broker_username: {system: Example Broker 01, key: username, env: GUSTAW_SECURITY_SCANNER_BROKER_USERNAME}
    broker_password: {system: Example Broker 01, key: password, env: GUSTAW_SECURITY_SCANNER_BROKER_PASSWORD}
"""


def test_the_configuration_needs_a_digest() -> None:
    raw = yaml.safe_load(CONFIG)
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
    raw = yaml.safe_load(CONFIG)
    raw["trivy"]["image"] = "aquasec/trivy:0.76.2@sha256:" + "b" * 64
    raw["deployment"]["host_clone"] = "/home/u/repos/deployment_h"
    assert parse(raw).dry_run is False
    for removed in ("dry_run", "apply_fixes"):
        with pytest.raises(ConfigError, match="only scan --dry-run"):
            parse({**raw, removed: True})


def test_the_hostops_socket_has_a_default_and_is_required() -> None:
    raw = yaml.safe_load(CONFIG)
    raw["trivy"]["image"] = "aquasec/trivy:0.76.2@sha256:" + "b" * 64
    raw["deployment"]["host_clone"] = "/home/u/repos/deployment_h"
    assert parse(raw).docker.hostops == "/run/gustaw/hostops.sock"
    assert "self_image" not in raw["docker"]
    del raw["docker"]["hostops"]
    assert parse(raw).docker.hostops == "/run/gustaw/hostops.sock"
    for bad in ("", "hostops.sock"):
        raw["docker"]["hostops"] = bad
        with pytest.raises(ConfigError, match="docker.hostops"):
            parse(raw)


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

"""Registry references and tags, exposure, the upstream check, rebuild fixes and the audit files."""
from __future__ import annotations

import json
from pathlib import Path

from fakes import FakeRegistry, FakeRunner, settings, trivy_report

from security_scanner.candidates import build
from security_scanner.config import Folders
from security_scanner.executor import Executor
from security_scanner.exposure import caddy_sites, describe
from security_scanner.models import (ActionStatus, ComposeRef, Finding, FixAction, FixKind, Impact, Risk, ScanMethod,
                                     Target, TargetKind)
from security_scanner.pipeline import agent_changes
from security_scanner.planner import OpencodePlanner, parse_plan
from security_scanner.registry import newer_tags, parse_reference
from security_scanner.runner import CommandResult
from security_scanner.store import Store
from security_scanner.trivy import TrivyScanner
from security_scanner.upstream import UpstreamChecker

LOCAL = "sha256:" + "1" * 64
REBUILT = "sha256:" + "2" * 64
PATCH = "sha256:" + "3" * 64


def test_parse_reference() -> None:
    hub = parse_reference("postgres:18.7-alpine")
    assert (hub.registry, hub.repository, hub.tag, hub.name) == ("docker.io", "library/postgres", "18.7-alpine", "postgres")
    ghcr = parse_reference("ghcr.io/noipcom/noip-duc:3.3.0")
    assert (ghcr.registry, ghcr.repository, ghcr.tag) == ("ghcr.io", "noipcom/noip-duc", "3.3.0")
    assert parse_reference("ollama/ollama").tag == "latest"
    assert parse_reference("ollama/ollama").with_digest(LOCAL) == f"ollama/ollama@{LOCAL}"


def test_newer_tags_keep_the_form() -> None:
    tags = ["2.11.9-alpine", "2.11.10-alpine", "2.11.11", "2.12.0-alpine", "3.0.0-alpine", "latest", "2.11.12-builder"]
    newer = newer_tags("2.11.9-alpine", tags)
    assert newer.patch == "2.11.10-alpine" and newer.other == "2.12.0-alpine" and newer.major == "3.0.0-alpine"
    assert newer_tags("18.7-alpine", ["19.0-alpine"]).other == "19.0-alpine"
    assert newer_tags("v2.38.1", ["v2.38.2", "2.38.3"]).patch == "v2.38.2"
    assert newer_tags("latest", tags).patch == ""


def test_caddy_sites_and_exposure() -> None:
    text = "{\n persist_config off\n}\n# c\na.example.org {\n\treverse_proxy host.docker.internal:11000\n}\n" \
           "b.example.org {\n\trespond /hooks/* 403\n\treverse_proxy host.docker.internal:8065\n}\n"
    sites = caddy_sites(text)
    assert sites == {"11000": ["a.example.org"], "8065": ["b.example.org"]}
    target = Target(id="i", kind=TargetKind.IMAGE, name="x", method=ScanMethod.REMOTE,
                    ports=("172.17.0.1:11000", "0.0.0.0:4096", "127.0.0.1:2586"))
    text = describe(target, sites)
    assert text.startswith("public via the reverse proxy: a.example.org")
    assert "port 4096 on all interfaces (LAN)" in text and "port 2586 on localhost only" in text


def folders(tmp_path: Path) -> Folders:
    return Folders(tmp_path / "c", tmp_path / "d", tmp_path / "s", tmp_path / "k", "/hc")


def test_upstream_finds_a_rebuilt_tag_and_a_patch_tag(tmp_path: Path) -> None:
    runner = FakeRunner()

    def trivy(argv: list[str], stdin: str | None) -> CommandResult:
        ref = argv[-1]
        vulns = [] if ref.endswith(REBUILT) else [("CVE-1", "musl", "1", "2", "HIGH")] if ref.endswith(PATCH) else []
        return CommandResult(tuple(argv), 0, trivy_report(*vulns, package_type="alpine"), "")

    runner.on_call(["docker", "run"], trivy)
    target = Target(id="caddy", kind=TargetKind.IMAGE, name="caddy:2.11.9-alpine", method=ScanMethod.REMOTE,
                    image_ref="caddy:2.11.9-alpine", digest_ref=f"caddy@{LOCAL}")
    findings = [Finding("caddy", "CVE-1", "musl", "alpine", "1", "2", "HIGH"),
                Finding("caddy", "CVE-2", "ssl", "alpine", "1", "2", "CRITICAL")]
    registry = FakeRegistry(REBUILT, ["2.11.9-alpine", "2.11.10-alpine"], {"2.11.10-alpine": PATCH})
    checker = UpstreamChecker(registry, TrivyScanner(runner, settings().trivy, folders(tmp_path), uid=1, gid=1))
    update = checker.check(target, findings)
    assert update.rebuilt == REBUILT and update.rebuilt_fixes == {("musl", "CVE-1"), ("ssl", "CVE-2")}
    assert update.patch_tag == "2.11.10-alpine" and update.patch_fixes == {("ssl", "CVE-2")}
    same = UpstreamChecker(FakeRegistry(LOCAL), TrivyScanner(runner, settings().trivy, folders(tmp_path), uid=1, gid=1))
    assert same.check(target, findings).rebuilt == ""


def test_rebuild_runs_deploy_sh_as_the_user(tmp_path: Path) -> None:
    from fakes import container, docker_inventory
    runner = FakeRunner()
    docker_inventory(runner, [container("agent_broker", "sha256:9", "agent_broker:latest", "agent_broker", "broker")],
                     [{"Id": "sha256:9", "RepoDigests": []}])
    conf = settings(apply=False)
    action = FixAction(id="a1", run_id="r", key="k", kind=FixKind.REBUILD, target_ids=("image-agent_broker-latest",),
                       packages=(), risk=Risk.HIGH, impact=Impact.MEDIUM, summary="s", effect="e", manual_steps=(),
                       finding_keys=())
    outcome = Executor(runner, conf.docker, False, conf.deployment).run(action)
    assert outcome.ok, outcome.text
    assert "on host (user " in outcome.text
    assert "/home/u/repos/deployment_h/gustaw_agent_broker/deploy.sh --pull" in outcome.text


def test_the_planner_keeps_its_request_and_reply(tmp_path: Path) -> None:
    runner = FakeRunner()
    runner.on(["docker", "exec"], json.dumps({"type": "text", "part": {"text": '{"fixes": []}'}}))
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS, exposure="the Docker host")
    cands = build([host], [Finding("host", "CVE-1", "openssl", "ubuntu", "1", "2", "HIGH")], settings(), {})
    OpencodePlanner(runner, settings().opencode).plan("r", cands, [host], [], tmp_path)
    assert '"exposure": "the Docker host"' in (tmp_path / "plan-request-1.txt").read_text()
    assert (tmp_path / "plan-reply-1-1.jsonl").read_text().startswith('{"type": "text"')


def test_agent_changes_are_readable() -> None:
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
    cands = build([host], [Finding("host", "CVE-1", "openssl", "ubuntu", "1", "2", "HIGH")], settings(), {})
    plan = parse_plan(json.dumps({"fixes": [{"candidate": cands[0].key, "risk": "critical", "summary": "Upgrade ssl",
                                             "remark": "exposed"}]}), cands)
    lines = agent_changes(plan)
    assert "risk high → critical for “Upgrade ssl”" in lines and "remark on “Upgrade ssl”: exposed" in lines


def test_store_keeps_the_remark_and_counts_done_fixes(tmp_path: Path) -> None:
    store = Store(tmp_path / "s.db")
    store.start_run("r1")
    action = FixAction(id="a1", run_id="r1", key="k", kind=FixKind.APT_UPGRADE, target_ids=("host",),
                       packages=("x",), risk=Risk.LOW, impact=Impact.LOW, summary="s", effect="e", manual_steps=(),
                       finding_keys=(), status=ActionStatus.AUTO, remark="r")
    store.add_action(action)
    store.transition("a1", (ActionStatus.AUTO,), ActionStatus.DONE, result="ok")
    stored = store.get("a1")
    assert stored is not None and stored.remark == "r"
    assert store.done_since("2000-01-01") == 1


def test_the_planner_works_in_batches_and_retries(tmp_path: Path) -> None:
    runner = FakeRunner()
    calls: list[int] = []

    def agent(argv: list[str], stdin: str | None) -> CommandResult:
        calls.append(1)
        text = "not json" if len(calls) == 1 else '{"fixes": []}'
        return CommandResult(tuple(argv), 0, json.dumps({"type": "text", "part": {"text": text}}), "")

    runner.on_call(["docker", "exec"], agent)
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
    findings = [Finding("host", f"CVE-{i}", p, "ubuntu", "1", "2", "HIGH")
                for i, p in enumerate(["openssl", "linux-image-generic", "containerd.io"])]
    cands = build([host], findings, settings(), {})
    plan = OpencodePlanner(runner, settings().opencode).plan("r", cands * 2, [host], findings, tmp_path)
    assert len(calls) == 3 and plan.ok  # 6 candidates: 2 batches; the first batch needs a retry
    assert (tmp_path / "plan-reply-1-2.jsonl").is_file() and (tmp_path / "plan-request-2.txt").is_file()

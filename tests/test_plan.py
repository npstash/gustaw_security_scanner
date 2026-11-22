"""Fix candidates and the plan of the agent."""
from __future__ import annotations

import json

from fakes import FakeRunner, settings

from security_scanner.candidates import build
from security_scanner.models import (ComposeRef, Finding, FixKind, Impact, Risk, ScanMethod, Target, TargetKind)
from security_scanner.planner import OpencodePlanner, clean_text, parse_plan, reply_text

HOST = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
COMPOSE = (ComposeRef("ollama", "ollama", "/home/u/containers/ollama", ("/home/u/containers/ollama/compose.yaml",)),)


def f(target: str, package: str, severity: str, fixed: str = "2", package_type: str = "ubuntu") -> Finding:
    return Finding(target, f"CVE-{package}-{severity}", package, package_type, "1", fixed, severity)


def image(tid: str, ref: str, digest: str = "r@sha256:1", compose: tuple[ComposeRef, ...] = COMPOSE) -> Target:
    return Target(id=tid, kind=TargetKind.IMAGE, name=ref, method=ScanMethod.REMOTE, image_ref=ref,
                  image_id=f"sha256:{tid}", digest_ref=digest, containers=(tid,), compose=compose)


def test_candidates_follow_the_impact_rules() -> None:
    targets = [HOST, image("ollama", "ollama/ollama"), image("mm", "mattermost/x:11.7.15"),
               image("broker", "agent_broker:latest", digest=""),
               image("aio1", "ghcr.io/nextcloud-releases/aio-apache:latest"),
               image("aio2", "ghcr.io/nextcloud-releases/aio-redis:latest")]
    findings = [f("host", "openssl", "HIGH"), f("host", "linux-image-6.8.0-1-generic", "CRITICAL"),
                f("host", "containerd.io", "LOW"), f("host", "requests", "HIGH", package_type="python-pkg"),
                f("host", "zlib", "LOW", fixed=""),
                f("ollama", "glibc", "HIGH"), f("mm", "x", "LOW"), f("broker", "y", "CRITICAL"),
                f("aio1", "a", "HIGH"), f("aio2", "b", "LOW")]
    candidates = {c.key: c for c in build(targets, findings, settings().docker)}
    packages = [c for c in candidates.values() if c.kind is FixKind.APT_UPGRADE and c.impact is Impact.LOW][0]
    assert packages.packages == ("openssl",) and packages.risk is Risk.HIGH
    reboot = [c for c in candidates.values() if c.packages == ("linux-image-6.8.0-1-generic",)][0]
    assert reboot.impact is Impact.HIGH and reboot.risk is Risk.CRITICAL
    docker = [c for c in candidates.values() if c.packages == ("containerd.io",)][0]
    assert docker.impact is Impact.MEDIUM
    kinds = {c.kind: c for c in candidates.values()}
    assert kinds[FixKind.PULL_RECREATE].target_ids == ("ollama",)
    assert kinds[FixKind.AIO_UPDATE].target_ids == ("aio1", "aio2")
    manual = [c for c in candidates.values() if c.kind is FixKind.MANUAL]
    assert {c.target_ids[0] for c in manual} == {"host", "mm", "broker"}
    assert all(c.impact is Impact.HIGH for c in manual)
    assert not any("zlib" in c.packages for c in candidates.values())


def test_parse_plan_accepts_only_data_that_fits_a_candidate() -> None:
    cands = build([HOST], [f("host", "openssl", "HIGH"), f("host", "curl", "LOW")], settings().docker)
    key = cands[0].key
    reply = json.dumps({"fixes": [
        {"candidate": key, "include": True, "packages": ["openssl"], "risk": "low", "impact": "medium",
         "summary": "Upgrade @all openssl", "effect": "see [x](http://evil)", "manual_steps": []},
        {"candidate": "apt_upgrade:host:packages:evil", "include": True},
    ]})
    plan = parse_plan(f"```json\n{reply}\n```", cands)
    fix = plan.fixes[0]
    assert fix.packages == ("openssl",)
    assert fix.risk is Risk.HIGH  # the agent cannot lower the risk
    assert fix.impact is Impact.MEDIUM  # the agent can raise the impact
    assert "@all" not in fix.summary and "](" not in fix.effect
    assert any("unknown candidate" in n for n in plan.notes)


def test_parse_plan_refuses_packages_outside_the_candidate() -> None:
    cands = build([HOST], [f("host", "openssl", "HIGH")], settings().docker)
    reply = json.dumps({"fixes": [{"candidate": cands[0].key, "packages": ["openssl", "netcat"]}]})
    plan = parse_plan(reply, cands)
    assert plan.fixes[0].packages == ("openssl",) and not plan.fixes[0].reviewed
    assert any("not valid" in n for n in plan.notes)


def test_reply_text_joins_the_text_events() -> None:
    lines = [{"type": "step_start"}, {"type": "text", "part": {"text": '{"fixes": '}},
             {"type": "text", "part": {"text": "[]}"}}, {"type": "step_finish"}]
    assert reply_text("\n".join(json.dumps(x) for x in lines)) == '{"fixes": []}'


def test_planner_falls_back_when_the_agent_fails() -> None:
    runner = FakeRunner()
    runner.on(["docker", "exec"], "", returncode=1, stderr="boom")
    cands = build([HOST], [f("host", "openssl", "HIGH")], settings().docker)
    plan = OpencodePlanner(runner, settings().opencode).plan("r1", cands, [HOST], [])
    assert not plan.ok and len(plan.fixes) == 1
    argv = runner.calls[0]
    assert argv[:4] == ["docker", "exec", "-i", "opencode"] and "--agent" in argv and "trivy" in argv
    assert runner.stdins[0] is not None and cands[0].key in runner.stdins[0]


def test_clean_text_makes_one_line() -> None:
    assert clean_text("a\nb\x00c") == "a b c"


def test_a_local_image_with_a_moving_tag_is_never_pulled() -> None:
    local = Target(id="claude", kind=TargetKind.IMAGE, name="claude_server:latest", method=ScanMethod.ARCHIVE,
                   image_ref="claude_server:latest", image_id="sha256:c", digest_ref="", containers=("c",),
                   compose=COMPOSE)
    [candidate] = build([local], [f("claude", "y", "HIGH")], settings().docker)
    assert candidate.kind is FixKind.MANUAL

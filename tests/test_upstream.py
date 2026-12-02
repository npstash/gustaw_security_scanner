"""Registry references and tags, exposure, the upstream check, rebuild fixes and the audit files."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fakes import FakeAsker, FakeHost, FakeRegistry, settings, trivy_report

from gustaw_security_scanner.candidates import build
from gustaw_security_scanner.config import Folders
from gustaw_security_scanner.executor import Executor
from gustaw_security_scanner.host import ContainerRun
from gustaw_security_scanner.exposure import caddy_sites, describe
from gustaw_security_scanner.models import (ActionStatus, ComposeRef, Finding, FixAction, FixKind, Impact, Risk, ScanMethod,
                                     Target, TargetKind)
from gustaw_security_scanner.pipeline import agent_changes
from gustaw_security_scanner.planner import Planner, parse_plan
from gustaw_security_scanner.registry import newer_tags, parse_reference
from gustaw_security_scanner.runner import CommandResult
from gustaw_security_scanner.store import Store
from gustaw_security_scanner.trivy import TrivyScanner
from gustaw_security_scanner.upstream import UpstreamChecker

LOCAL = "sha256:" + "1" * 64
REBUILT = "sha256:" + "2" * 64
PATCH = "sha256:" + "3" * 64


def test_parse_reference() -> None:
    hub = parse_reference("postgres:18.7-alpine")
    assert (hub.registry, hub.repository, hub.tag, hub.name) == ("docker.io", "library/postgres", "18.7-alpine", "postgres")
    ghcr = parse_reference("ghcr.io/qdm12/ddns-updater:v2.10.0")
    assert (ghcr.registry, ghcr.repository, ghcr.tag) == ("ghcr.io", "qdm12/ddns-updater", "v2.10.0")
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
    return Folders(tmp_path / "c", tmp_path / "d", tmp_path / "s", tmp_path / "k", "/hc-trivy")


def test_upstream_finds_a_rebuilt_tag_and_a_patch_tag(tmp_path: Path) -> None:
    def trivy(run: ContainerRun) -> CommandResult:
        ref = run.args[-1]
        vulns = [] if ref.endswith(REBUILT) else [("CVE-1", "musl", "1", "2", "HIGH")] if ref.endswith(PATCH) else []
        return CommandResult(("hostops", "run-container", run.image), 0, trivy_report(*vulns, package_type="alpine"), "")

    target = Target(id="caddy", kind=TargetKind.IMAGE, name="caddy:2.11.9-alpine", method=ScanMethod.REMOTE,
                    image_ref="caddy:2.11.9-alpine", digest_ref=f"caddy@{LOCAL}")
    findings = [Finding("caddy", "CVE-1", "musl", "alpine", "1", "2", "HIGH"),
                Finding("caddy", "CVE-2", "ssl", "alpine", "1", "2", "CRITICAL")]
    registry = FakeRegistry(REBUILT, ["2.11.9-alpine", "2.11.10-alpine"], {"2.11.10-alpine": PATCH})
    scanner = TrivyScanner(FakeHost(scan=trivy), settings().trivy, folders(tmp_path))
    checker = UpstreamChecker(registry, scanner)
    update = checker.check(target, findings)
    assert update.rebuilt == REBUILT and update.rebuilt_fixes == {("musl", "CVE-1"), ("ssl", "CVE-2")}
    assert update.patch_tag == "2.11.10-alpine" and update.patch_fixes == {("ssl", "CVE-2")}
    same = UpstreamChecker(FakeRegistry(LOCAL), scanner)
    assert same.check(target, findings).rebuilt == ""


def test_the_planner_keeps_its_request_and_reply(tmp_path: Path) -> None:
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS, exposure="the Docker host")
    cands = build([host], [Finding("host", "CVE-1", "openssl", "ubuntu", "1", "2", "HIGH")], settings(), {})
    Planner(FakeAsker('{"fixes": []}')).plan("r", cands, [host], [], tmp_path)
    assert '"exposure": "the Docker host"' in (tmp_path / "plan-request-1.txt").read_text()
    assert (tmp_path / "plan-reply-1-1.txt").read_text() == '{"fixes": []}'


def test_agent_changes_are_readable() -> None:
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
    cands = build([host], [Finding("host", "CVE-1", "openssl", "ubuntu", "1", "2", "HIGH")], settings(), {})
    plan = parse_plan(json.dumps({"fixes": [{"candidate": cands[0].key, "risk": "critical", "summary": "Upgrade ssl",
                                             "remark": "exposed"}]}), cands)
    lines = agent_changes(plan)
    assert "risk high → critical for “Upgrade ssl”" in lines and "remark on “Upgrade ssl”: exposed" in lines


def test_store_keeps_the_remark_and_counts_done_fixes(tmp_path: Path) -> None:
    store = Store(tmp_path / "s.db")
    store.start_run("r1", dry=False)
    action = FixAction(id="a1", run_id="r1", key="k", kind=FixKind.APT_UPGRADE, target_ids=("host",),
                       packages=("x",), risk=Risk.LOW, impact=Impact.LOW, summary="s", effect="e", manual_steps=(),
                       finding_keys=(), status=ActionStatus.AUTO, remark="r")
    store.add_action(action)
    store.transition("a1", (ActionStatus.AUTO,), ActionStatus.DONE, result="ok")
    stored = store.get("a1")
    assert stored is not None and stored.remark == "r"
    assert store.done_since("2000-01-01", dry=False) == 1 and store.done_since("2000-01-01", dry=True) == 0


def _add_aio_row(path: Path, action_id: str, user_version: int) -> None:
    """Copy the fix a1 as a fix of the old kind aio_update, with a direct write to the database."""
    db = sqlite3.connect(str(path), isolation_level=None)
    columns = ", ".join(row[1] for row in db.execute("PRAGMA table_info(actions)").fetchall() if row[1] not in ("id", "kind"))
    db.execute(f"INSERT INTO actions(id, kind, {columns}) SELECT ?, 'aio_update', {columns} FROM actions WHERE id = 'a1'",
               (action_id,))
    db.execute(f"PRAGMA user_version = {user_version}")
    db.close()


def test_old_aio_update_fixes_are_deleted_once(tmp_path: Path) -> None:
    path = tmp_path / "state.db"
    store = Store(path)
    store.start_run("r1", dry=False)
    store.add_action(FixAction(id="a1", run_id="r1", key="k", kind=FixKind.APT_UPGRADE, target_ids=("host",),
                               packages=("x",), risk=Risk.LOW, impact=Impact.LOW, summary="s", effect="e",
                               manual_steps=(), finding_keys=(), status=ActionStatus.DONE))
    _add_aio_row(path, "old", user_version=0)          # a state.db of the earlier version
    reopened = Store(path)
    assert reopened.get("old") is None
    assert reopened.get("a1") is not None and reopened.last_run_start("r2", dry=False) != ""
    _add_aio_row(path, "later", user_version=1)        # a later open deletes nothing
    db = sqlite3.connect(str(path))
    Store(path)
    assert db.execute("SELECT kind FROM actions WHERE id = 'later'").fetchone() == ("aio_update",)
    db.close()


def test_the_planner_works_in_batches_and_retries(tmp_path: Path) -> None:
    asker = FakeAsker("not json", '{"fixes": []}', '{"fixes": []}')
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
    findings = [Finding("host", f"CVE-{i}", p, "ubuntu", "1", "2", "HIGH")
                for i, p in enumerate(["openssl", "linux-image-generic", "containerd.io"])]
    cands = build([host], findings, settings(), {})
    plan = Planner(asker).plan("r", cands * 2, [host], findings, tmp_path)
    assert len(asker.texts) == 3 and plan.ok  # 6 candidates: 2 batches; the first batch needs a retry
    assert (tmp_path / "plan-reply-1-2.txt").is_file() and (tmp_path / "plan-request-2.txt").is_file()


def test_an_invalid_risk_or_impact_keeps_the_entry_with_the_values_of_the_rules() -> None:
    host = Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)
    cands = build([host], [Finding("host", "CVE-1", "openssl", "ubuntu", "1", "2", "HIGH")], settings(), {})
    plan = parse_plan(json.dumps({"fixes": [{"candidate": cands[0].key, "risk": "medium", "impact": "huge",
                                             "effect": "Fixes ssl.", "remark": "exposed"}]}), cands)
    [fix] = plan.fixes
    assert fix.reviewed and fix.effect == "Fixes ssl." and fix.remark == "exposed"
    assert fix.risk is cands[0].risk and fix.impact is cands[0].impact
    assert any("invalid risk" in n and "medium" in n for n in plan.notes)
    assert any("invalid impact" in n and "huge" in n for n in plan.notes)

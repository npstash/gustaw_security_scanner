"""A whole run with test doubles: scan, plan, classify, report, automatic fixes and approvals."""
from __future__ import annotations

import json
from pathlib import Path

from fakes import FakePoster, FakeRegistry, FakeRunner, container, docker_inventory, settings, trivy_report

from security_scanner.approvals import Approvals
from security_scanner.config import Folders
from security_scanner.executor import Executor
from security_scanner.lock import HostLock
from security_scanner.models import ActionStatus, FixKind
from security_scanner.pipeline import Pipeline
from security_scanner.planner import OpencodePlanner
from security_scanner.runner import CommandResult
from security_scanner.store import Store


def agent_reply(argv: list[str], stdin: str | None) -> CommandResult:
    """The fake agent: it includes each candidate and keeps the rule values."""
    assert stdin is not None
    data = json.loads(stdin[stdin.index('{\n "candidates"'):])
    fixes = [{"candidate": c["key"], "include": True, "summary": f"fix {c['kind']}", "effect": "e",
              "manual_steps": []} for c in data["candidates"]]
    event = {"type": "text", "part": {"text": json.dumps({"fixes": fixes})}}
    return CommandResult(tuple(argv), 0, json.dumps(event) + "\n", "")


def make(tmp_path: Path, agent_ok: bool = True) -> tuple[Pipeline, Store, FakePoster, FakeRunner]:
    runner = FakeRunner()
    docker_inventory(runner, [container("ollama", "sha256:1", "ollama/ollama", "ollama", "ollama")],
                     [{"Id": "sha256:1", "RepoDigests": ["ollama/ollama@sha256:" + "1" * 64]}])
    host = trivy_report(("CVE-1", "openssl", "1", "2", "CRITICAL"), ("CVE-2", "linux-image-6.8-generic", "1", "2", "HIGH"),
                        ("CVE-3", "zlib", "1", "", "LOW"))
    image = trivy_report(("CVE-4", "glibc", "1", "2", "HIGH"), package_type="debian")

    def trivy(argv: list[str], stdin: str | None) -> CommandResult:
        if argv[-1].endswith("2" * 64):  # the rebuilt image upstream: it has no finding
            return CommandResult(tuple(argv), 0, json.dumps({"Results": []}), "")
        return CommandResult(tuple(argv), 0, host if "rootfs" in argv else image, "")

    runner.on_call(["docker", "run", "--rm", "--read-only"], trivy)
    if agent_ok:
        runner.on_call(["docker", "exec", "-i", "opencode"], agent_reply)
    else:
        runner.on(["docker", "exec", "-i", "opencode"], "", returncode=1)
    conf = settings(apply=False)
    folders = Folders(tmp_path / "c", tmp_path / "d", tmp_path / "s", tmp_path / "k", "/hc")
    store = Store(folders.data / "state.db")
    poster = FakePoster()
    pipeline = Pipeline(runner, conf, folders, store, poster, OpencodePlanner(runner, conf.opencode),
                        Executor(runner, conf.docker, conf.apply_fixes), HostLock(tmp_path / "host.lock"),
                        FakeRegistry("sha256:" + "2" * 64))
    return pipeline, store, poster, runner


def test_a_run_reports_fixes_automatically_and_asks_for_approvals(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    run_id = pipeline.run()
    summary = json.dumps(poster.messages[0])
    assert f"Security scan {run_id}" in summary and "Dry run" in summary
    # openssl: low impact -> automatic (dry run -> done); kernel: high impact; ollama: medium impact.
    done = store.by_status(ActionStatus.DONE)
    assert [a.packages for a in done] == [("openssl",)]
    awaiting = store.by_status(ActionStatus.AWAITING)
    assert {a.kind for a in awaiting} == {FixKind.APT_UPGRADE, FixKind.PULL_RECREATE}
    assert all(a.token for a in awaiting)
    texts = poster.texts()
    assert "Automatic fixes" in texts and "Approve all" in texts and "dry run" in texts
    assert (tmp_path / "d" / "results" / run_id / "targets.tsv").is_file()


def test_the_summary_counts_the_fixes_by_how_and_risk(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    text = str(poster.messages[0]["text"])
    assert "3 fixes available (dry run)" in text
    assert "| Automatic (runs now) | 1 | 0 | 0 | 1 |" in text  # openssl, critical
    assert "| Approve (service stops briefly) | 0 | 1 | 0 | 1 |" in text  # ollama rebuilt upstream, high
    assert "| Approve (reboot needed afterwards) | 0 | 1 | 0 | 1 |" in text  # kernel, high
    assert "CVE" not in text and "| no fix" not in text and "not planned" not in text
    assert (tmp_path / "d" / "results").is_dir()


def test_without_the_agent_no_fix_runs_automatically(tmp_path: Path) -> None:
    pipeline, store, _, _ = make(tmp_path, agent_ok=False)
    pipeline.run()
    assert store.by_status(ActionStatus.DONE) == []
    assert len(store.by_status(ActionStatus.AWAITING)) == 3


def test_a_second_run_does_not_ask_again_and_an_approval_runs_the_fix(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    first = {a.key for a in store.by_status(ActionStatus.AWAITING)}
    pipeline.run()
    assert {a.key for a in store.by_status(ActionStatus.AWAITING)} == first
    assert "Still waiting for approval: 2" in poster.texts()
    target = store.by_status(ActionStatus.AWAITING)[0]
    approvals = Approvals(store, ("nestor",), lambda: None)
    body = json.dumps({"user_name": "nestor",
                       "context": {"op": "approve", "action_id": target.id, "token": target.token}}).encode()
    assert approvals.handle(body)[0] == 200
    assert pipeline.run_approved() == 1
    done = store.get(target.id)
    assert done is not None and done.status is ActionStatus.DONE and "dry run" in done.result


def test_a_run_deletes_the_reports_of_the_earlier_runs(tmp_path: Path) -> None:
    pipeline, _, _, _ = make(tmp_path)
    first = pipeline.run()
    second = pipeline.run()
    results = tmp_path / "d" / "results"
    assert not (results / first).exists() and (results / second / "targets.tsv").is_file()


def test_a_dry_run_does_not_block_the_fix_in_a_later_run(tmp_path: Path) -> None:
    pipeline, store, _, _ = make(tmp_path)
    pipeline.run()
    pull = [a for a in store.by_status(ActionStatus.AWAITING) if a.kind is FixKind.PULL_RECREATE][0]
    approvals = Approvals(store, ("nestor",), lambda: None)
    body = json.dumps({"user_name": "nestor",
                       "context": {"op": "approve", "action_id": pull.id, "token": pull.token}}).encode()
    approvals.handle(body)
    pipeline.run_approved()
    pipeline.run()
    again = [a for a in store.by_status(ActionStatus.AWAITING) if a.kind is FixKind.PULL_RECREATE]
    assert len(again) == 1 and again[0].id != pull.id

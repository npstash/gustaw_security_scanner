"""A whole run with test doubles: scan, plan, classify, report, automatic fixes and approvals."""
from __future__ import annotations

import json
from pathlib import Path

from fakes import FakeAsker, FakePoster, FakeRegistry, FakeRunner, container, docker_inventory, settings, trivy_report

from security_scanner.approvals import Approvals
from security_scanner.config import Folders
from security_scanner.executor import Executor
from security_scanner.lock import HostLock
from security_scanner.models import ActionStatus, FixKind
from security_scanner.pipeline import Pipeline
from security_scanner.planner import PlanError, Planner
from security_scanner.runner import CommandResult
from security_scanner.store import Store


def agent_reply(text: str) -> str:
    """The fake agent: it includes each candidate and keeps the rule values."""
    data = json.loads(text[text.index('{\n "candidates"'):])
    fixes = [{"candidate": c["key"], "summary": f"fix {c['kind']}", "effect": "e"} for c in data["candidates"]]
    return json.dumps({"fixes": fixes})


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
    asker = FakeAsker(answer=agent_reply) if agent_ok else FakeAsker(*[PlanError("down")] * 10)
    conf = settings(apply=False)
    folders = Folders(tmp_path / "c", tmp_path / "d", tmp_path / "s", tmp_path / "k", "/hc")
    store = Store(folders.data / "state.db")
    poster = FakePoster()
    pipeline = Pipeline(runner, conf, folders, store, poster, Planner(asker),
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
    assert "Automatic (runs now): 🔴 1 critical\n" in text  # openssl
    assert "Approve (service stops briefly): 🟠 1 high\n" in text  # ollama rebuilt upstream
    assert "Approve (reboot needed afterwards): 🟠 1 high\n" in text  # kernel
    assert "Manual" not in text and "|" not in text and "CVE" not in text
    assert (tmp_path / "d" / "results").is_dir()


def test_without_the_agent_no_fix_runs_automatically(tmp_path: Path) -> None:
    pipeline, store, _, _ = make(tmp_path, agent_ok=False)
    pipeline.run()
    assert store.by_status(ActionStatus.DONE) == []
    assert len(store.by_status(ActionStatus.AWAITING)) == 3


def approve(pipeline: Pipeline, store: Store, poster: FakePoster, action_id: str) -> None:
    action = store.get(action_id)
    assert action is not None
    approvals = Approvals(store, ("nestor",), lambda: None, poster, pipeline.posts, lambda work: work())
    body = json.dumps({"user_name": "nestor", "post_id": action.post_id,
                       "context": {"op": "approve", "action_id": action.id, "token": action.token}}).encode()
    assert approvals.handle(body)[0] == 200


def test_a_second_run_replaces_the_requests_and_its_messages(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    first = store.by_status(ActionStatus.AWAITING)
    run_posts = set(poster.channel) - {a.post_id for a in first} - {a.post_id for a in store.by_status(ActionStatus.DONE)}
    assert len(first) == 2 and all(a.post_id in poster.channel for a in first) and len(run_posts) == 3
    pipeline.run()
    second = store.by_status(ActionStatus.AWAITING)
    assert {a.key for a in second} == {a.key for a in first} and not {a.id for a in second} & {a.id for a in first}
    assert not any(a.post_id in poster.channel for a in first)  # asked again: the old request is gone
    assert not run_posts & set(poster.channel)                   # the summary and the lists of the first run
    assert all(a.post_id in poster.channel for a in second)
    assert len(store.by_status(ActionStatus.SUPERSEDED)) == 2


def test_a_request_that_is_not_asked_again_says_superseded(tmp_path: Path) -> None:
    pipeline, store, poster, runner = make(tmp_path)
    pipeline.run()
    kernel = [a for a in store.by_status(ActionStatus.AWAITING) if a.kind is FixKind.APT_UPGRADE][0]
    host = trivy_report(("CVE-1", "openssl", "1", "2", "CRITICAL"))
    runner.rules.insert(0, (["docker", "run", "--rm", "--read-only"],
                   lambda argv, stdin: CommandResult(tuple(argv), 0, host if "rootfs" in argv else
                                                     json.dumps({"Results": []}), "")))
    pipeline.run()
    text = poster.text_of(kernel.post_id)
    assert text.startswith('{"text": "Superseded at ') and "attachments\": []" in text
    gone = store.get(kernel.id)
    assert gone is not None and gone.status is ActionStatus.SUPERSEDED
    assert approve_refused(pipeline, store, poster, kernel.id)


def approve_refused(pipeline: Pipeline, store: Store, poster: FakePoster, action_id: str) -> bool:
    approve(pipeline, store, poster, action_id)
    action = store.get(action_id)
    return action is not None and action.status is ActionStatus.SUPERSEDED


def test_an_approved_fix_goes_through_one_post(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    target = store.by_status(ActionStatus.AWAITING)[0]
    approve(pipeline, store, poster, target.id)
    assert "Queued at " in poster.text_of(target.post_id)
    before = len(poster.messages)
    assert pipeline.run_approved() == 1
    assert len(poster.messages) == before                      # no new post: Started, then the result
    updates = [p for op, p in poster.log[-2:] if op == "update"]
    assert updates == [target.post_id, target.post_id]
    text = poster.text_of(target.post_id)
    assert text.startswith('{"text": "Done at ') and "approved by @nestor at " in text and "dry run" in text
    done = store.get(target.id)
    assert done is not None and done.status is ActionStatus.DONE and done.post_id == target.post_id


def test_an_automatic_fix_posts_its_start_and_then_its_result(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    done = store.by_status(ActionStatus.DONE)[0]
    assert ("post", done.post_id) in poster.log and ("update", done.post_id) in poster.log
    text = poster.text_of(done.post_id)
    assert text.startswith('{"text": "Done at ') and "approved by" not in text


def test_a_fix_that_a_restart_interrupted_says_failed(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    target = store.by_status(ActionStatus.AWAITING)[0]
    store.transition(target.id, (ActionStatus.AWAITING,), ActionStatus.RUNNING)
    pipeline.recover()
    assert poster.text_of(target.post_id).startswith('{"text": "Failed at ')
def test_a_run_deletes_the_reports_of_the_earlier_runs(tmp_path: Path) -> None:
    pipeline, _, _, _ = make(tmp_path)
    first = pipeline.run()
    second = pipeline.run()
    results = tmp_path / "d" / "results"
    assert not (results / first).exists() and (results / second / "targets.tsv").is_file()


def test_a_dry_run_does_not_block_the_fix_in_a_later_run(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    pull = [a for a in store.by_status(ActionStatus.AWAITING) if a.kind is FixKind.PULL_RECREATE][0]
    approve(pipeline, store, poster, pull.id)
    pipeline.run_approved()
    pipeline.run()
    again = [a for a in store.by_status(ActionStatus.AWAITING) if a.kind is FixKind.PULL_RECREATE]
    assert len(again) == 1 and again[0].id != pull.id

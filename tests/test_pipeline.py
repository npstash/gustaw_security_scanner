"""A whole run with test doubles: scan, plan, classify, report, automatic fixes and approvals."""
from __future__ import annotations

import json
from pathlib import Path

from fakes import FakeAsker, FakePoster, FakeRegistry, FakeRunner, container, docker_inventory, settings, trivy_report

from security_scanner.approvals import Approvals
from security_scanner.config import Folders
from security_scanner.executor import Executor
from security_scanner.lock import HostLock
from security_scanner.mattermost import scan_label
from security_scanner.models import ActionStatus, FixAction, FixKind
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


def roots(store: Store, status: ActionStatus) -> list[FixAction]:
    return store.by_status(status)


def test_a_run_posts_the_summary_and_one_post_for_each_fix(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    run_id = pipeline.run()
    summary = str(poster.messages[0]["text"])
    assert f"Security scan {scan_label(run_id)} — 3 fixes available (dry run)" in summary and "Dry run" in summary
    # openssl: low impact -> automatic (dry run -> done); kernel: high impact; ollama: medium impact.
    done = store.by_status(ActionStatus.DONE)
    assert [a.packages for a in done] == [("openssl",)]
    awaiting = store.by_status(ActionStatus.AWAITING)
    assert {a.kind for a in awaiting} == {FixKind.APT_UPGRADE, FixKind.PULL_RECREATE}
    assert all(a.token and a.post_id in poster.channel for a in awaiting)
    assert len(poster.messages) == 4                       # the summary and three fixes; no lists, no Approve all
    title = json.loads(poster.text_of(awaiting[0].post_id))["attachments"][0]["title"]
    assert title.startswith(awaiting[0].target_name + " — ")
    assert {a.target_name for a in awaiting} == {"host", "ollama"}
    assert (tmp_path / "d" / "results" / run_id / "targets.tsv").is_file()


def test_the_summary_has_only_counts(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    text = str(poster.messages[0]["text"])
    assert "Automatic (runs now): 🔴 1 critical\n" in text  # openssl
    assert "Approve (service restart): 🟠 1 high\n" in text  # ollama rebuilt upstream
    assert "Approve (reboot needed): 🟠 1 high\n" in text  # kernel
    assert "Manual" not in text and "|" not in text and "CVE" not in text and "Agent" not in text
    assert "@all" not in text                              # the new critical fix is automatic


def test_an_automatic_fix_has_its_states_as_replies(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    done = store.by_status(ActionStatus.DONE)[0]
    states = [r.split(" at ")[0] for r in poster.replies[done.post_id]]
    assert states == ["Approved automatically", "Queued", "Started", "Done"]
    assert "dry run" in poster.replies[done.post_id][-1] and "```" in poster.replies[done.post_id][-1]
    assert "Done at " in poster.text_of(done.post_id) and '"actions"' not in poster.text_of(done.post_id)


def test_an_approved_fix_has_its_states_as_replies(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    target = store.by_status(ActionStatus.AWAITING)[0]
    approve(pipeline, store, poster, target.id)
    before = len(poster.messages)
    assert pipeline.run_approved() == 1
    assert len(poster.messages) == before                  # no new root post
    states = [r.split(" at ")[0] for r in poster.replies[target.post_id]]
    assert states == ["Approved", "Queued", "Started", "Done"]
    assert "Done at " in poster.text_of(target.post_id)


def test_a_second_run_keeps_the_waiting_requests(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    first = store.by_status(ActionStatus.AWAITING)
    posts = len(poster.messages)
    pipeline.run()
    assert [a.id for a in store.by_status(ActionStatus.AWAITING)] == [a.id for a in first]
    assert len(poster.messages) == posts + 2               # the summary and the automatic fix; no new request
    text = str(poster.messages[posts]["text"])
    assert "Approve (service restart): 🟠 1 high" in text and "New since the last scan: 0" in text
    assert all('"actions"' in poster.text_of(a.post_id) and a.post_id not in poster.replies for a in first)


def test_a_request_with_another_fix_of_the_same_kind_says_superseded(tmp_path: Path) -> None:
    pipeline, store, poster, runner = make(tmp_path)
    pipeline.run()
    kernel = [a for a in store.by_status(ActionStatus.AWAITING) if a.kind is FixKind.APT_UPGRADE][0]
    host = trivy_report(("CVE-1", "openssl", "1", "2", "CRITICAL"))
    runner.rules.insert(0, (["docker", "run", "--rm", "--read-only"],
                   lambda argv, stdin: CommandResult(tuple(argv), 0, host if "rootfs" in argv else
                                                     json.dumps({"Results": []}), "")))
    pipeline.run()                                         # openssl is another apt fix of the host
    root = json.loads(poster.text_of(kernel.post_id))["attachments"][0]
    assert root["title"] == f"host — {kernel.summary}" and root["text"].startswith("Superseded at ")
    assert "actions" not in root and kernel.post_id not in poster.replies
    gone = store.get(kernel.id)
    assert gone is not None and gone.status is ActionStatus.SUPERSEDED
    approve(pipeline, store, poster, kernel.id)            # refused: not changed
    assert kernel.post_id not in poster.replies


def no_findings(runner: FakeRunner) -> None:
    empty = json.dumps({"Results": []})
    runner.rules.insert(0, (["docker", "run", "--rm", "--read-only"],
                            lambda argv, stdin: CommandResult(tuple(argv), 0, empty, "")))


def test_a_request_whose_problem_is_gone_says_resolved(tmp_path: Path) -> None:
    pipeline, store, poster, runner = make(tmp_path)
    pipeline.run()
    first = store.by_status(ActionStatus.AWAITING)
    no_findings(runner)
    pipeline.run()
    for old in first:
        root = json.loads(poster.text_of(old.post_id))["attachments"][0]
        assert root["title"].startswith("✅ ") and "Resolved at " in root["text"] and "actions" not in root
        assert poster.replies[old.post_id][-1].endswith("(not found by the scan).")
        gone = store.get(old.id)
        assert gone is not None and gone.status is ActionStatus.RESOLVED


def click(store: Store, poster: FakePoster, pipeline: Pipeline, op: str, action_id: str) -> None:
    action = store.get(action_id)
    assert action is not None
    approvals = Approvals(store, ("nestor",), lambda: None, poster, pipeline.posts, "http://cb", lambda work: work())
    body = json.dumps({"user_name": "nestor",
                       "context": {"op": op, "action_id": action.id, "token": action.token}}).encode()
    assert approvals.handle(body)[0] == 200


def test_an_ignored_fix_is_not_posted_again_until_unignored(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    kernel = [a for a in store.by_status(ActionStatus.AWAITING) if a.kind is FixKind.APT_UPGRADE][0]
    click(store, poster, pipeline, "ignore", kernel.id)
    root = json.loads(poster.text_of(kernel.post_id))["attachments"][0]
    assert root["title"].startswith("✅ ") and [b["name"] for b in root["actions"]] == ["Unignore"]
    assert poster.replies[kernel.post_id][-1].startswith("Marked to ignore at ")
    posts = len(poster.messages)
    pipeline.run()
    assert len(poster.messages) == posts + 2               # the summary and the automatic fix; not the kernel
    assert "Ignored: 1" in str(poster.messages[posts]["text"])
    click(store, poster, pipeline, "unignore", kernel.id)
    assert poster.replies[kernel.post_id][-1].startswith("Unignored at ")
    assert not json.loads(poster.text_of(kernel.post_id))["attachments"][0]["title"].startswith("✅ ")
    pipeline.run()
    again = [a for a in store.by_status(ActionStatus.AWAITING) if a.key == kernel.key]
    assert len(again) == 1 and again[0].id != kernel.id and again[0].post_id != kernel.post_id


def test_a_new_critical_fix_that_needs_a_person_mentions(tmp_path: Path) -> None:
    pipeline, store, poster, runner = make(tmp_path)
    host = trivy_report(("CVE-9", "linux-image-6.8-generic", "1", "2", "CRITICAL"))
    runner.rules.insert(0, (["docker", "run", "--rm", "--read-only"],
                   lambda argv, stdin: CommandResult(tuple(argv), 0, host if "rootfs" in argv else
                                                     json.dumps({"Results": []}), "")))
    pipeline.run()
    assert str(poster.messages[0]["text"]).endswith("@all: a new critical fix needs you.")
    posts = len(poster.messages)
    pipeline.run()                                         # not new any more: the request still waits
    assert len(poster.messages) == posts + 1 and "@all" not in str(poster.messages[-1]["text"])


def test_a_fix_that_a_restart_interrupted_says_failed(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    target = store.by_status(ActionStatus.AWAITING)[0]
    store.transition(target.id, (ActionStatus.AWAITING,), ActionStatus.RUNNING)
    pipeline.recover()
    assert poster.replies[target.post_id][-1].startswith("Failed at ")
    assert "Failed at " in poster.text_of(target.post_id)


def approve(pipeline: Pipeline, store: Store, poster: FakePoster, action_id: str) -> None:
    action = store.get(action_id)
    assert action is not None
    approvals = Approvals(store, ("nestor",), lambda: None, poster, pipeline.posts, "http://cb", lambda work: work())
    body = json.dumps({"user_name": "nestor",
                       "context": {"op": "approve", "action_id": action.id, "token": action.token}}).encode()
    assert approvals.handle(body)[0] == 200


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

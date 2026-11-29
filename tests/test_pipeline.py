"""A whole run with test doubles: scan, plan, classify, report, automatic fixes and approvals."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

from fakes import FakeAsker, FakeHost, FakePoster, FakeRegistry, settings, trivy_report

from gustaw_security_scanner.approvals import Approvals
from gustaw_security_scanner.config import Folders, LimitSettings
from gustaw_security_scanner.host import ContainerRun
from gustaw_security_scanner.executor import Executor
from gustaw_security_scanner.lock import HostLock
from gustaw_security_scanner.mattermost import scan_label
from gustaw_security_scanner.models import ActionStatus, FixAction, FixKind, Impact, Risk
from gustaw_security_scanner.pipeline import Pipeline
from gustaw_security_scanner.planner import PlanError, Planner
from gustaw_security_scanner.runner import CommandResult
from gustaw_security_scanner.store import Store


def agent_reply(text: str) -> str:
    """The fake agent: it includes each candidate and keeps the rule values."""
    data = json.loads(text[text.index('{\n "candidates"'):])
    fixes = [{"candidate": c["key"], "summary": f"fix {c['kind']}", "effect": "e"} for c in data["candidates"]]
    return json.dumps({"fixes": fixes})


def make(tmp_path: Path, agent_ok: bool = True, dry: bool = True, poster: FakePoster | None = None,
         running_kernel: str = "") -> tuple[Pipeline, Store, FakePoster, FakeHost]:
    """A pipeline with test doubles. A second pipeline with the same tmp_path and poster shares the state."""
    access = FakeHost()
    access.add("ollama", "sha256:1", "ollama/ollama", "ollama", "ollama", digests=("ollama/ollama@sha256:" + "1" * 64,))
    host = trivy_report(("CVE-1", "openssl", "1", "2", "CRITICAL"), ("CVE-2", "linux-image-6.8-generic", "1", "2", "HIGH"),
                        ("CVE-3", "zlib", "1", "", "LOW"))
    image = trivy_report(("CVE-4", "glibc", "1", "2", "HIGH"), package_type="debian")

    def trivy(run: ContainerRun) -> CommandResult:
        if run.args[-1].endswith("2" * 64):  # the rebuilt image upstream: it has no finding
            return result(json.dumps({"Results": []}))
        return result(host if "rootfs" in run.args else image)

    access.scan = trivy
    asker = FakeAsker(answer=agent_reply) if agent_ok else FakeAsker(*[PlanError("down")] * 10)
    conf = settings(dry=dry)
    folders = Folders(tmp_path / "c", tmp_path / "d", tmp_path / "s", tmp_path / "k", "/hc-trivy")
    store = Store(folders.data / "state.db")
    poster = poster or FakePoster()
    pipeline = Pipeline(access, conf, folders, store, poster, Planner(asker), Executor(access),
                        HostLock(tmp_path / "host.lock"), FakeRegistry("sha256:" + "2" * 64),
                        lambda: running_kernel)
    return pipeline, store, poster, access


def result(stdout: str) -> CommandResult:
    return CommandResult(("hostops", "run-container", "trivy"), 0, stdout, "")


def scan_host(access: FakeHost, report: str) -> None:
    """Trivy gives the report for the host and no finding for each image."""
    access.scan = lambda run: result(report if "rootfs" in run.args else json.dumps({"Results": []}))


def text(poster: FakePoster, post_id: str) -> str:
    return str(poster.attachment(post_id)["text"])


def title(poster: FakePoster, post_id: str) -> str:
    return str(poster.attachment(post_id)["title"])


def kinds(replies: list[str]) -> list[str]:
    """The kind of each reply: description, commands or output."""
    return ["description" if r.startswith("risk: ") else r.split(":")[0].lower() for r in replies]


def test_a_run_posts_the_summary_and_one_post_for_each_fix(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    run_id = pipeline.run()
    summary = str(poster.messages[0]["text"])
    assert f"Security scan {scan_label(run_id)} — 3 fixes available (dry run)" in summary and "Dry run" in summary
    # openssl: low impact -> automatic (a dry fix -> done); kernel: high impact; ollama: medium impact.
    done = store.by_status(ActionStatus.DONE)
    assert [a.packages for a in done] == [("openssl",)]
    awaiting = store.by_status(ActionStatus.AWAITING)
    assert {a.kind for a in awaiting} == {FixKind.APT_UPGRADE, FixKind.PULL_RECREATE}
    assert all(a.dry and a.token and a.post_id in poster.channel for a in awaiting)
    assert len(poster.messages) == 4                       # the summary and three fixes
    assert title(poster, awaiting[0].post_id) == f"[dry run] {awaiting[0].target_name} — {awaiting[0].summary}"
    assert text(poster, awaiting[0].post_id).startswith("risk: ")  # the first state: no status line
    assert {a.target_name for a in awaiting} == {"host", "ollama"}
    assert (tmp_path / "d" / "results" / run_id / "targets.tsv").is_file()


def test_the_summary_has_only_counts(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    summary = str(poster.messages[0]["text"])
    assert "Automatic (runs now): 🔴 1 critical\n" in summary  # openssl
    assert "Approve (service restart): 🟠 1 high\n" in summary  # ollama rebuilt upstream
    assert "Approve (reboot needed): 🟠 1 high\n" in summary  # kernel
    assert "Manual" not in summary and "|" not in summary and "CVE" not in summary and "Agent" not in summary
    assert "@all" not in summary                           # the new critical fix is automatic


def test_an_automatic_dry_fix_has_the_description_commands_and_output_as_replies(tmp_path: Path) -> None:
    pipeline, store, poster, access = make(tmp_path)
    pipeline.run()
    done = store.by_status(ActionStatus.DONE)[0]
    replies = poster.replies[done.post_id]
    assert kinds(replies) == ["description", "commands", "output"]
    assert "apt-get install" in replies[1] and "```" in replies[1]
    assert replies[2] == "Output:\n```\nnone - dry run\n```"
    assert access.jobs == []                               # no command ran
    assert title(poster, done.post_id).startswith("✅ [dry run] host — ")
    approved, ended = text(poster, done.post_id).split("\n")
    assert approved.startswith("**Approved automatically at ") and approved.endswith(" (dry run).**")
    assert ended.startswith("**Done at ") and ended.endswith(" (dry run).**")
    assert "actions" not in poster.attachment(done.post_id)


def test_an_approved_fix_has_the_description_commands_and_output_as_replies(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    target = store.by_status(ActionStatus.AWAITING)[0]
    click(store, poster, pipeline, "approve", target.id)
    assert text(poster, target.post_id).split("\n")[1].startswith("**Queued at ")
    before = len(poster.messages)
    assert pipeline.run_approved() == 1
    assert len(poster.messages) == before                  # no new root post
    assert kinds(poster.replies[target.post_id]) == ["description", "commands", "output"]
    approved, ended = text(poster, target.post_id).split("\n")
    assert approved.startswith("**Approved at ") and ended.startswith("**Done at ")
    assert title(poster, target.post_id).startswith("✅ ")


def test_a_second_run_keeps_the_waiting_requests(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    first = store.by_status(ActionStatus.AWAITING)
    posts = len(poster.messages)
    pipeline.run()
    assert [a.id for a in store.by_status(ActionStatus.AWAITING)] == [a.id for a in first]
    assert len(poster.messages) == posts + 2               # the summary and the automatic fix; no new request
    summary = str(poster.messages[posts]["text"])
    assert "Approve (service restart): 🟠 1 high" in summary and "New since the last scan: 0" in summary
    assert all("actions" in poster.attachment(a.post_id) and a.post_id not in poster.replies for a in first)


def test_a_request_with_another_fix_of_the_same_kind_says_superseded(tmp_path: Path) -> None:
    pipeline, store, poster, access = make(tmp_path)
    pipeline.run()
    kernel = [a for a in store.by_status(ActionStatus.AWAITING) if a.kind is FixKind.APT_UPGRADE][0]
    scan_host(access, trivy_report(("CVE-1", "openssl", "1", "2", "CRITICAL")))
    pipeline.run()                                         # openssl is another apt fix of the host
    assert title(poster, kernel.post_id) == f"[dry run] host — {kernel.summary}"
    assert text(poster, kernel.post_id).startswith("**Superseded at ") and "info:" not in text(poster, kernel.post_id)
    assert "actions" not in poster.attachment(kernel.post_id)
    assert kinds(poster.replies[kernel.post_id]) == ["description"]
    gone = store.get(kernel.id)
    assert gone is not None and gone.status is ActionStatus.SUPERSEDED
    click(store, poster, pipeline, "approve", kernel.id)   # refused: not changed
    assert kinds(poster.replies[kernel.post_id]) == ["description"]


def no_findings(access: FakeHost) -> None:
    access.scan = lambda run: result(json.dumps({"Results": []}))


def test_a_request_whose_problem_is_gone_says_resolved(tmp_path: Path) -> None:
    pipeline, store, poster, access = make(tmp_path)
    pipeline.run()
    first = store.by_status(ActionStatus.AWAITING)
    no_findings(access)
    pipeline.run()
    for old in first:
        assert title(poster, old.post_id).startswith("✅ ") and "actions" not in poster.attachment(old.post_id)
        assert text(poster, old.post_id).startswith("**Resolved at ")
        assert text(poster, old.post_id).endswith("(not found by the scan) (dry run).**")
        assert kinds(poster.replies[old.post_id]) == ["description"]
        gone = store.get(old.id)
        assert gone is not None and gone.status is ActionStatus.RESOLVED


def click(store: Store, poster: FakePoster, pipeline: Pipeline, op: str, action_id: str) -> None:
    action = store.get(action_id)
    assert action is not None
    approvals = Approvals(store, ("nestor",), lambda: None, pipeline.fix_posts, pipeline.posts, lambda work: work())
    body = json.dumps({"user_name": "nestor",
                       "context": {"op": op, "action_id": action.id, "token": action.token}}).encode()
    assert approvals.handle(body)[0] == 200


def test_unignore_puts_the_fix_back_into_its_first_state(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    kernel = [a for a in store.by_status(ActionStatus.AWAITING) if a.kind is FixKind.APT_UPGRADE][0]
    first = poster.channel[kernel.post_id]
    click(store, poster, pipeline, "ignore", kernel.id)
    root = poster.attachment(kernel.post_id)
    buttons = root["actions"]
    assert isinstance(buttons, list) and [b["name"] for b in buttons] == ["Unignore"]
    assert str(root["title"]).startswith("✅ ")
    assert text(poster, kernel.post_id).startswith("**Marked to ignore at ")
    assert kinds(poster.replies[kernel.post_id]) == ["description"]
    posts = len(poster.messages)
    pipeline.run()
    assert len(poster.messages) == posts + 2               # the summary and the automatic fix; not the kernel
    assert "Ignored: 1" in str(poster.messages[posts]["text"])
    click(store, poster, pipeline, "unignore", kernel.id)
    assert poster.channel[kernel.post_id] == first         # the root post of the first state
    assert kernel.post_id not in poster.replies            # the description reply is deleted
    back = store.get(kernel.id)
    assert back is not None and back.status is ActionStatus.AWAITING and not back.status_line
    posts = len(poster.messages)
    pipeline.run()                                         # the fix waits again: no new post
    assert len(poster.messages) == posts + 2
    assert [a.id for a in store.by_status(ActionStatus.AWAITING) if a.key == kernel.key] == [kernel.id]


def test_a_new_critical_fix_that_needs_a_person_mentions(tmp_path: Path) -> None:
    pipeline, store, poster, access = make(tmp_path)
    scan_host(access, trivy_report(("CVE-9", "linux-image-6.8-generic", "1", "2", "CRITICAL")))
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
    assert kinds(poster.replies[target.post_id]) == ["description", "output"]
    assert "interrupted by a restart" in poster.replies[target.post_id][-1]
    assert text(poster, target.post_id).startswith("**Failed at ")
    assert title(poster, target.post_id).startswith("❗ [dry run] ")


def test_a_run_deletes_the_reports_of_the_earlier_runs(tmp_path: Path) -> None:
    pipeline, _, _, _ = make(tmp_path)
    first = pipeline.run()
    second = pipeline.run()
    results = tmp_path / "d" / "results"
    assert not (results / first).exists() and (results / second / "targets.tsv").is_file()


def test_a_normal_run_deletes_the_dry_fixes_and_ignores_them(tmp_path: Path) -> None:
    dry, store, poster, _ = make(tmp_path)
    dry.run()
    dry_posts = set(poster.channel)                        # the dry summary and the three dry fixes
    normal, _, _, access = make(tmp_path, dry=False, poster=poster)
    normal.run()
    assert dry_posts <= set(poster.deleted) and not dry_posts & set(poster.channel)
    assert store.dry_posts() == [] and not store.by_status(*ActionStatus, dry=True)
    summary = str(poster.messages[4]["text"])
    assert "(dry run)" not in summary and "New since the last scan: 3" in summary
    done = store.by_status(ActionStatus.DONE)
    assert [a.dry for a in done] == [False] and access.jobs == [("upgrade-packages", "openssl")]
    assert poster.replies[done[0].post_id][-1].startswith("Output:\n```\nok: ")
    assert not title(poster, done[0].post_id).count("[dry run]")


def test_a_dry_run_does_not_touch_the_normal_fixes(tmp_path: Path) -> None:
    normal, store, poster, _ = make(tmp_path, dry=False)
    normal.run()
    waiting = store.by_status(ActionStatus.AWAITING, dry=False)
    before = {a.post_id: poster.channel[a.post_id] for a in waiting}
    dry, _, _, dry_access = make(tmp_path, poster=poster)
    no_findings(dry_access)                               # a dry run would resolve them, if it saw them
    dry.run()
    assert {a.post_id: poster.channel[a.post_id] for a in waiting} == before
    assert [a.id for a in store.by_status(ActionStatus.AWAITING, dry=False)] == [a.id for a in waiting]
    pull = [a for a in waiting if a.kind is FixKind.PULL_RECREATE][0]
    click(store, poster, dry, "approve", pull.id)          # a normal fix runs its commands, also from a dry service
    dry.run_approved()
    assert dry_access.jobs == [("update-compose-services", "ollama", "ollama")]
    ended = store.get(pull.id)
    assert ended is not None and ended.status is ActionStatus.DONE and not ended.dry


def test_the_summary_lists_the_waiting_fixes_with_a_link_to_each_post(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline.run()
    summary = str(poster.channel["p1"]["text"])            # the summary is edited after the fix posts
    for fix in store.by_status(ActionStatus.AWAITING):
        title = f"\\[dry run\\] {fix.target_name} — {fix.summary}"
        assert f"- {'🟠'} high [{title}](https://mm.example/home-ops/pl/{fix.post_id})" in summary
    lines = summary.split("\n")
    reboot = next(i for i, x in enumerate(lines) if x.startswith("Approve (reboot needed)"))
    assert lines[reboot + 1].startswith("- 🟠 high [")
    assert "Automatic (runs now): 🔴 1 critical\n" in summary and "openssl" not in summary  # no list of automatic fixes


def test_the_limit_keeps_the_most_severe_new_fixes(tmp_path: Path) -> None:
    pipeline, store, poster, _ = make(tmp_path)
    pipeline._settings = replace(pipeline._settings, limits=LimitSettings(approve=1, manual=1))
    pipeline.run()
    waiting = store.by_status(ActionStatus.AWAITING)
    assert [a.kind for a in waiting] == [FixKind.APT_UPGRADE]  # the kernel fix (impact high) before ollama
    summary = str(poster.messages[0]["text"])
    assert "Not posted (limit approve 1): 1 approve. A later scan posts them." in summary
    click(store, poster, pipeline, "ignore", waiting[0].id)
    pipeline.run()                                         # room again: the scan posts the other fix
    assert [a.kind for a in store.by_status(ActionStatus.AWAITING)] == [FixKind.PULL_RECREATE]


def test_the_old_kernels_are_removed_automatically_without_a_reboot(tmp_path: Path) -> None:
    pipeline, store, poster, access = make(tmp_path, dry=False, running_kernel="7.0.0-44-generic")
    scan_host(access, trivy_report(
        ("CVE-7", "linux-headers-7.0.0-43-generic", "7.0.0-43.43", "7.0.0-44.44", "HIGH"),
        ("CVE-7", "linux-modules-7.0.0-43-generic", "7.0.0-43.43", "7.0.0-44.44", "HIGH")))
    pipeline.run()
    [fix] = store.by_status(ActionStatus.DONE)
    assert fix.kind is FixKind.REMOVE_OLD_KERNELS and fix.summary.startswith("fix remove_old_kernels")
    assert len(fix.finding_keys) == 2 and not store.by_status(ActionStatus.AWAITING)
    assert access.jobs == [("autoremove-packages",)]
    assert "Automatic (runs now): 🟠 1 high" in str(poster.messages[0]["text"])


def test_a_run_replaces_the_summary_of_the_earlier_run_of_the_same_type(tmp_path: Path) -> None:
    dry, store, poster, _ = make(tmp_path)
    dry.run()
    dry.run()
    summaries = [p for p, m in poster.channel.items() if str(m.get("text", "")).startswith("#### Security scan")]
    assert len(summaries) == 1 and summaries != ["p1"] and "p1" in poster.deleted  # the first dry summary is gone
    normal, _, _, _ = make(tmp_path, dry=False, poster=poster)
    normal.run()
    first = [p for p, m in poster.channel.items() if str(m.get("text", "")).startswith("#### Security scan")]
    normal.run()
    last = [p for p, m in poster.channel.items() if str(m.get("text", "")).startswith("#### Security scan")]
    assert len(first) == 1 and len(last) == 1 and first != last and first[0] in poster.deleted


def test_the_grouped_library_fixes_supersede_an_old_mixed_fix(tmp_path: Path) -> None:
    pipeline, store, poster, access = make(tmp_path)
    access.add("gustaw_security_scanner", "sha256:5", "gustaw_security_scanner:latest", "gustaw_security_scanner", "gustaw_security_scanner")
    vuln = {"VulnerabilityID": "CVE-5", "PkgName": "requests", "InstalledVersion": "1", "FixedVersion": "2",
            "Severity": "HIGH"}
    local = json.dumps({"Results": [
        {"Target": "Python", "Type": "python-pkg", "Vulnerabilities": [vuln]},
        {"Target": "usr/local/bin/tool", "Type": "gobinary",
         "Vulnerabilities": [{**vuln, "VulnerabilityID": "CVE-6", "PkgName": "golang.org/x/net"}]}]})
    access.scan = lambda run: result(local if "--input" in run.args else json.dumps({"Results": []}))
    target = "image-gustaw_security_scanner-latest"
    old = FixAction(id="old", run_id="r0", key=f"manual:{target}:libraries:000000000000", kind=FixKind.MANUAL,
                    target_ids=(target,), packages=(), risk=Risk.HIGH, impact=Impact.HIGH, summary="mixed",
                    effect="e", manual_steps=(), finding_keys=(), status=ActionStatus.MANUAL,
                    post_id=poster.post({"text": "old"}), dry=True, token="t")
    store.add_action(old)
    pipeline.run()
    gone = store.get("old")
    assert gone is not None and gone.status is ActionStatus.SUPERSEDED
    manual = store.by_status(ActionStatus.MANUAL)
    assert sorted(a.key.split(":")[2] for a in manual) == ["libraries", "libraries-go"]
    go = next(a for a in manual if ":libraries-go:" in a.key)
    assert "`/usr/local/bin/tool`" in go.manual_steps[0]


def test_a_fix_of_a_gone_target_resolves_and_a_fix_of_an_unscanned_target_stays(tmp_path: Path) -> None:
    pipeline, store, poster, access = make(tmp_path)
    pipeline.run()
    first = store.by_status(ActionStatus.AWAITING)
    targets = {t for a in first for t in a.target_ids}
    assert first and targets
    pipeline._close("later", set(), targets, set(), True)     # the targets could not be scanned: the fixes stay
    pipeline._close("later", set(), None, set(), True)        # the inventory failed: the fixes stay
    assert all(store.get(a.id).status is ActionStatus.AWAITING for a in first)  # type: ignore[union-attr]
    pipeline._close("later", set(), set(), set(), True)       # the target is gone, e.g. an image of an old tag
    for old in first:
        gone = store.get(old.id)
        assert gone is not None and gone.status is ActionStatus.RESOLVED
        assert text(poster, old.post_id).startswith("**Resolved at ")

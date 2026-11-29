"""One run: scan, collect, plan, classify, report, run the automatic fixes, ask for the approvals."""
from __future__ import annotations

import logging
import os
import platform
import secrets
import shutil
import threading
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from .candidates import build, covers
from .config import Folders, Settings
from .executor import Executor, FixError
from .fixposts import FixPosts
from .host import HostAccess
from .inventory import InventoryError, collect
from .lock import HostLock
from .exposure import annotate
from .mattermost import Poster, Summary, by_severity, commands_reply, output_reply, stamp, summary_message
from .models import (ActionStatus, Candidate, Finding, FixAction, FixKind, Impact, Risk, ScanMethod, Target,
                     TargetKind)
from .planner import Plan, PlannedFix, Planner
from .registry import Registry
from .store import Store
from .trivy import TrivyScanner
from .upstream import BaseImageCheck, BaseImageChecker, ImageUpdate, UpstreamChecker

log = logging.getLogger(__name__)
QUEUED = (ActionStatus.APPROVED, ActionStatus.RUNNING)  # a new run does not touch these
# A done fix of these kinds is not proposed again with the same key.
REPEAT_AFTER_DONE = (FixKind.PULL_RECREATE, FixKind.REMOVE_OLD_KERNELS)


class Pipeline:
    def __init__(self, host: HostAccess, settings: Settings, folders: Folders, store: Store, poster: Poster,
                 planner: Planner, executor: Executor, lock: HostLock, registry: Registry,
                 running_kernel: Callable[[], str] = platform.release) -> None:
        """``running_kernel`` gives the release of the host kernel: a container shares the kernel of the host."""
        self._running_kernel = running_kernel
        self._host = host
        self._settings = settings
        self._folders = folders
        self._store = store
        self.fix_posts = FixPosts(store, poster, settings.mattermost.callback_url)
        self._planner = planner
        self._executor = executor
        self._lock = lock
        self._registry = registry
        self.posts = threading.Lock()  # the Approvals hold it until the post of a fix says Queued

    def _clear_dry(self) -> None:
        """Before a normal run: delete the dry fixes, their posts and the dry runs."""
        posts = self._store.dry_posts()
        for post_id in posts:
            self.fix_posts.delete(post_id)
        self._store.delete_dry()
        if posts:
            log.info("deleted %d posts of dry runs", len(posts))

    def run(self) -> str:
        """One scan: collect, select, plan, count, close, report, and run the automatic fixes.

        A dry run makes dry fixes; a normal run first deletes the dry fixes.
        """
        dry = self._settings.dry_run
        run_id = f"{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4]}"
        with self._lock:
            if not dry:
                self._clear_dry()
            previous = self._store.last_run_start(run_id, dry)
            self._store.start_run(run_id, dry)
            log.info("run %s starts%s", run_id, " (dry run)" if dry else "")
            scan = self._collect(run_id)
        candidates = build(scan.targets, scan.findings, self._settings, scan.updates, self._running_kernel(),
                           scan.bases)
        summary = Summary(run_id=run_id, dry_run=dry, scanned=len(scan.scanned),
                          failed=[f.split(":", 1)[0] for f in scan.failed])
        summary.waiting_upstream = sum(1 for c in candidates if c.kind is FixKind.WAITING)
        fixes = [c for c in candidates if c.kind is not FixKind.WAITING]
        fresh, still_open = self._select(fixes, dry, summary)
        actions = self._limit(self._plan(run_id, fresh, scan, dry), still_open, summary)
        self._count(summary, run_id, actions, still_open, previous)
        found = {(c.kind, t) for c in fixes for t in c.target_ids}
        # Without the inventory (None), the run does not know which targets are gone.
        unscanned: set[str] | None = (None if any(f.startswith("inventory:") for f in scan.failed)
                                      else {t.id for t in scan.targets} - set(scan.scanned))
        self._close(run_id, {a.key for a in still_open}, unscanned, found, dry)
        self._report(run_id, summary, actions)
        for action in actions:
            if action.status is ActionStatus.AUTO:
                self._run_fix(action, (ActionStatus.AUTO,))
        status = "failed" if scan.failed else "done"
        self._store.finish_run(run_id, status, f"{len(scan.findings)} findings, {len(actions)} actions")
        log.info("run %s %s: %d findings, %d actions", run_id, status, len(scan.findings), len(actions))
        return run_id

    def _collect(self, run_id: str) -> Scan:
        """Scan the targets, add their exposure, and check the registries."""
        targets, findings, failed, scanned = self._scan(run_id)
        targets = annotate(targets, self._host, self._settings.exposure)
        return Scan(targets, findings, failed, scanned, self._upstream(targets, findings),
                    self._base_images(targets, findings))

    def _select(self, candidates: list[Candidate], dry: bool,
                summary: Summary) -> tuple[list[Candidate], list[FixAction]]:
        """The new candidates to plan, and the open fixes of earlier runs that this run finds again.

        An ignored fix, an approved or running fix, and a done fix of a kind that is not repeated get nothing.
        An open fix keeps its post.
        """
        fresh: list[Candidate] = []
        still_open: list[FixAction] = []
        for candidate in candidates:
            last = self._store.latest_by_key(candidate.key, dry)
            if last is not None and last.status is ActionStatus.IGNORED:
                summary.ignored += 1
                continue
            if last is not None and _settled(last, candidate.kind):
                continue
            waiting = self._store.open_by_key(candidate.key, dry)
            if waiting is not None and waiting.post_id:
                still_open.append(waiting)
            else:
                fresh.append(candidate)
        return fresh, still_open

    def _plan(self, run_id: str, fresh: list[Candidate], scan: Scan, dry: bool) -> list[FixAction]:
        results = self._folders.data / "results" / run_id
        plan: Plan = self._planner.plan(run_id, fresh, scan.targets, scan.findings, results)
        for note in plan.notes:
            log.warning("planner: %s", note)
        for change in agent_changes(plan):
            log.info("agent: %s", change)
        return self._actions(run_id, plan, scan.targets, dry)

    def _count(self, summary: Summary, run_id: str, actions: list[FixAction], still_open: list[FixAction],
               previous: str) -> None:
        for action in [*actions, *still_open]:
            summary.add(action)
        new = [a for a in actions if not self._store.seen_before(a.key, run_id, summary.dry_run)]
        summary.new = len(new)
        summary.done_since = self._store.done_since(previous, summary.dry_run) if previous else 0
        critical = any(a.risk is Risk.CRITICAL and a.status is not ActionStatus.AUTO for a in new)
        summary.mention = self._settings.mattermost.mention_on_critical if critical else ""

    def _report(self, run_id: str, summary: Summary, actions: list[FixAction]) -> None:
        """Replace the summaries of the earlier runs of the same type. Post the new fixes, then link the summary."""
        for old_run, post_id in self._store.summary_posts(summary.dry_run, run_id):
            self.fix_posts.delete(post_id)
            self._store.set_run_post(old_run, "")
        summary_post = self.fix_posts.post(summary_message(summary))
        if summary_post:
            self._store.set_run_post(run_id, summary_post)
        order = (ActionStatus.AUTO, ActionStatus.AWAITING, ActionStatus.MANUAL)
        for action in sorted(by_severity(actions), key=lambda a: order.index(a.status)):
            self.fix_posts.publish(action)
        if summary_post:
            self._link_summary(summary_post, summary)

    def _link_summary(self, post_id: str, summary: Summary) -> None:
        """Edit the summary: each listed fix links to its post. Without a site URL, the summary stays."""
        links: dict[str, str] = {}
        for listed in summary.items.values():
            for action in listed:
                current = self._store.get(action.id)
                if current is not None and current.post_id:
                    link = self.fix_posts.permalink(current.post_id)
                    if link:
                        links[action.id] = link
        if links:
            self.fix_posts.update(post_id, summary_message(summary, links))

    def _close(self, run_id: str, kept: set[str], unscanned: set[str] | None, found: set[tuple[FixKind, str]],
               dry: bool) -> None:
        """Close each earlier open fix of the same type (normal or dry) that this run does not find again.

        If this run has another fix of the same kind for the same target, it is Superseded. Else it is Resolved: its
        header gets a tick. A fix of a target that this run could not scan stays. A fix of a target that is gone, e.g.
        the image of an earlier tag, closes. If the inventory failed (unscanned is None), each fix stays. A fix without
        a post closes silently.
        """
        if unscanned is None:
            return
        when = stamp()
        for old in self._store.by_status(ActionStatus.AWAITING, ActionStatus.MANUAL, dry=dry):
            if old.run_id == run_id or old.key in kept or set(old.target_ids) & unscanned:
                continue
            changed = any((old.kind, target) in found for target in old.target_ids)
            new = ActionStatus.SUPERSEDED if changed else ActionStatus.RESOLVED
            if not self._store.transition(old.id, (old.status,), new) or not old.post_id:
                continue
            if changed:
                self.fix_posts.change(old.id, f"Superseded at {when}.")
            else:
                self.fix_posts.change(old.id, f"Resolved at {when} (not found by the scan).")

    def _upstream(self, targets: list[Target], findings: list[Finding]) -> dict[str, ImageUpdate]:
        """The registry check of each registry image with fixable findings, Nextcloud AIO included."""
        checker = UpstreamChecker(self._registry, TrivyScanner(self._host, self._settings.trivy, self._folders))
        with_fixes = {f.target_id for f in findings if f.fixable}
        updates: dict[str, ImageUpdate] = {}
        for target in targets:
            if target.kind is TargetKind.IMAGE and target.digest_ref and target.id in with_fixes:
                updates[target.id] = checker.check(target, findings)
        return updates

    def _base_images(self, targets: list[Target], findings: list[Finding]) -> dict[str, BaseImageCheck]:
        """The registry check of the base image of each local image with fixable library findings in its base image.

        A registry error gives a check with the error: it does not stop the run.
        """
        checker = BaseImageChecker(self._registry)
        in_base = {f.target_id for f in findings if f.fixable and f.in_base_image and not f.os_layer
                   and not f.vendored}
        return {t.id: checker.check(t.base_image) for t in targets
                if t.kind is TargetKind.IMAGE and not t.digest_ref and t.base_image and t.id in in_base}

    def _scan(self, run_id: str) -> tuple[list[Target], list[Finding], list[str], list[str]]:
        failed: list[str] = []
        try:
            targets = collect(self._host)
        except (InventoryError, ValueError) as exc:
            failed.append(f"inventory: {exc}")
            targets = [Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)]
        scanner = TrivyScanner(self._host, self._settings.trivy, self._folders)
        results = self._folders.data / "results" / run_id
        remove_old_results(results.parent)
        results.mkdir(parents=True, exist_ok=True)
        findings: list[Finding] = []
        scanned: list[str] = []
        rows = ["target\tmethod\timage\tdigest\tcontainers\tstatus"]
        scanned_targets: list[Target] = []
        for target in targets:
            result = scanner.scan(target)
            target = result.target  # a remote image can turn out to be local
            scanned_targets.append(target)
            if result.raw:
                (results / f"{target.id}.json").write_text(result.raw, encoding="utf-8")
            if result.ok:
                scanned.append(target.id)
                findings += result.findings
            else:
                failed.append(f"{target.name}: {result.error[:300]}")
            rows.append("\t".join([target.id, target.method.value, target.image_ref, target.digest_ref,
                                   ",".join(target.containers), "ok" if result.ok else "failed"]))
        (results / "targets.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
        return scanned_targets, findings, failed, scanned

    def _actions(self, run_id: str, plan: Plan, targets: list[Target], dry: bool) -> list[FixAction]:
        by_id = {t.id: t for t in targets}
        actions: list[FixAction] = []
        for fix in plan.fixes:
            kind = fix.candidate.kind
            status = first_status(fix, plan.ok)
            action = FixAction(
                id=uuid.uuid4().hex, run_id=run_id, key=fix.candidate.key, kind=kind,
                target_ids=fix.candidate.target_ids, packages=fix.packages, risk=fix.risk, impact=fix.impact,
                summary=fix.summary, effect=fix.effect, manual_steps=fix.manual_steps,
                finding_keys=_covered(fix.candidate.finding_keys, fix.packages, kind),
                status=status, remark=fix.remark, dry=dry,
                token=secrets.token_urlsafe(32) if status in (ActionStatus.AWAITING, ActionStatus.MANUAL) else "",
                target_name=target_name([by_id[t] for t in fix.candidate.target_ids if t in by_id]),
                target_text="; ".join(_names(by_id[t]) if t in by_id else t for t in fix.candidate.target_ids),
            )
            actions.append(action)
        return actions

    def _limit(self, actions: list[FixAction], still_open: list[FixAction], summary: Summary) -> list[FixAction]:
        """Keep the new fixes within the limits of waiting fixes, the most severe first. Count the others."""
        limits = self._settings.limits
        kinds = {ActionStatus.AWAITING: ("approve", limits.approve), ActionStatus.MANUAL: ("manual", limits.manual)}
        waiting = {status: sum(1 for a in still_open if a.status is status) for status in kinds}
        kept: list[FixAction] = []
        for action in by_severity(actions):
            if action.status in kinds:
                name, limit = kinds[action.status]
                summary.limits[name] = limit
                if waiting[action.status] >= limit:
                    summary.not_posted[name] = summary.not_posted.get(name, 0) + 1
                    continue
                waiting[action.status] += 1
            kept.append(action)
        for action in kept:
            self._store.add_action(action)
        return kept

    def _run_fix(self, action: FixAction, old: tuple[ActionStatus, ...]) -> None:
        """Run a fix: the states Queued (for an automatic fix), Started with the commands, and Done or Failed."""
        with self._lock:
            with self.posts:  # after the state Queued of the approval
                if not self._store.transition(action.id, old, ActionStatus.RUNNING):
                    return
                if old == (ActionStatus.AUTO,):
                    self.fix_posts.change(action.id, f"Approved automatically at {stamp()} "
                                                     f"(impact {action.impact.value}).", approval=True)
                    self.fix_posts.change(action.id, f"Queued at {stamp()}.")
                try:
                    steps = self._executor.prepare(action)
                except FixError as exc:
                    self._end(action, False, f"not started: {exc}")
                    return
                self.fix_posts.change(action.id, f"Started at {stamp()}.",
                                      commands_reply([step.display for step in steps]))
            outcome = self._executor.execute(action, steps)
            self._end(action, outcome.ok, outcome.text)

    def _end(self, action: FixAction, ok: bool, output: str) -> None:
        self._store.transition(action.id, (ActionStatus.RUNNING,), ActionStatus.DONE if ok else ActionStatus.FAILED,
                               result=output)
        self.fix_posts.change(action.id, f"{'Done' if ok else 'Failed'} at {stamp()}.", output_reply(output))

    def run_approved(self) -> int:
        """Run each approved action, one after the other. The number of actions that ran."""
        count = 0
        for action in self._store.by_status(ActionStatus.APPROVED):
            self._run_fix(action, (ActionStatus.APPROVED,))
            count += 1
        return count

    def recover(self) -> None:
        """After a restart: an action that was running did not finish. Do not run it again automatically."""
        for action in self._store.by_status(ActionStatus.RUNNING):
            text = "interrupted by a restart of the service"
            if self._store.transition(action.id, (ActionStatus.RUNNING,), ActionStatus.FAILED, result=text):
                self.fix_posts.change(action.id, f"Failed at {stamp()}.", output_reply(text))


@dataclass(frozen=True)
class Scan:
    """The result of the scan step of a run."""

    targets: list[Target]
    findings: list[Finding]
    failed: list[str]  # "<target>: <error>" of each target that the run could not scan
    scanned: list[str]  # the IDs of the scanned targets
    updates: dict[str, ImageUpdate]
    bases: dict[str, BaseImageCheck]  # the base image check of each local image with findings in its base image


def _settled(last: FixAction, kind: FixKind) -> bool:
    """True if an earlier fix with the same key needs no new fix: it is approved or running, or done for good."""
    return last.status in QUEUED or (last.status is ActionStatus.DONE and kind in REPEAT_AFTER_DONE)


def first_status(fix: PlannedFix, plan_ok: bool) -> ActionStatus:
    """A manual fix waits for a person. A low-impact fix that the agent reviewed runs automatically. Each other
    fix waits for an approval."""
    if fix.candidate.kind is FixKind.MANUAL:
        return ActionStatus.MANUAL
    if fix.impact is Impact.LOW and plan_ok and fix.reviewed:
        return ActionStatus.AUTO
    return ActionStatus.AWAITING


def _names(target: Target) -> str:
    return target.name if target.kind is TargetKind.HOST else ", ".join(target.containers) or target.name


def target_name(targets: list[Target]) -> str:
    """The short name of the targets for a header: host, a container, two containers, or prefix (N containers)."""
    names: list[str] = []
    for target in targets:
        for name in ([target.name] if target.kind is TargetKind.HOST else list(target.containers) or [target.name]):
            if name not in names:
                names.append(name)
    if len(names) <= 2:
        return ", ".join(names)
    prefix = os.path.commonprefix(names).rstrip("-_.")
    return f"{prefix if len(prefix) >= 3 else names[0]} ({len(names)} containers)"


def _covered(keys: tuple[str, ...], packages: tuple[str, ...], kind: FixKind) -> tuple[str, ...]:
    """The finding keys that the fix covers. An apt fix covers only the findings of its packages."""
    if kind is not FixKind.APT_UPGRADE:
        return keys
    chosen = set(packages)
    return tuple(key for key in keys if covers(key.split("|")[1], chosen))


def agent_changes(plan: Plan) -> list[str]:
    """What the agent changed against the rules, in short readable lines."""
    lines: list[str] = []
    for fix in plan.fixes:
        if not fix.reviewed:
            continue
        what = fix.summary[:60]
        if fix.risk is not fix.candidate.risk:
            lines.append(f"risk {fix.candidate.risk.value} → {fix.risk.value} for “{what}”")
        if fix.impact is not fix.candidate.impact:
            lines.append(f"impact {fix.candidate.impact.value} → {fix.impact.value} for “{what}”")
        if fix.packages != fix.candidate.packages:
            lines.append(f"{len(fix.packages)} of {len(fix.candidate.packages)} packages for “{what}”")
        if fix.remark:
            lines.append(f"remark on “{what}”: {fix.remark}")
    if not plan.ok:
        lines.append("no valid plan: each fix waits for an approval")
    return lines


def remove_old_results(folder: Path) -> None:
    """Delete the Trivy reports of the earlier runs. The state database keeps the actions."""
    if not folder.is_dir():
        return
    for child in folder.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)

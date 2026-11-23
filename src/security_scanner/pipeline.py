"""One run: scan, collect, plan, classify, report, run the automatic fixes, ask for the approvals."""
from __future__ import annotations

import logging
import os
import secrets
import shutil
import threading
import uuid
from datetime import datetime
from pathlib import Path

from .candidates import build
from .config import Folders, Settings
from .executor import Executor
from .inventory import InventoryError, collect
from .lock import HostLock
from .exposure import annotate
from .mattermost import (PostError, Poster, Summary, by_severity, fix_message, output_reply, reply, stamp,
                         summary_message, superseded_message)
from .models import ActionStatus, Finding, FixAction, FixKind, Impact, Risk, ScanMethod, Target, TargetKind
from .planner import Plan, Planner
from .registry import Registry
from .runner import CommandRunner
from .store import Store
from .trivy import TrivyScanner
from .upstream import ImageUpdate, UpstreamChecker

log = logging.getLogger(__name__)
QUEUED = (ActionStatus.APPROVED, ActionStatus.RUNNING)  # a new run does not touch these
REPEAT_AFTER_DONE = (FixKind.PULL_RECREATE, FixKind.AIO_UPDATE)
DRY_RUN = "dry run"  # the start of the result of a fix that changed nothing


class Pipeline:
    def __init__(self, runner: CommandRunner, settings: Settings, folders: Folders, store: Store, poster: Poster,
                 planner: Planner, executor: Executor, lock: HostLock, registry: Registry) -> None:
        self._runner = runner
        self._settings = settings
        self._folders = folders
        self._store = store
        self._poster = poster
        self._planner = planner
        self._executor = executor
        self._lock = lock
        self._registry = registry
        self.posts = threading.Lock()  # the Approvals hold it until the post of a fix says Queued

    def _post(self, payload: dict[str, object], root_id: str = "") -> str:
        """Post a message or a reply. Its post ID, or "" if Mattermost refused it."""
        try:
            return self._poster.post(payload, root_id)
        except PostError as exc:
            log.error("post: %s", exc)
            return ""

    def _update(self, post_id: str, payload: dict[str, object]) -> bool:
        try:
            self._poster.update(post_id, payload)
            return True
        except PostError as exc:
            log.error("post: %s", exc)
            return False

    def state(self, action: FixAction, text: str, output: str | None = None) -> None:
        """A state change of a fix: a reply in its thread, and the last state on its root post."""
        if not action.post_id:
            return
        self._post(reply(text) if output is None else output_reply(text, output), action.post_id)
        current = self._store.get(action.id) or action
        self._update(action.post_id, fix_message(current, self._settings.mattermost.callback_url, text))

    def run(self) -> str:
        run_id = f"{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4]}"
        previous = self._store.last_run_start(run_id)
        self._store.start_run(run_id)
        log.info("run %s starts", run_id)
        results = self._folders.data / "results" / run_id
        with self._lock:
            targets, findings, failed, scanned = self._scan(run_id)
            targets = annotate(targets, self._runner, self._settings.exposure)
            updates = self._upstream(targets, findings)
        candidates = build(targets, findings, self._settings, updates)
        summary = Summary(run_id=run_id, dry_run=not self._settings.apply_fixes, scanned=len(scanned),
                          failed=[f.split(":", 1)[0] for f in failed])
        summary.waiting_upstream = sum(1 for c in candidates if c.kind is FixKind.WAITING)
        fresh = []
        still_open: list[FixAction] = []  # open fixes of earlier runs that this run finds again
        for candidate in candidates:
            if candidate.kind is FixKind.WAITING:
                continue
            last = self._store.latest_by_key(candidate.key)
            if last is not None and last.status is ActionStatus.IGNORED:
                summary.ignored += 1
                continue
            if last is not None and last.status in QUEUED:
                continue  # approved already
            if (last is not None and last.status is ActionStatus.DONE and candidate.kind in REPEAT_AFTER_DONE
                    and not last.result.startswith(DRY_RUN)):
                continue  # done; the image did not change since then
            waiting = self._store.open_by_key(candidate.key)
            if waiting is not None and waiting.post_id:
                still_open.append(waiting)  # its post stays and waits; no new post
                continue
            fresh.append(candidate)
        plan: Plan = self._planner.plan(run_id, fresh, targets, findings, results)
        for note in plan.notes:
            log.warning("planner: %s", note)
        for change in agent_changes(plan):
            log.info("agent: %s", change)
        actions = self._actions(run_id, plan, targets)
        for action in [*actions, *still_open]:
            summary.add(action)
        new = [a for a in actions if not self._store.seen_before(a.key, run_id)]
        summary.new = len(new)
        summary.done_since = self._store.done_since(previous) if previous else 0
        critical = any(a.risk is Risk.CRITICAL and a.status is not ActionStatus.AUTO for a in new)
        summary.mention = self._settings.mattermost.mention_on_critical if critical else ""

        found: set[tuple[FixKind, str]] = {(c.kind, t) for c in candidates if c.kind is not FixKind.WAITING for t in c.target_ids}
        self._close(run_id, {a.key for a in still_open}, set(scanned), found)
        self._post(summary_message(summary))
        callback = self._settings.mattermost.callback_url
        order = (ActionStatus.AUTO, ActionStatus.AWAITING, ActionStatus.MANUAL)
        for action in sorted(by_severity(actions), key=lambda a: order.index(a.status)):
            post_id = self._post(fix_message(action, callback))
            if post_id:
                self._store.set_post(action.id, post_id)
        for action in actions:
            if action.status is ActionStatus.AUTO:
                current = self._store.get(action.id) or action
                self._post(reply(f"Approved automatically at {stamp()} (impact {action.impact.value})."),
                           current.post_id)
                self._run_fix(current, (ActionStatus.AUTO,))
        status = "failed" if failed else "done"
        self._store.finish_run(run_id, status, f"{len(findings)} findings, {len(actions)} actions")
        log.info("run %s %s: %d findings, %d actions", run_id, status, len(findings), len(actions))
        return run_id

    def _close(self, run_id: str, kept: set[str], scanned: set[str], found: set[tuple[FixKind, str]]) -> None:
        """Close each earlier open fix that this run does not find again.

        If this run has another fix of the same kind for the same target, it is Superseded: only its header stays.
        Else it is Resolved: a tick, a reply, and the state on its post. A fix of a target that this run could not
        scan stays. A fix without a post closes silently.
        """
        when = stamp()
        for old in self._store.by_status(ActionStatus.AWAITING, ActionStatus.MANUAL):
            if old.run_id == run_id or old.key in kept or not set(old.target_ids) <= scanned:
                continue
            changed = any((old.kind, target) in found for target in old.target_ids)
            new = ActionStatus.SUPERSEDED if changed else ActionStatus.RESOLVED
            if not self._store.transition(old.id, (old.status,), new) or not old.post_id:
                continue
            if changed:
                self._update(old.post_id, superseded_message(old, when))
            else:
                self.state(old, f"Resolved at {when} (not found by the scan).")

    def _upstream(self, targets: list[Target], findings: list[Finding]) -> dict[str, ImageUpdate]:
        """The registry check of each registry image with fixable findings (not Nextcloud AIO)."""
        checker = UpstreamChecker(self._registry, TrivyScanner(self._runner, self._settings.trivy, self._folders))
        with_fixes = {f.target_id for f in findings if f.fixable}
        updates: dict[str, ImageUpdate] = {}
        for target in targets:
            if (target.kind is TargetKind.IMAGE and target.digest_ref and target.id in with_fixes
                    and not target.image_ref.startswith(self._settings.docker.aio_image_prefix)):
                updates[target.id] = checker.check(target, findings)
        return updates

    def _scan(self, run_id: str) -> tuple[list[Target], list[Finding], list[str], list[str]]:
        failed: list[str] = []
        try:
            targets = collect(self._runner)
        except (InventoryError, ValueError) as exc:
            failed.append(f"inventory: {exc}")
            targets = [Target(id="host", kind=TargetKind.HOST, name="host", method=ScanMethod.ROOTFS)]
        scanner = TrivyScanner(self._runner, self._settings.trivy, self._folders)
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

    def _actions(self, run_id: str, plan: Plan, targets: list[Target]) -> list[FixAction]:
        by_id = {t.id: t for t in targets}
        actions: list[FixAction] = []
        for fix in plan.fixes:
            kind = fix.candidate.kind
            if kind is FixKind.MANUAL:
                status = ActionStatus.MANUAL
            elif fix.impact is Impact.LOW and plan.ok and fix.reviewed:
                status = ActionStatus.AUTO
            else:
                status = ActionStatus.AWAITING
            action = FixAction(
                id=uuid.uuid4().hex, run_id=run_id, key=fix.candidate.key, kind=kind,
                target_ids=fix.candidate.target_ids, packages=fix.packages, risk=fix.risk, impact=fix.impact,
                summary=fix.summary, effect=fix.effect, manual_steps=fix.manual_steps,
                finding_keys=_covered(fix.candidate.finding_keys, fix.packages, kind),
                status=status, remark=fix.remark,
                token=secrets.token_urlsafe(32) if status in (ActionStatus.AWAITING, ActionStatus.MANUAL) else "",
                target_name=target_name([by_id[t] for t in fix.candidate.target_ids if t in by_id]),
                target_text="; ".join(_names(by_id[t]) if t in by_id else t for t in fix.candidate.target_ids),
            )
            self._store.add_action(action)
            actions.append(action)
        return actions

    def _run_fix(self, action: FixAction, old: tuple[ActionStatus, ...]) -> None:
        with self._lock:
            with self.posts:  # after the reply Queued of the approval
                if not self._store.transition(action.id, old, ActionStatus.RUNNING):
                    return
                if old == (ActionStatus.AUTO,):
                    self.state(action, f"Queued at {stamp()}.")
                self.state(action, f"Started at {stamp()}.")
            outcome = self._executor.run(action)
            self._store.transition(action.id, (ActionStatus.RUNNING,),
                                   ActionStatus.DONE if outcome.ok else ActionStatus.FAILED, result=outcome.text)
        self.state(action, f"{'Done' if outcome.ok else 'Failed'} at {stamp()}.", outcome.text)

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
                self.state(action, f"Failed at {stamp()}.", text)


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
    return tuple(key for key in keys if key.split("|")[1] in chosen)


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

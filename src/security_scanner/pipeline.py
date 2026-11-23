"""One run: scan, collect, plan, classify, report, run the automatic fixes, ask for the approvals."""
from __future__ import annotations

import logging
import secrets
import shutil
import threading
import uuid
from dataclasses import replace
from datetime import datetime
from pathlib import Path

from .candidates import build
from .config import Folders, Settings
from .executor import Executor
from .inventory import InventoryError, collect
from .lock import HostLock
from .exposure import annotate
from .mattermost import (PostError, Poster, Summary, approval_message, approve_all_message, auto_message,
                         manual_message, result_message, stamp, state_message, summary_message)
from .models import ActionStatus, Finding, FixAction, FixKind, Impact, ScanMethod, Target, TargetKind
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

    def _post(self, payload: dict[str, object]) -> str:
        """Post a message. Its post ID, or "" if Mattermost refused it."""
        try:
            return self._poster.post(payload)
        except PostError as exc:
            log.error("post: %s", exc)
            return ""

    def _run_post(self, run_id: str, payload: dict[str, object]) -> None:
        """A message of the run: the next run deletes it."""
        post_id = self._post(payload)
        if post_id:
            self._store.add_run_post(run_id, post_id)

    def _update(self, post_id: str, payload: dict[str, object]) -> bool:
        try:
            self._poster.update(post_id, payload)
            return True
        except PostError as exc:
            log.error("post: %s", exc)
            return False

    def _delete(self, post_id: str) -> bool:
        try:
            self._poster.delete(post_id)
            return True
        except PostError as exc:
            log.error("post: %s", exc)
            return False

    def _fix_post(self, action: FixAction, payload: dict[str, object]) -> str:
        """Replace the post of the fix, or post a new one if it has none. Its post ID."""
        if action.post_id and self._update(action.post_id, payload):
            return action.post_id
        post_id = self._post(payload)
        if post_id:
            self._store.set_post(action.id, post_id)
        return post_id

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
        summary = Summary(run_id=run_id, dry_run=not self._settings.apply_fixes, scanned=len(scanned), failed=failed)
        summary.waiting_upstream = sum(1 for c in candidates if c.kind is FixKind.WAITING)
        fresh = []
        for candidate in candidates:
            if candidate.kind is FixKind.WAITING:
                continue
            last = self._store.latest_by_key(candidate.key)
            if last is not None and last.status in QUEUED:
                continue  # approved already
            if (last is not None and last.status is ActionStatus.DONE and candidate.kind in REPEAT_AFTER_DONE
                    and not last.result.startswith(DRY_RUN)):
                continue  # done; the image did not change since then
            fresh.append(candidate)
        plan: Plan = self._planner.plan(run_id, fresh, targets, findings, results)
        summary.notes += list(plan.notes) if not plan.ok else []
        summary.agent = agent_changes(plan)
        actions = self._actions(run_id, plan)

        names = {t.id: t.name if t.kind is TargetKind.HOST else ", ".join(t.containers) for t in targets}
        target_text = {a.id: "; ".join(names.get(tid, tid) for tid in a.target_ids) for a in actions}
        for action in actions:
            summary.add(action)
        summary.new = sum(1 for a in actions if not self._store.seen_before(a.key, run_id))
        summary.done_since = self._store.done_since(previous) if previous else 0

        self._clean_up(run_id, actions, set(scanned))
        self._run_post(run_id, summary_message(summary))
        auto = [a for a in actions if a.status is ActionStatus.AUTO]
        self._run_post(run_id, auto_message(run_id, auto, target_text))
        manual = [a for a in actions if a.status is ActionStatus.MANUAL]
        if manual:
            self._run_post(run_id, manual_message(run_id, manual, target_text))
        for action in auto:
            self._run_fix(action, (ActionStatus.AUTO,))
        awaiting = [a for a in actions if a.status is ActionStatus.AWAITING]
        for action in awaiting:
            post_id = self._post(approval_message(action, target_text[action.id], self._settings.mattermost.callback_url))
            if post_id:
                self._store.set_post(action.id, post_id)
        if awaiting:
            self._run_post(run_id, approve_all_message(run_id, awaiting, self._settings.mattermost.callback_url))
        status = "failed" if failed else "done"
        self._store.finish_run(run_id, status, f"{len(findings)} findings, {len(actions)} actions")
        log.info("run %s %s: %d findings, %d actions", run_id, status, len(findings), len(actions))
        return run_id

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

    def _actions(self, run_id: str, plan: Plan) -> list[FixAction]:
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
                status=status, token=secrets.token_urlsafe(32) if status is ActionStatus.AWAITING else "",
                remark=fix.remark,
            )
            self._store.add_action(action)
            actions.append(action)
        return actions

    def _clean_up(self, run_id: str, actions: list[FixAction], scanned: set[str]) -> None:
        """Before the new messages: delete the messages of the earlier runs, and close the earlier requests.

        A request that this run asks again goes away; the new request replaces it. Each other request says
        Superseded. A request of a target that this run could not scan stays.
        """
        for post_id in self._store.run_posts_before(run_id):
            if self._delete(post_id):
                self._store.forget_run_post(post_id)
        again = {a.key for a in actions if a.status is ActionStatus.AWAITING}
        when = stamp()
        for old in self._store.by_status(ActionStatus.AWAITING):
            if old.run_id == run_id or not set(old.target_ids) <= scanned:
                continue
            if not self._store.transition(old.id, (ActionStatus.AWAITING,), ActionStatus.SUPERSEDED):
                continue  # approved in the meantime
            if old.post_id:
                if old.key in again:
                    self._delete(old.post_id)
                else:
                    self._update(old.post_id, state_message("Superseded", old, when))

    def _run_fix(self, action: FixAction, old: tuple[ActionStatus, ...]) -> None:
        with self._lock:
            with self.posts:  # after Queued
                if not self._store.transition(action.id, old, ActionStatus.RUNNING):
                    return
                current = self._store.get(action.id) or action
                post_id = self._fix_post(current, state_message("Started", current, stamp()))
            outcome = self._executor.run(action)
            self._store.transition(action.id, (ActionStatus.RUNNING,),
                                   ActionStatus.DONE if outcome.ok else ActionStatus.FAILED, result=outcome.text)
        current = replace(self._store.get(action.id) or action, post_id=post_id)
        self._fix_post(current, result_message(current, outcome.ok, outcome.text, stamp()))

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
                self._fix_post(action, result_message(action, False, text, stamp()))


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

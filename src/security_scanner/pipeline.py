"""One run: scan, collect, plan, classify, report, run the automatic fixes, ask for the approvals."""
from __future__ import annotations

import logging
import secrets
import shutil
import uuid
from collections import Counter
from datetime import datetime
from pathlib import Path

from .candidates import build
from .config import Folders, Settings
from .executor import Executor
from .inventory import InventoryError, collect
from .lock import HostLock
from .mattermost import (NO_FIX, NOT_PLANNED, Matrix, PostError, Poster, approval_message, approve_all_message,
                         auto_message, manual_message, result_message, summary_message)
from .models import (ActionStatus, Finding, FixAction, FixKind, Impact, ScanMethod, Target, TargetKind,
                     finding_key)
from .planner import OpencodePlanner, Plan
from .runner import CommandRunner
from .store import Store
from .trivy import TrivyScanner

log = logging.getLogger(__name__)
PENDING = (ActionStatus.AWAITING, ActionStatus.APPROVED, ActionStatus.RUNNING)
REPEAT_AFTER_DONE = (FixKind.PULL_RECREATE, FixKind.AIO_UPDATE)
DRY_RUN = "dry run"  # the start of the result of a fix that changed nothing


class Pipeline:
    def __init__(self, runner: CommandRunner, settings: Settings, folders: Folders, store: Store, poster: Poster,
                 planner: OpencodePlanner, executor: Executor, lock: HostLock) -> None:
        self._runner = runner
        self._settings = settings
        self._folders = folders
        self._store = store
        self._poster = poster
        self._planner = planner
        self._executor = executor
        self._lock = lock

    def _post(self, payload: dict[str, object]) -> bool:
        try:
            self._poster.post(payload)
            return True
        except PostError as exc:
            log.error("post: %s", exc)
            return False

    def run(self) -> str:
        run_id = f"{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4]}"
        self._store.start_run(run_id)
        log.info("run %s starts", run_id)
        with self._lock:
            targets, findings, failed, scanned = self._scan(run_id)
        notes: list[str] = []
        candidates = build(targets, findings, self._settings.docker)
        fresh = []
        for candidate in candidates:
            last = self._store.latest_by_key(candidate.key)
            if last is not None and last.status in PENDING:
                notes.append(f"waits for an approval since run {last.run_id}: {last.summary}")
            elif (last is not None and last.status is ActionStatus.DONE and candidate.kind in REPEAT_AFTER_DONE
                  and not last.result.startswith(DRY_RUN)):
                notes.append(f"done in run {last.run_id}, no newer image: {last.summary}")
            else:
                fresh.append(candidate)
        plan: Plan = self._planner.plan(run_id, fresh, targets, findings)
        notes += list(plan.notes)
        actions = self._actions(run_id, plan)

        severities = {a.id: _severities(a, findings) for a in actions}
        names = {t.id: t.name if t.kind is TargetKind.HOST else ", ".join(t.containers) for t in targets}
        target_text = {a.id: "; ".join(names.get(tid, tid) for tid in a.target_ids) for a in actions}
        matrix = self._matrix(findings, actions)

        self._post(summary_message(run_id, matrix, scanned, failed, notes, not self._settings.apply_fixes))
        auto = [a for a in actions if a.status is ActionStatus.AUTO]
        self._post(auto_message(run_id, auto, severities, target_text))
        manual = [a for a in actions if a.status is ActionStatus.MANUAL]
        if manual:
            self._post(manual_message(run_id, manual, severities, target_text))
        for action in auto:
            self._run_fix(action, (ActionStatus.AUTO,))
        new_awaiting = [a for a in actions if a.status is ActionStatus.AWAITING]
        for action in new_awaiting:
            self._post(approval_message(action, severities[action.id], target_text[action.id],
                                        self._settings.mattermost.callback_url))
        all_awaiting = self._store.by_status(ActionStatus.AWAITING)
        if all_awaiting:
            self._post(approve_all_message(run_id, all_awaiting, self._settings.mattermost.callback_url))
        status = "failed" if failed else "done"
        self._store.finish_run(run_id, status, f"{len(findings)} findings, {len(actions)} actions")
        log.info("run %s %s: %d findings, %d actions", run_id, status, len(findings), len(actions))
        return run_id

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
            if not fix.include:
                continue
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
            )
            self._store.add_action(action)
            actions.append(action)
        return actions

    def _matrix(self, findings: list[Finding], actions: list[FixAction]) -> Matrix:
        impact_of: dict[str, str] = {}
        for action in actions:
            for key in action.finding_keys:
                impact_of[key] = action.impact.value
        for pending in self._store.by_status(*PENDING):
            for key in pending.finding_keys:
                impact_of.setdefault(key, pending.impact.value)
        matrix: Matrix = {}
        for finding in findings:
            if not finding.fixable:
                column = NO_FIX
            else:
                column = impact_of.get(finding_key(finding), NOT_PLANNED)
            matrix.setdefault(finding.risk, Counter())[column] += 1
        return matrix

    def _run_fix(self, action: FixAction, old: tuple[ActionStatus, ...]) -> None:
        with self._lock:
            if not self._store.transition(action.id, old, ActionStatus.RUNNING):
                return
            outcome = self._executor.run(action)
            self._store.transition(action.id, (ActionStatus.RUNNING,),
                                   ActionStatus.DONE if outcome.ok else ActionStatus.FAILED, result=outcome.text)
        self._post(result_message(action, outcome.ok, outcome.text))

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
            self._store.transition(action.id, (ActionStatus.RUNNING,), ActionStatus.FAILED,
                                   result="interrupted by a restart of the service")


def _covered(keys: tuple[str, ...], packages: tuple[str, ...], kind: FixKind) -> tuple[str, ...]:
    """The finding keys that the fix covers. An apt fix covers only the findings of its packages."""
    if kind is not FixKind.APT_UPGRADE:
        return keys
    chosen = set(packages)
    return tuple(key for key in keys if key.split("|")[1] in chosen)


def _severities(action: FixAction, findings: list[Finding]) -> str:
    wanted = set(action.finding_keys)
    counts = Counter(f.severity.upper() for f in findings if finding_key(f) in wanted)
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
    return ", ".join(f"{counts[s]} {s}" for s in order if counts[s])


def remove_old_results(folder: Path) -> None:
    """Delete the Trivy reports of the earlier runs. The state database keeps the actions."""
    if not folder.is_dir():
        return
    for child in folder.iterdir():
        if child.is_dir() and not child.is_symlink():
            shutil.rmtree(child)

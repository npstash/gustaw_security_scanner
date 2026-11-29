"""The state of the service in SQLite: the runs and the fix actions. Each method is one transaction.

A run and its fixes are normal or dry. Normal and dry fixes do not see each other: each query of a scan
selects one of the two.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from .jsonutil import str_list
from .models import ActionStatus, FixAction, FixKind, Impact, Risk

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    started TEXT NOT NULL,
    finished TEXT,
    status TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    dry INTEGER NOT NULL DEFAULT 0,
    post_id TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS actions (
    id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL,
    key TEXT NOT NULL,
    kind TEXT NOT NULL,
    target_ids TEXT NOT NULL,
    packages TEXT NOT NULL,
    risk TEXT NOT NULL,
    impact TEXT NOT NULL,
    summary TEXT NOT NULL,
    effect TEXT NOT NULL,
    manual_steps TEXT NOT NULL,
    finding_keys TEXT NOT NULL,
    status TEXT NOT NULL,
    token TEXT NOT NULL,
    approved_by TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL DEFAULT '',
    updated TEXT NOT NULL,
    remark TEXT NOT NULL DEFAULT '',
    post_id TEXT NOT NULL DEFAULT '',
    target_name TEXT NOT NULL DEFAULT '',
    target_text TEXT NOT NULL DEFAULT '',
    approved_at TEXT NOT NULL DEFAULT '',
    dry INTEGER NOT NULL DEFAULT 0,
    status_line TEXT NOT NULL DEFAULT '',
    approved_line TEXT NOT NULL DEFAULT '',
    description_post_id TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS actions_key ON actions(key);
CREATE INDEX IF NOT EXISTS actions_status ON actions(status);
"""


SCHEMA_VERSION = 1
"""The PRAGMA user_version of the current schema. Version 1: no fix of the old kind aio_update."""


class StoreError(RuntimeError):
    pass


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        for table in ("runs", "actions"):
            columns = {row[1] for row in self._db.execute(f"PRAGMA table_info({table})").fetchall()}
            if "dry" not in columns:
                raise StoreError(f"{path} has an old schema: delete it, then start again")
            if table == "actions" and "approved_line" not in columns:
                self._db.execute("ALTER TABLE actions ADD COLUMN approved_line TEXT NOT NULL DEFAULT ''")
        self._migrate()

    def _migrate(self) -> None:
        """Bring an older state.db to SCHEMA_VERSION, in one transaction. A current state.db stays as it is."""
        row = self._db.execute("PRAGMA user_version").fetchone()
        if row is not None and int(row[0]) >= SCHEMA_VERSION:
            return
        self._db.execute("BEGIN IMMEDIATE")
        try:
            self._db.execute("DELETE FROM actions WHERE kind = 'aio_update'")
            self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def open_by_key(self, key: str, dry: bool) -> FixAction | None:
        """The fix with this key that waits for an approval or for a person, if there is one."""
        with self._lock:
            row = self._db.execute(f"SELECT {_COLUMNS} FROM actions WHERE key = ? AND dry = ? AND status IN (?, ?)"
                                   " ORDER BY updated DESC LIMIT 1",
                                   (key, int(dry), ActionStatus.AWAITING.value, ActionStatus.MANUAL.value)).fetchone()
        return _action(row) if row is not None else None

    def set_post(self, action_id: str, post_id: str) -> None:
        with self._lock:
            self._db.execute("UPDATE actions SET post_id = ? WHERE id = ?", (post_id, action_id))

    def set_status_line(self, action_id: str, line: str, approval: bool = False) -> None:
        """The last state change, or with ``approval`` the approval line."""
        column = "approved_line" if approval else "status_line"
        with self._lock:
            self._db.execute(f"UPDATE actions SET {column} = ? WHERE id = ?", (line, action_id))

    def set_description_post(self, action_id: str, post_id: str) -> None:
        with self._lock:
            self._db.execute("UPDATE actions SET description_post_id = ? WHERE id = ?", (post_id, action_id))

    def seen_before(self, key: str, run_id: str, dry: bool) -> bool:
        """True if an earlier run of the same type had a fix with this key."""
        with self._lock:
            row = self._db.execute("SELECT 1 FROM actions WHERE key = ? AND run_id != ? AND dry = ? LIMIT 1",
                                   (key, run_id, int(dry))).fetchone()
        return row is not None

    def last_run_start(self, before: str, dry: bool) -> str:
        """The start of the newest run of the same type before the run `before`, or an empty string."""
        with self._lock:
            row = self._db.execute("SELECT started FROM runs WHERE id < ? AND dry = ? ORDER BY id DESC LIMIT 1",
                                   (before, int(dry))).fetchone()
        return str(row[0]) if row is not None else ""

    def done_since(self, since: str, dry: bool) -> int:
        with self._lock:
            row = self._db.execute("SELECT COUNT(*) FROM actions WHERE status = 'done' AND updated >= ? AND dry = ?",
                                   (since, int(dry))).fetchone()
        return int(row[0]) if row is not None else 0

    def start_run(self, run_id: str, dry: bool) -> None:
        with self._lock:
            self._db.execute("INSERT INTO runs(id, started, status, dry) VALUES (?, ?, 'running', ?)",
                             (run_id, now(), int(dry)))

    def set_run_post(self, run_id: str, post_id: str) -> None:
        with self._lock:
            self._db.execute("UPDATE runs SET post_id = ? WHERE id = ?", (post_id, run_id))

    def finish_run(self, run_id: str, status: str, summary: str) -> None:
        with self._lock:
            self._db.execute("UPDATE runs SET finished = ?, status = ?, summary = ? WHERE id = ?",
                             (now(), status, summary, run_id))

    def summary_posts(self, dry: bool, other_than: str) -> list[tuple[str, str]]:
        """The summary posts of the other runs of the same type: (run ID, post ID)."""
        with self._lock:
            rows = self._db.execute("SELECT id, post_id FROM runs WHERE dry = ? AND id != ? AND post_id != ''",
                                    (int(dry), other_than)).fetchall()
        return [(str(row[0]), str(row[1])) for row in rows]

    def dry_posts(self) -> list[str]:
        """The root posts of the dry fixes and the summaries of the dry runs."""
        with self._lock:
            rows = self._db.execute("SELECT post_id FROM runs WHERE dry = 1 AND post_id != ''"
                                    " UNION ALL SELECT post_id FROM actions WHERE dry = 1 AND post_id != ''").fetchall()
        return [str(row[0]) for row in rows]

    def delete_dry(self) -> None:
        """Delete the dry runs and the dry fixes."""
        with self._lock:
            self._db.execute("BEGIN")
            self._db.execute("DELETE FROM actions WHERE dry = 1")
            self._db.execute("DELETE FROM runs WHERE dry = 1")
            self._db.execute("COMMIT")

    def add_action(self, action: FixAction) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO actions(id, run_id, key, kind, target_ids, packages, risk, impact, summary, effect,"
                " manual_steps, finding_keys, status, token, approved_by, result, updated, remark, post_id, target_name,"
                " target_text, dry, status_line, approved_line, description_post_id)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (action.id, action.run_id, action.key, action.kind.value, json.dumps(list(action.target_ids)),
                 json.dumps(list(action.packages)), action.risk.value, action.impact.value, action.summary,
                 action.effect, json.dumps(list(action.manual_steps)), json.dumps(list(action.finding_keys)),
                 action.status.value, action.token, action.approved_by, action.result, now(), action.remark,
                 action.post_id, action.target_name, action.target_text, int(action.dry), action.status_line,
                 action.approved_line, action.description_post_id))

    def get(self, action_id: str) -> FixAction | None:
        with self._lock:
            row = self._db.execute(f"SELECT {_COLUMNS} FROM actions WHERE id = ?", (action_id,)).fetchone()
        return _action(row) if row is not None else None

    def by_status(self, *statuses: ActionStatus, dry: bool | None = None) -> list[FixAction]:
        """The fixes with one of the statuses. ``dry``: only the dry or only the normal fixes; None: both."""
        marks = ",".join("?" for _ in statuses)
        values: list[str | int] = [s.value for s in statuses]
        where = f"status IN ({marks})"
        if dry is not None:
            where += " AND dry = ?"
            values.append(int(dry))
        with self._lock:
            rows = self._db.execute(f"SELECT {_COLUMNS} FROM actions WHERE {where} ORDER BY updated, id",
                                    tuple(values)).fetchall()
        return [_action(row) for row in rows]

    def latest_by_key(self, key: str, dry: bool) -> FixAction | None:
        with self._lock:
            row = self._db.execute(f"SELECT {_COLUMNS} FROM actions WHERE key = ? AND dry = ?"
                                   " ORDER BY updated DESC, id DESC LIMIT 1", (key, int(dry))).fetchone()
        return _action(row) if row is not None else None

    def transition(self, action_id: str, old: tuple[ActionStatus, ...], new: ActionStatus,
                   approved_by: str | None = None, result: str | None = None) -> bool:
        """Set the status if the current status is one of `old`. True if the status changed."""
        marks = ",".join("?" for _ in old)
        sets = ["status = ?", "updated = ?"]
        values: list[str] = [new.value, now()]
        if approved_by is not None:
            sets += ["approved_by = ?", "approved_at = ?"]
            values += [approved_by, now()]
        if result is not None:
            sets.append("result = ?")
            values.append(result[:4000])
        with self._lock:
            cursor = self._db.execute(f"UPDATE actions SET {', '.join(sets)} WHERE id = ? AND status IN ({marks})",
                                      (*values, action_id, *(s.value for s in old)))
            return cursor.rowcount == 1

    def reset(self, action_id: str, old: ActionStatus, first: ActionStatus) -> bool:
        """Put the fix back into its first state: no approval, no status line, no description reply."""
        with self._lock:
            cursor = self._db.execute(
                "UPDATE actions SET status = ?, updated = ?, approved_by = '', approved_at = '', status_line = '',"
                " approved_line = '', description_post_id = '' WHERE id = ? AND status = ?",
                (first.value, now(), action_id, old.value))
            return cursor.rowcount == 1


_COLUMNS = ("id, run_id, key, kind, target_ids, packages, risk, impact, summary, effect, manual_steps, finding_keys,"
            " status, token, approved_by, result, remark, post_id, approved_at, target_name, target_text, dry,"
            " status_line, approved_line, description_post_id")


def _action(row: tuple[str | int, ...]) -> FixAction:
    (action_id, run_id, key, kind, target_ids, packages, risk, impact, summary, effect, steps, findings, status,
     token, approved_by, result, remark, post_id, approved_at, target_name, target_text, dry, status_line,
     approved_line, description_post_id) = row
    return FixAction(
        id=str(action_id), run_id=str(run_id), key=str(key), kind=FixKind(kind),
        target_ids=tuple(str_list(json.loads(str(target_ids)), "target_ids")),
        packages=tuple(str_list(json.loads(str(packages)), "packages")),
        risk=Risk(risk), impact=Impact(impact), summary=str(summary), effect=str(effect),
        manual_steps=tuple(str_list(json.loads(str(steps)), "manual_steps")),
        finding_keys=tuple(str_list(json.loads(str(findings)), "finding_keys")),
        status=ActionStatus(status), token=str(token), approved_by=str(approved_by), result=str(result),
        remark=str(remark), post_id=str(post_id), approved_at=str(approved_at), target_name=str(target_name),
        target_text=str(target_text), dry=bool(dry), status_line=str(status_line), approved_line=str(approved_line),
        description_post_id=str(description_post_id),
    )

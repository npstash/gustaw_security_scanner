"""The Mattermost messages of the pipeline, posted as the bot through the REST API of Mattermost.

The access token of the bot is a secret: it never goes into a log or a message.
"""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

from .models import ActionStatus, FixAction, FixKind, Impact, Risk

log = logging.getLogger(__name__)

RISK_COLOR = {Risk.CRITICAL: "#d24b4e", Risk.HIGH: "#e8a33d", Risk.LOW: "#3d7be8"}
RISKS: tuple[Risk, ...] = (Risk.CRITICAL, Risk.HIGH, Risk.LOW)
ROW_AUTO = "Automatic (runs now)"
ROW_APPROVE = "Approve (service restart)"
ROW_REBOOT = "Approve (reboot needed)"
ROW_MANUAL = "Manual"
ROWS: tuple[str, ...] = (ROW_AUTO, ROW_APPROVE, ROW_REBOOT, ROW_MANUAL)


class PostError(RuntimeError):
    pass


class Poster(ABC):
    @abstractmethod
    def post(self, payload: dict[str, object], root_id: str = "") -> str:
        """Post one message, or a reply in the thread of root_id. Give its post ID. Raise PostError."""

    @abstractmethod
    def update(self, post_id: str, payload: dict[str, object]) -> None:
        """Replace the message and its attachments. Raise PostError."""


class ApiPoster(Poster):
    """Posts as the bot through the REST API of Mattermost: it can change and delete its posts.

    ``token`` is the access token of the bot, a secret. ``channel`` is team:channel, e.g. home-ops:security-alerts.
    """

    def __init__(self, base_url: str, token: str, channel: str) -> None:
        self._base = base_url.rstrip("/")
        self._token = token
        self._channel = channel
        self._channel_id = ""

    def _call(self, method: str, path: str, body: object | None = None) -> object:
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self._base + path, data=data, method=method,
                                         headers={"Authorization": f"Bearer {self._token}",
                                                  "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raise PostError(f"Mattermost refused {method} {path.split('/')[3]}: HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise PostError(f"Mattermost is not reachable: {type(exc).__name__}") from None
        parsed: object = json.loads(raw) if raw else None
        return parsed

    def _channel_of(self) -> str:
        if not self._channel_id:
            team, _, channel = self._channel.partition(":")
            found = self._call("GET", f"/api/v4/teams/name/{urllib.parse.quote(team)}/channels/name/"
                                      f"{urllib.parse.quote(channel)}")
            channel_id = found.get("id") if isinstance(found, dict) else None
            if not isinstance(channel_id, str):
                raise PostError(f"the channel {self._channel} is not found")
            self._channel_id = channel_id
        return self._channel_id

    @staticmethod
    def _body(payload: dict[str, object]) -> dict[str, object]:
        body: dict[str, object] = {"message": payload.get("text", "")}
        if "attachments" in payload:
            body["props"] = {"attachments": payload["attachments"]}
        return body

    def check(self) -> str:
        """Check the token and the channel. Give the user name of the bot."""
        me = self._call("GET", "/api/v4/users/me")
        name = me.get("username") if isinstance(me, dict) else None
        self._channel_of()
        return name if isinstance(name, str) else ""

    def post(self, payload: dict[str, object], root_id: str = "") -> str:
        body = {"channel_id": self._channel_of(), **self._body(payload)}
        if root_id:
            body["root_id"] = root_id
        created = self._call("POST", "/api/v4/posts", body)
        post_id = created.get("id") if isinstance(created, dict) else None
        if not isinstance(post_id, str):
            raise PostError("Mattermost gave no post ID")
        return post_id

    def update(self, post_id: str, payload: dict[str, object]) -> None:
        body = self._body(payload)
        body.setdefault("props", {"attachments": []})
        self._call("PUT", f"/api/v4/posts/{urllib.parse.quote(post_id)}/patch", body)


def row_of(action: FixAction) -> str:
    """The row of the summary for an open fix."""
    if action.status is ActionStatus.AUTO:
        return ROW_AUTO
    if action.status is ActionStatus.MANUAL:
        return ROW_MANUAL
    return ROW_REBOOT if action.impact is Impact.HIGH else ROW_APPROVE


def scan_label(run_id: str) -> str:
    """The start of a run as a label, e.g. 2026-11-23 19:10 for the run 20261123-191049-b933."""
    try:
        return datetime.strptime(run_id[:15], "%Y%m%d-%H%M%S").strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return run_id


@dataclass
class Summary:
    run_id: str
    dry_run: bool
    counts: dict[str, Counter[Risk]] = field(default_factory=dict)  # row -> number of fixes by risk
    waiting_upstream: int = 0  # images without a fix upstream
    new: int = 0  # fixes that no earlier run found
    ignored: int = 0  # fixes that this run found, and that a person ignores
    done_since: int = 0  # fixes done since the last run
    scanned: int = 0
    failed: list[str] = field(default_factory=list)  # the names of the targets that this run could not scan
    mention: str = ""  # a user or a group to mention, e.g. all; empty: no mention

    def add(self, action: FixAction) -> None:
        self.counts.setdefault(row_of(action), Counter())[action.risk] += 1

    @property
    def total(self) -> int:
        return sum(sum(c.values()) for c in self.counts.values())


RISK_ICON = {Risk.CRITICAL: "🔴", Risk.HIGH: "🟠", Risk.LOW: "🟢"}
IMPACT_ICON = {Impact.HIGH: "🔴", Impact.MEDIUM: "🟠", Impact.LOW: "🟢"}
ORDER = {Risk.CRITICAL: 0, Risk.HIGH: 1, Risk.LOW: 2}
IMPACT_ORDER = {Impact.HIGH: 0, Impact.MEDIUM: 1, Impact.LOW: 2}
DONE_MARK = "✅ "


def risk_text(risk: Risk) -> str:
    return f"{RISK_ICON[risk]} {risk.value}"


def impact_text(impact: Impact) -> str:
    return f"{IMPACT_ICON[impact]} {impact.value}"


def by_severity(actions: list[FixAction]) -> list[FixAction]:
    return sorted(actions, key=lambda a: (ORDER[a.risk], IMPACT_ORDER[a.impact], a.target_name, a.summary))


def summary_message(summary: Summary) -> dict[str, object]:
    title = f"#### Security scan {scan_label(summary.run_id)} — {summary.total} fixes available"
    lines = [title + (" (dry run)" if summary.dry_run else ""), ""]
    for row in ROWS:
        counts = summary.counts.get(row, Counter())
        if sum(counts.values()):
            lines.append(f"{row}: " + ", ".join(f"{RISK_ICON[r]} {counts[r]} {r.value}" for r in RISKS if counts[r]))
    if not summary.total:
        lines.append("No fix is available.")
    lines.append("")
    lines.append(f"Waiting for an upstream fix: {summary.waiting_upstream} images · New since the last scan: "
                 f"{summary.new} · Done since the last scan: {summary.done_since} · Ignored: {summary.ignored}")
    lines.append(f"Scanned {summary.scanned} targets, {len(summary.failed)} failed."
                 + (" **Dry run:** no fix changes the system." if summary.dry_run else ""))
    lines += [f"- Scan failed: {name}" for name in summary.failed]
    if summary.mention:
        lines += ["", f"@{summary.mention}: a new critical fix needs you."]
    return {"text": "\n".join(lines)}


def button(label: str, callback_url: str, context: dict[str, object], style: str) -> dict[str, object]:
    return {"id": "".join(ch for ch in label.lower() if ch.isalnum()), "name": label, "type": "button",
            "style": style, "integration": {"url": callback_url, "context": context}}


def header(action: FixAction) -> str:
    """The name of the target first, e.g. "agent_broker — Rebuild the image …"."""
    ticked = action.status in (ActionStatus.IGNORED, ActionStatus.RESOLVED) or (
        action.kind is FixKind.MANUAL and action.status is ActionStatus.DONE)
    marked = DONE_MARK if ticked else ""
    return f"{marked}{action.target_name or '-'} — {action.summary}"


def fix_message(action: FixAction, callback_url: str = "", state: str = "") -> dict[str, object]:
    """The root post of a fix. ``state`` is the last state, e.g. "Done at …". A waiting fix has its button."""
    lines = [f"risk: {risk_text(action.risk)}, impact: {impact_text(action.impact)}, "
             f"target: {action.target_text or '-'}",
             f"info: {action.effect}" + (f" *Remark: {action.remark}*" if action.remark else "")]
    if action.manual_steps:
        lines.append("steps:")
        lines += [f"{i}. {step}" for i, step in enumerate(action.manual_steps, 1)]
    if state:
        lines += ["", f"**{state}**"]
    attachment: dict[str, object] = {"fallback": header(action), "color": RISK_COLOR[action.risk],
                                     "title": header(action), "text": "\n".join(lines)}
    context: dict[str, object] = {"action_id": action.id, "token": action.token}
    ignore = button("Ignore", callback_url, {"op": "ignore", **context}, "default")
    if action.status is ActionStatus.AWAITING:
        attachment["actions"] = [button("Approve", callback_url, {"op": "approve", **context}, "primary"), ignore]
    elif action.status is ActionStatus.MANUAL:
        attachment["actions"] = [button("Mark done", callback_url, {"op": "mark_done", **context}, "default"), ignore]
    elif action.status is ActionStatus.IGNORED:
        attachment["actions"] = [button("Unignore", callback_url, {"op": "unignore", **context}, "default")]
    return {"text": "", "attachments": [attachment]}


def superseded_message(action: FixAction, when: str) -> dict[str, object]:
    """A fix that waited and is not open any more: only its header stays."""
    attachment: dict[str, object] = {"fallback": header(action), "color": "#8e8e8e", "title": header(action),
                                     "text": f"Superseded at {when}."}
    return {"text": "", "attachments": [attachment]}


def stamp(moment: datetime | None = None) -> str:
    """A time for the messages: the local time of the host, with the zone, e.g. 2026-11-23 22:04 CET."""
    return (moment or datetime.now()).astimezone().strftime("%Y-%m-%d %H:%M %Z")


def reply(text: str) -> dict[str, object]:
    """A reply in the thread of a fix: one state change."""
    return {"text": text}


def output_reply(state: str, text: str) -> dict[str, object]:
    body = text if len(text) < 3500 else text[:3500] + "\n…"
    return {"text": f"{state}\n```\n{body}\n```"}

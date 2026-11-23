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

from .models import ActionStatus, FixAction, Impact, Risk

log = logging.getLogger(__name__)

RISK_COLOR = {Risk.CRITICAL: "#d24b4e", Risk.HIGH: "#e8a33d", Risk.LOW: "#3d7be8"}
RISKS: tuple[Risk, ...] = (Risk.CRITICAL, Risk.HIGH, Risk.LOW)
ROW_AUTO = "Automatic (runs now)"
ROW_APPROVE = "Approve (service stops briefly)"
ROW_REBOOT = "Approve (reboot needed afterwards)"
ROW_MANUAL = "Manual (steps below)"
ROWS: tuple[str, ...] = (ROW_AUTO, ROW_APPROVE, ROW_REBOOT, ROW_MANUAL)


class PostError(RuntimeError):
    pass


class Poster(ABC):
    @abstractmethod
    def post(self, payload: dict[str, object]) -> str:
        """Post one message. Give its post ID. Raise PostError."""

    @abstractmethod
    def update(self, post_id: str, payload: dict[str, object]) -> None:
        """Replace the message and its attachments. Raise PostError."""

    @abstractmethod
    def delete(self, post_id: str) -> None:
        """Delete the post. A post that is gone already is not an error. Raise PostError."""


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

    def post(self, payload: dict[str, object]) -> str:
        created = self._call("POST", "/api/v4/posts", {"channel_id": self._channel_of(), **self._body(payload)})
        post_id = created.get("id") if isinstance(created, dict) else None
        if not isinstance(post_id, str):
            raise PostError("Mattermost gave no post ID")
        return post_id

    def update(self, post_id: str, payload: dict[str, object]) -> None:
        body = self._body(payload)
        body.setdefault("props", {"attachments": []})
        self._call("PUT", f"/api/v4/posts/{urllib.parse.quote(post_id)}/patch", body)

    def delete(self, post_id: str) -> None:
        try:
            self._call("DELETE", f"/api/v4/posts/{urllib.parse.quote(post_id)}")
        except PostError as exc:
            if "HTTP 404" not in str(exc):  # a 404: it is gone already
                raise


def row_of(action: FixAction) -> str:
    """The row of the summary table for an open fix."""
    if action.status is ActionStatus.AUTO:
        return ROW_AUTO
    if action.status is ActionStatus.MANUAL:
        return ROW_MANUAL
    return ROW_REBOOT if action.impact is Impact.HIGH else ROW_APPROVE


@dataclass
class Summary:
    run_id: str
    dry_run: bool
    counts: dict[str, Counter[Risk]] = field(default_factory=dict)  # row -> number of fixes by risk
    waiting_upstream: int = 0  # images without a fix upstream
    new: int = 0  # fixes that this run found first
    done_since: int = 0  # fixes done since the last run
    scanned: int = 0
    failed: list[str] = field(default_factory=list)
    agent: list[str] = field(default_factory=list)  # what the agent changed
    notes: list[str] = field(default_factory=list)  # problems of the run

    def add(self, action: FixAction) -> None:
        self.counts.setdefault(row_of(action), Counter())[action.risk] += 1

    @property
    def total(self) -> int:
        return sum(sum(c.values()) for c in self.counts.values())


RISK_ICON = {Risk.CRITICAL: "🔴", Risk.HIGH: "🟠", Risk.LOW: "🟢"}
IMPACT_ICON = {Impact.HIGH: "🔴", Impact.MEDIUM: "🟠", Impact.LOW: "🟢"}
ORDER = {Risk.CRITICAL: 0, Risk.HIGH: 1, Risk.LOW: 2}
IMPACT_ORDER = {Impact.HIGH: 0, Impact.MEDIUM: 1, Impact.LOW: 2}


def risk_text(risk: Risk) -> str:
    return f"{RISK_ICON[risk]} {risk.value}"


def impact_text(impact: Impact) -> str:
    return f"{IMPACT_ICON[impact]} {impact.value}"


def values(action: FixAction, target: str) -> str:
    return f"risk: {risk_text(action.risk)}, impact: {impact_text(action.impact)}, target: {target or '-'}"


def by_severity(actions: list[FixAction]) -> list[FixAction]:
    return sorted(actions, key=lambda a: (ORDER[a.risk], IMPACT_ORDER[a.impact], a.summary))


def summary_message(summary: Summary) -> dict[str, object]:
    title = f"#### Security scan {summary.run_id} — {summary.total} fixes available"
    lines = [title + (" (dry run)" if summary.dry_run else ""), ""]
    for row in ROWS:
        counts = summary.counts.get(row, Counter())
        if sum(counts.values()):
            lines.append(f"{row}: " + ", ".join(f"{RISK_ICON[r]} {counts[r]} {r.value}" for r in RISKS if counts[r]))
    if not summary.total:
        lines.append("No fix is available.")
    lines.append("")
    lines.append(f"Waiting for an upstream fix: {summary.waiting_upstream} images · New since the last scan: "
                 f"{summary.new} · Done since the last scan: {summary.done_since}")
    lines.append(f"Scanned {summary.scanned} targets, {len(summary.failed)} failed."
                 + (" **Dry run:** no fix changes the system." if summary.dry_run else ""))
    for failure in summary.failed[:5]:
        lines.append(f"- Scan failed: {failure}")
    if summary.agent:
        lines.append("Agent: " + "; ".join(summary.agent[:6]) + ".")
    for note in summary.notes[:5]:
        lines.append(f"- {note}")
    return {"text": "\n".join(lines)}


def _remark(action: FixAction) -> str:
    return f" *Remark: {action.remark}*" if action.remark else ""


def _numbered(actions: list[FixAction], targets: dict[str, str], steps: bool) -> list[str]:
    lines: list[str] = []
    for number, action in enumerate(actions, 1):
        lines.append(f"{number}. **{action.summary}**")
        lines.append(f"    - {values(action, targets.get(action.id, ''))}")
        lines.append(f"    - info: {action.effect}{_remark(action)}")
        if steps and action.manual_steps:
            lines.append("    - steps:")
            lines += [f"        {i}. {step}" for i, step in enumerate(action.manual_steps, 1)]
    return lines


def auto_message(run_id: str, actions: list[FixAction], targets: dict[str, str]) -> dict[str, object]:
    if not actions:
        return {"text": f"#### Automatic fixes of {run_id}\nNone."}
    lines = [f"#### Automatic fixes of {run_id}", "These fixes run now, without an approval:", ""]
    return {"text": "\n".join(lines + _numbered(by_severity(actions), targets, steps=False))}


def button(label: str, callback_url: str, context: dict[str, object], style: str) -> dict[str, object]:
    return {"id": "".join(ch for ch in label.lower() if ch.isalnum()), "name": label, "type": "button",
            "style": style, "integration": {"url": callback_url, "context": context}}


def _steps(steps: tuple[str, ...]) -> str:
    return "\n".join(f"{i}. {step}" for i, step in enumerate(steps, 1))


def approval_message(action: FixAction, targets: str, callback_url: str) -> dict[str, object]:
    text = f"{values(action, targets)}\n\n{action.effect}{_remark(action)}"
    if action.manual_steps:
        text += "\n\nSteps:\n" + _steps(action.manual_steps)
    attachment: dict[str, object] = {
        "fallback": f"Approval needed: {action.summary}",
        "color": RISK_COLOR[action.risk],
        "title": action.summary,
        "text": text,
        "footer": f"action {action.id}",
        "actions": [button("Approve", callback_url,
                           {"op": "approve", "action_id": action.id, "token": action.token}, "primary")],
    }
    return {"text": "", "attachments": [attachment]}


def stamp(moment: datetime | None = None) -> str:
    """A time for the messages: the local time of the host, with the zone, e.g. 2026-11-23 22:04 CET."""
    return (moment or datetime.now()).astimezone().strftime("%Y-%m-%d %H:%M %Z")


def stamp_of(iso: str) -> str:
    """The stamp of an ISO 8601 time of the store."""
    return stamp(datetime.fromisoformat(iso)) if iso else "-"


def state_message(state: str, action: FixAction, when: str) -> dict[str, object]:
    """One line with the state and the time, then the summary, e.g. "Started at …" or "Superseded at …"."""
    return {"text": f"{state} at {when}.\n- {action.summary}", "attachments": []}


def queued_message(action: FixAction, user: str, when: str) -> dict[str, object]:
    return {"text": f"Queued at {when} by @{user}.\n- {action.summary}", "attachments": []}


def approve_all_message(run_id: str, actions: list[FixAction], callback_url: str) -> dict[str, object]:
    items: list[object] = [[a.id, a.token] for a in actions]
    lines = [f"#### Approvals of {run_id}", f"{len(actions)} fixes wait for an approval. Approve each one above,"
             " or all of them here:"]
    lines += [f"- {a.summary} (risk: {risk_text(a.risk)}, impact: {impact_text(a.impact)})"
              for a in by_severity(actions)]
    attachment: dict[str, object] = {
        "fallback": "Approve all",
        "text": "\n".join(lines),
        "actions": [button("Approve all", callback_url, {"op": "approve_all", "items": items}, "danger")],
    }
    return {"text": "", "attachments": [attachment]}


def manual_message(run_id: str, actions: list[FixAction], targets: dict[str, str]) -> dict[str, object]:
    lines = [f"#### Manual fixes of {run_id}", "The pipeline does not do these fixes. Follow the steps, or give them "
             "to a coding agent.", ""]
    return {"text": "\n".join(lines + _numbered(by_severity(actions), targets, steps=True))}


def result_message(action: FixAction, ok: bool, text: str, when: str) -> dict[str, object]:
    """The result replaces the message of the fix: its approval request, or its start for an automatic fix."""
    lines = [f"{'Done' if ok else 'Failed'} at {when}.", f"- {action.summary}"]
    if action.approved_by:
        lines.append(f"- approved by @{action.approved_by} at {stamp_of(action.approved_at)}")
    body = text if len(text) < 3500 else text[:3500] + "\n…"
    return {"text": "\n".join(lines) + f"\n```\n{body}\n```", "attachments": []}

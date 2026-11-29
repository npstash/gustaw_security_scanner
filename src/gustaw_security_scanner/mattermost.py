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

from .models import FIRST_STATES, ActionStatus, FixAction, Impact, Risk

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

    @abstractmethod
    def delete(self, post_id: str) -> None:
        """Delete a post. A root post takes its replies with it. Raise PostError."""

    @abstractmethod
    def permalink(self, post_id: str) -> str:
        """The link to a post for the users, or "" if the server has no site URL."""


class ApiPoster(Poster):
    """Posts as the bot through the REST API of Mattermost: it can change and delete its posts.

    ``token`` is the access token of the bot, a secret. ``channel`` is team:channel, e.g. home-ops:security-alerts.
    """

    def __init__(self, base_url: str, token: str, channel: str) -> None:
        self._base = base_url.rstrip("/")
        self._token = token
        self._channel = channel
        self._channel_id = ""
        self._site_url: str | None = None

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

    def delete(self, post_id: str) -> None:
        self._call("DELETE", f"/api/v4/posts/{urllib.parse.quote(post_id)}")

    def permalink(self, post_id: str) -> str:
        if self._site_url is None:
            try:
                found = self._call("GET", "/api/v4/config/client?format=old")
            except PostError as exc:
                log.warning("no site URL: %s", exc)
                found = None
            site = found.get("SiteURL") if isinstance(found, dict) else None
            self._site_url = site.rstrip("/") if isinstance(site, str) else ""
        if not self._site_url:
            return ""
        team = self._channel.partition(":")[0]
        return f"{self._site_url}/{urllib.parse.quote(team)}/pl/{urllib.parse.quote(post_id)}"

    def delete_own_posts(self) -> int:
        """Delete each post of the bot in the channel: the root posts first, then the other replies. Give the number."""
        me = self._call("GET", "/api/v4/users/me")
        bot = me.get("id") if isinstance(me, dict) else None
        if not isinstance(bot, str):
            raise PostError("Mattermost gave no user ID")
        roots: list[str] = []
        replies: list[tuple[str, str]] = []  # (post ID, root ID)
        page = 0
        while True:
            found = self._call("GET", f"/api/v4/channels/{self._channel_of()}/posts?page={page}&per_page=200")
            posts = found.get("posts") if isinstance(found, dict) else None
            if not isinstance(posts, dict) or not posts:
                break
            for post in posts.values():
                if isinstance(post, dict) and post.get("user_id") == bot and isinstance(post.get("id"), str):
                    root = post.get("root_id")
                    if isinstance(root, str) and root:
                        replies.append((post["id"], root))
                    else:
                        roots.append(post["id"])
            page += 1
        for post_id in roots:
            self.delete(post_id)
        own = set(roots)
        rest = [post_id for post_id, root in replies if root not in own]
        for post_id in rest:
            self.delete(post_id)
        return len(roots) + len(rest)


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
    items: dict[str, list[FixAction]] = field(default_factory=dict)  # row -> the fixes that wait, for the lists
    not_posted: dict[str, int] = field(default_factory=dict)  # approve or manual -> the fixes over the limit
    limits: dict[str, int] = field(default_factory=dict)  # approve or manual -> the limit

    def add(self, action: FixAction) -> None:
        row = row_of(action)
        self.counts.setdefault(row, Counter())[action.risk] += 1
        if row != ROW_AUTO:
            self.items.setdefault(row, []).append(action)

    @property
    def total(self) -> int:
        return sum(sum(c.values()) for c in self.counts.values())


RISK_ICON = {Risk.CRITICAL: "🔴", Risk.HIGH: "🟠", Risk.LOW: "🟢"}
IMPACT_ICON = {Impact.HIGH: "🔴", Impact.MEDIUM: "🟠", Impact.LOW: "🟢"}
ORDER = {Risk.CRITICAL: 0, Risk.HIGH: 1, Risk.LOW: 2}
IMPACT_ORDER = {Impact.HIGH: 0, Impact.MEDIUM: 1, Impact.LOW: 2}
DONE_MARK = "✅ "
FAILED_MARK = "❗ "
DRY_MARK = "[dry run] "
SUPERSEDED_COLOR = "#8e8e8e"


@dataclass(frozen=True)
class Button:
    label: str
    op: str  # the operation of the approval listener
    style: str = "default"


APPROVE = Button("Approve", "approve", "primary")
MARK_DONE = Button("Mark done", "mark_done")
IGNORE = Button("Ignore", "ignore")
UNIGNORE = Button("Unignore", "unignore")


@dataclass(frozen=True)
class StateView:
    """How the root post shows a state: the mark before the header, the colour, and the buttons."""

    mark: str = ""
    color: str = ""  # empty: the colour of the risk
    buttons: tuple[Button, ...] = ()


STATE_VIEWS: dict[ActionStatus, StateView] = {
    ActionStatus.AWAITING: StateView(buttons=(APPROVE, IGNORE)),
    ActionStatus.MANUAL: StateView(buttons=(MARK_DONE, IGNORE)),
    ActionStatus.IGNORED: StateView(mark=DONE_MARK, buttons=(UNIGNORE,)),
    ActionStatus.DONE: StateView(mark=DONE_MARK),
    ActionStatus.RESOLVED: StateView(mark=DONE_MARK),
    ActionStatus.FAILED: StateView(mark=FAILED_MARK),
    ActionStatus.SUPERSEDED: StateView(color=SUPERSEDED_COLOR),
}
NO_VIEW = StateView()
OUTPUT_LIMIT = 3500


def risk_text(risk: Risk) -> str:
    return f"{RISK_ICON[risk]} {risk.value}"


def impact_text(impact: Impact) -> str:
    return f"{IMPACT_ICON[impact]} {impact.value}"


def by_severity(actions: list[FixAction]) -> list[FixAction]:
    return sorted(actions, key=lambda a: (ORDER[a.risk], IMPACT_ORDER[a.impact], a.target_name, a.summary))


def _link_text(text: str) -> str:
    return text.replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")


def summary_item(action: FixAction, link: str) -> str:
    """One fix of a list: the risk, and the header as a link to its post."""
    title = header(action)
    return f"- {risk_text(action.risk)} " + (f"[{_link_text(title)}]({link})" if link else title)


def summary_message(summary: Summary, links: dict[str, str] | None = None) -> dict[str, object]:
    """The summary. ``links``: the post link of each fix (action ID -> URL); a fix without a link has a plain title."""
    links = links or {}
    title = f"#### Security scan {scan_label(summary.run_id)} — {summary.total} fixes available"
    lines = [title + (" (dry run)" if summary.dry_run else ""), ""]
    for row in ROWS:
        counts = summary.counts.get(row, Counter())
        if sum(counts.values()):
            lines.append(f"{row}: " + ", ".join(f"{RISK_ICON[r]} {counts[r]} {r.value}" for r in RISKS if counts[r]))
            lines += [summary_item(a, links.get(a.id, "")) for a in by_severity(summary.items.get(row, []))]
    if not summary.total:
        lines.append("No fix is available.")
    lines.append("")
    lines.append(f"Waiting for an upstream fix: {summary.waiting_upstream} images · New since the last scan: "
                 f"{summary.new} · Done since the last scan: {summary.done_since} · Ignored: {summary.ignored}")
    lines.append(f"Scanned {summary.scanned} targets, {len(summary.failed)} failed."
                 + (" **Dry run:** no fix changes the system." if summary.dry_run else ""))
    over = [f"{count} {kind}" for kind, count in summary.not_posted.items() if count]
    if over:
        limits = ", ".join(f"{kind} {summary.limits.get(kind, 0)}"
                           for kind, count in summary.not_posted.items() if count)
        lines.append(f"Not posted (limit {limits}): " + ", ".join(over) + ". A later scan posts them.")
    lines += [f"- Scan failed: {name}" for name in summary.failed]
    if summary.mention:
        lines += ["", f"@{summary.mention}: a new critical fix needs you."]
    return {"text": "\n".join(lines)}


def button(item: Button, callback_url: str, context: dict[str, object]) -> dict[str, object]:
    return {"id": "".join(ch for ch in item.label.lower() if ch.isalnum()), "name": item.label, "type": "button",
            "style": item.style, "integration": {"url": callback_url, "context": {"op": item.op, **context}}}


def header(action: FixAction) -> str:
    """The name of the target first, e.g. "agent_broker — Rebuild the image …". A mark shows the end state."""
    mark = STATE_VIEWS.get(action.status, NO_VIEW).mark
    return f"{mark}{DRY_MARK if action.dry else ''}{action.target_name or '-'} — {action.summary}"


def description(action: FixAction) -> str:
    """Risk, impact, target, information and, for a manual fix, the steps."""
    lines = [f"risk: {risk_text(action.risk)}, impact: {impact_text(action.impact)}, "
             f"target: {action.target_text or '-'}",
             f"info: {action.effect}" + (f" *Remark: {action.remark}*" if action.remark else "")]
    if action.manual_steps:
        lines.append("steps:")
        lines += [f"{i}. {step}" for i, step in enumerate(action.manual_steps, 1)]
    return "\n".join(lines)


def status_text(action: FixAction, line: str) -> str:
    """The status line of a fix. A dry fix gets "(dry run)" before the last full stop."""
    if not action.dry:
        return line
    base = line[:-1] if line.endswith(".") else line
    return f"{base} (dry run)."


def fix_message(action: FixAction, callback_url: str = "") -> dict[str, object]:
    """The root post of a fix: the header, the approval line, the status line, and the description in a first state.

    A fix that waits has its buttons.
    """
    lines = [f"**{line}**" for line in (action.approved_line, action.status_line) if line]
    if action.status in FIRST_STATES:
        lines.append(description(action))
    view = STATE_VIEWS.get(action.status, NO_VIEW)
    attachment: dict[str, object] = {"fallback": header(action), "color": view.color or RISK_COLOR[action.risk],
                                     "title": header(action), "text": "\n".join(lines)}
    context: dict[str, object] = {"action_id": action.id, "token": action.token}
    if view.buttons:
        attachment["actions"] = [button(item, callback_url, context) for item in view.buttons]
    return {"text": "", "attachments": [attachment]}


def stamp(moment: datetime | None = None) -> str:
    """A time for the messages: the local time of the host, with the zone, e.g. 2026-11-23 22:04 CET."""
    return (moment or datetime.now()).astimezone().strftime("%Y-%m-%d %H:%M %Z")


def description_reply(action: FixAction) -> dict[str, object]:
    """The reply that keeps the description after the fix left its first state."""
    return {"text": description(action)}


def _block(title: str, text: str) -> dict[str, object]:
    body = text if len(text) < OUTPUT_LIMIT else text[:OUTPUT_LIMIT] + "\n…"
    return {"text": f"{title}\n```\n{body}\n```"}


def commands_reply(commands: list[str]) -> dict[str, object]:
    """The reply with the commands of a fix, one in each line, when the fix starts."""
    return _block("Commands:", "\n".join(commands))


def output_reply(text: str) -> dict[str, object]:
    """The reply with the output of a fix, when the fix ends."""
    return _block("Output:", text)

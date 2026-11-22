"""The Mattermost messages of the pipeline, posted through the incoming webhook. The hook URL is a secret: it never
goes into a log or a message."""
from __future__ import annotations

import json
import logging
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field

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
    def post(self, payload: dict[str, object]) -> None:
        """Post one message. Raise PostError if Mattermost refuses it."""


def hook_url(vault_url: str, base_url: str) -> str:
    """The hook URL with the scheme and the host of base_url, e.g. http://mattermost:8065/hooks/<id>."""
    parts = urllib.parse.urlsplit(vault_url)
    base = urllib.parse.urlsplit(base_url)
    if not parts.path.startswith("/hooks/") or not base.scheme or not base.netloc:
        raise PostError("the hook URL or mattermost.base_url is not valid")
    return urllib.parse.urlunsplit((base.scheme, base.netloc, parts.path, "", ""))


class WebhookPoster(Poster):
    def __init__(self, url: str) -> None:
        self._url = url

    def post(self, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode()
        request = urllib.request.Request(self._url, data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                response.read()
        except urllib.error.HTTPError as exc:
            raise PostError(f"Mattermost refused the message: HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError) as exc:
            raise PostError(f"Mattermost is not reachable: {type(exc).__name__}") from None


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
    still_waiting: int = 0  # fixes that wait for an approval from an earlier run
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


def summary_message(summary: Summary) -> dict[str, object]:
    title = f"#### Security scan {summary.run_id} — {summary.total} fixes available"
    lines = [title + (" (dry run)" if summary.dry_run else ""), "",
             "| How | critical | high | low | total |", "|---|---:|---:|---:|---:|"]
    for row in ROWS:
        counts = summary.counts.get(row, Counter())
        lines.append(f"| {row} | " + " | ".join(str(counts[r]) for r in RISKS) + f" | {sum(counts.values())} |")
    lines.append("")
    lines.append(f"Waiting for an upstream fix: {summary.waiting_upstream} images · New since the last scan: "
                 f"{summary.new} · Still waiting for approval: {summary.still_waiting} · Done since the last scan: "
                 f"{summary.done_since}")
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


def auto_message(run_id: str, actions: list[FixAction], targets: dict[str, str]) -> dict[str, object]:
    if not actions:
        return {"text": f"#### Automatic fixes of {run_id}\nNone."}
    lines = [f"#### Automatic fixes of {run_id}", "These fixes run now, without an approval:", "",
             "| Risk | Impact | Target | Fix |", "|---|---|---|---|"]
    lines += [f"| {a.risk.value} | {a.impact.value} | {targets.get(a.id, '')} | {a.summary}. {a.effect}{_remark(a)} |"
              for a in actions]
    return {"text": "\n".join(lines)}


def button(label: str, callback_url: str, context: dict[str, object], style: str) -> dict[str, object]:
    return {"id": "".join(ch for ch in label.lower() if ch.isalnum()), "name": label, "type": "button",
            "style": style, "integration": {"url": callback_url, "context": context}}


def _steps(steps: tuple[str, ...]) -> str:
    return "\n".join(f"{i}. {step}" for i, step in enumerate(steps, 1))


def approval_message(action: FixAction, targets: str, callback_url: str) -> dict[str, object]:
    fields: list[dict[str, object]] = [
        {"short": True, "title": "Risk", "value": action.risk.value},
        {"short": True, "title": "Impact", "value": action.impact.value},
        {"short": False, "title": "Target", "value": targets or "-"},
    ]
    text = action.effect + _remark(action)
    if action.manual_steps:
        text += "\n\nSteps:\n" + _steps(action.manual_steps)
    attachment: dict[str, object] = {
        "fallback": f"Approval needed: {action.summary}",
        "color": RISK_COLOR[action.risk],
        "title": action.summary,
        "text": text,
        "fields": fields,
        "footer": f"action {action.id}",
        "actions": [button("Approve", callback_url,
                           {"op": "approve", "action_id": action.id, "token": action.token}, "primary")],
    }
    return {"text": "", "attachments": [attachment]}


def approve_all_message(run_id: str, actions: list[FixAction], callback_url: str) -> dict[str, object]:
    items: list[object] = [[a.id, a.token] for a in actions]
    lines = [f"#### Approvals of {run_id}", f"{len(actions)} fixes wait for an approval. Approve each one above,"
             " or all of them here:"]
    lines += [f"- {a.risk.value} risk, {a.impact.value} impact: {a.summary}" for a in actions]
    attachment: dict[str, object] = {
        "fallback": "Approve all",
        "text": "\n".join(lines),
        "actions": [button("Approve all", callback_url, {"op": "approve_all", "items": items}, "danger")],
    }
    return {"text": "", "attachments": [attachment]}


def manual_message(run_id: str, actions: list[FixAction], targets: dict[str, str]) -> dict[str, object]:
    lines = [f"#### Manual fixes of {run_id}", "The pipeline does not do these fixes. Follow the steps, or give them "
             "to a coding agent.", ""]
    for action in actions:
        lines.append(f"**{action.summary}** — {action.risk.value} risk, {action.impact.value} impact. "
                     f"Target: {targets.get(action.id, '')}.{_remark(action)}")
        lines.append(action.effect)
        if action.manual_steps:
            lines.append(_steps(action.manual_steps))
        lines.append("")
    return {"text": "\n".join(lines)}


def result_message(action: FixAction, ok: bool, text: str) -> dict[str, object]:
    state = "done" if ok else "FAILED"
    body = text if len(text) < 3500 else text[:3500] + "\n…"
    return {"text": f"Fix {action.id} {state}: {action.summary}\n```\n{body}\n```"}

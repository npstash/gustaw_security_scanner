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

from .models import FixAction, Impact, Risk

log = logging.getLogger(__name__)

RISK_COLOR = {Risk.CRITICAL: "#d24b4e", Risk.HIGH: "#e8a33d", Risk.LOW: "#3d7be8"}
NO_FIX = "no fix"
NOT_PLANNED = "not planned"
COLUMNS: tuple[str, ...] = (Impact.LOW.value, Impact.MEDIUM.value, Impact.HIGH.value, NO_FIX, NOT_PLANNED)
ROWS: tuple[Risk, ...] = (Risk.CRITICAL, Risk.HIGH, Risk.LOW)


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


Matrix = dict[Risk, Counter[str]]


def table(matrix: Matrix) -> str:
    head = "| Risk \\ Impact | " + " | ".join(COLUMNS) + " | total |"
    rule = "|---|" + "---:|" * (len(COLUMNS) + 1)
    lines = [head, rule]
    for risk in ROWS:
        counts = matrix.get(risk, Counter())
        lines.append(f"| **{risk.value}** | " + " | ".join(str(counts[c]) for c in COLUMNS)
                     + f" | {sum(counts[c] for c in COLUMNS)} |")
    totals = [sum(matrix.get(r, Counter())[c] for r in ROWS) for c in COLUMNS]
    lines.append("| total | " + " | ".join(str(t) for t in totals) + f" | {sum(totals)} |")
    return "\n".join(lines)


def summary_message(run_id: str, matrix: Matrix, scanned: list[str], failed: list[str], notes: list[str],
                    dry_run: bool) -> dict[str, object]:
    text = [f"#### Security scan {run_id}", "Findings by risk and by the impact of their fix:", "", table(matrix), ""]
    text.append(f"Scanned: {len(scanned)} targets." + (" **Dry run:** no fix changes the system." if dry_run else ""))
    if failed:
        text.append("**Scan failed:** " + "; ".join(failed))
    for note in notes[:10]:
        text.append(f"- {note}")
    return {"text": "\n".join(text)}


def _row(action: FixAction, severities: str, targets: str) -> str:
    return f"| {action.risk.value} | {severities} | {targets} | {action.impact.value} | {action.summary} — {action.effect} |"


def auto_message(run_id: str, actions: list[FixAction], severities: dict[str, str], targets: dict[str, str]
                 ) -> dict[str, object]:
    if not actions:
        return {"text": f"#### Automatic fixes of {run_id}\nNone."}
    lines = [f"#### Automatic fixes of {run_id}", "These fixes run now, without an approval:", "",
             "| Risk | Severity | Target | Impact | Fix |", "|---|---|---|---|---|"]
    lines += [_row(a, severities.get(a.id, ""), targets.get(a.id, "")) for a in actions]
    return {"text": "\n".join(lines)}


def button(label: str, callback_url: str, context: dict[str, object], style: str) -> dict[str, object]:
    return {"id": "".join(ch for ch in label.lower() if ch.isalnum()), "name": label, "type": "button",
            "style": style, "integration": {"url": callback_url, "context": context}}


def approval_message(action: FixAction, severities: str, targets: str, callback_url: str) -> dict[str, object]:
    fields: list[dict[str, object]] = [
        {"short": True, "title": "Risk", "value": action.risk.value},
        {"short": True, "title": "Impact", "value": action.impact.value},
        {"short": True, "title": "Severity", "value": severities or "-"},
        {"short": True, "title": "Target", "value": targets or "-"},
    ]
    text = action.effect
    if action.manual_steps:
        text += "\n\nManual steps:\n" + "\n".join(f"{i}. {s}" for i, s in enumerate(action.manual_steps, 1))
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
    lines += [f"- {a.impact.value} impact, {a.risk.value} risk: {a.summary}" for a in actions]
    attachment: dict[str, object] = {
        "fallback": "Approve all",
        "text": "\n".join(lines),
        "actions": [button("Approve all", callback_url, {"op": "approve_all", "items": items}, "danger")],
    }
    return {"text": "", "attachments": [attachment]}


def manual_message(run_id: str, actions: list[FixAction], severities: dict[str, str], targets: dict[str, str]
                   ) -> dict[str, object]:
    lines = [f"#### Manual fixes of {run_id}", "The pipeline cannot do these fixes:", ""]
    for action in actions:
        lines.append(f"- **{action.risk.value} risk** ({severities.get(action.id, '')}), {targets.get(action.id, '')}:"
                     f" {action.summary}. {action.effect}")
        lines += [f"    {i}. {s}" for i, s in enumerate(action.manual_steps, 1)]
    return {"text": "\n".join(lines)}


def result_message(action: FixAction, ok: bool, text: str) -> dict[str, object]:
    state = "done" if ok else "FAILED"
    body = text if len(text) < 3500 else text[:3500] + "\n…"
    return {"text": f"Fix {action.id} {state}: {action.summary}\n```\n{body}\n```"}

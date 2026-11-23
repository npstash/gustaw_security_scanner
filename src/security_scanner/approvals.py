"""The listener of the Mattermost buttons: Approve and Approve all.

Mattermost posts the context of the button and the user name. The listener accepts a request only if the token
of each action matches, and the user is an approver. Mattermost does not show the context of a button to the
users, so a token is known only to this service and to Mattermost.
"""
from __future__ import annotations

import hmac
import json
import logging
import threading
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .jsonutil import as_dict, as_list, as_str
from .mattermost import PostError, Poster, queued_message, stamp
from .models import ActionStatus, FixAction
from .store import Store

log = logging.getLogger(__name__)

PATH = "/mattermost/action"
MAX_BODY = 64 * 1024


class Approvals:
    def __init__(self, store: Store, approvers: tuple[str, ...], wake: Callable[[], None], poster: Poster,
                 order: threading.Lock, later: Callable[[Callable[[], None]], None] | None = None) -> None:
        """``order`` is the lock of the fix posts of the pipeline: a fix starts only after its post says Queued."""
        self._store = store
        self._approvers = approvers
        self._wake = wake
        self._poster = poster
        self._order = order
        self._later = later or _thread  # posts change after the reply to Mattermost

    def handle(self, body: bytes) -> tuple[int, dict[str, object]]:
        """The HTTP status and the JSON reply to Mattermost."""
        try:
            request = as_dict(json.loads(body), "request")
            user = as_str(request.get("user_name", ""), "user_name")
            clicked = as_str(request.get("post_id", ""), "post_id")
            context = as_dict(request.get("context"), "context")
            op = as_str(context.get("op"), "op")
            if op == "approve":
                items = [(as_str(context.get("action_id"), "action_id"), as_str(context.get("token"), "token"))]
            elif op == "approve_all":
                items = [_pair(item) for item in as_list(context.get("items"), "items")]
            else:
                return 400, {"ephemeral_text": "Unknown operation."}
        except (ValueError, json.JSONDecodeError):
            return 400, {"ephemeral_text": "The request is not valid."}
        if user not in self._approvers:
            log.warning("approval refused: %r is not an approver", user)
            return 200, {"ephemeral_text": f"{user} cannot approve fixes."}
        self._order.acquire()  # _queued releases it
        try:
            return self._approve(items, user, op, clicked)
        except BaseException:
            self._order.release()
            raise

    def _approve(self, items: list[tuple[str, str]], user: str, op: str, clicked: str) -> tuple[int, dict[str, object]]:
        approved: list[FixAction] = []
        skipped: list[str] = []
        for action_id, token in items:
            action = self._store.get(action_id)
            if action is None or not action.token or not hmac.compare_digest(action.token, token):
                log.warning("approval refused: a token does not match (action %s)", action_id[:40])
                self._order.release()
                return 403, {"ephemeral_text": "The approval is not valid."}
            if self._store.transition(action_id, (ActionStatus.AWAITING,), ActionStatus.APPROVED, approved_by=user):
                approved.append(action)
            else:
                skipped.append(f"{action.summary} ({action.status.value})")
        when = stamp()
        if approved:
            log.info("%s approved %d fixes", user, len(approved))
        text = f"{len(approved)} fix(es) queued." + (" Not changed: " + "; ".join(skipped) if skipped else "")
        # The worker starts only after the requests say Queued: a later Started must not be overwritten.
        self._later(lambda: self._queued(approved, user, when, clicked if op == "approve_all" else ""))
        return 200, {"ephemeral_text": text}

    def _queued(self, approved: list[FixAction], user: str, when: str, approve_all: str) -> None:
        """Each approved request says Queued. After Approve all, its message (approve_all) goes away."""
        try:
            self._post_queued(approved, user, when, approve_all)
        finally:
            self._order.release()
        if approved:
            self._wake()

    def _post_queued(self, approved: list[FixAction], user: str, when: str, approve_all: str) -> None:
        for action in approved:
            if action.post_id:
                try:
                    self._poster.update(action.post_id, queued_message(action, user, when))
                except PostError as exc:
                    log.error("post: %s", exc)
        if approve_all:
            try:
                self._poster.delete(approve_all)
                self._store.forget_run_post(approve_all)
            except PostError as exc:
                log.error("post: %s", exc)


def _thread(work: Callable[[], None]) -> None:
    threading.Thread(target=work, name="approvals", daemon=True).start()


def _pair(item: object) -> tuple[str, str]:
    values = as_list(item, "item")
    if len(values) != 2:
        raise ValueError("item: expected [id, token]")
    return as_str(values[0], "id"), as_str(values[1], "token")


def serve(approvals: Approvals, host: str, port: int) -> ThreadingHTTPServer:
    """Start the listener in a daemon thread."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - the name of the http.server API
            if self.path != PATH:
                self._reply(404, {"ephemeral_text": "Not found."})
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > MAX_BODY:
                self._reply(400, {"ephemeral_text": "The request is not valid."})
                return
            status, reply = approvals.handle(self.rfile.read(length))
            self._reply(status, reply)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/health":
                self._reply(200, {"status": "ok"})
            else:
                self._reply(404, {})

        def _reply(self, status: int, reply: dict[str, object]) -> None:
            data = json.dumps(reply).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - the name of the API
            log.debug("http: " + format, *args)

    server = ThreadingHTTPServer((host, port), Handler)
    threading.Thread(target=server.serve_forever, name="approvals", daemon=True).start()
    log.info("approval listener on %s:%d%s", host, port, PATH)
    return server

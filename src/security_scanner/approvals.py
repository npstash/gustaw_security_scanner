"""The listener of the Mattermost buttons: Approve, Mark done of a manual fix, Ignore and Unignore.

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

from .jsonutil import as_dict, as_str
from .fixposts import FixPosts
from .mattermost import stamp
from .models import ActionStatus, FixKind
from .store import Store

log = logging.getLogger(__name__)

PATH = "/mattermost/action"
MAX_BODY = 64 * 1024
OPEN = (ActionStatus.AWAITING, ActionStatus.MANUAL)
# The button -> the statuses before, the status after, and the status line. Unignore puts the fix back into its
# first state: it has no status line.
OPS: dict[str, tuple[tuple[ActionStatus, ...], ActionStatus | None, str]] = {
    "approve": ((ActionStatus.AWAITING,), ActionStatus.APPROVED, "Approved at {when} by {user}."),
    "mark_done": ((ActionStatus.MANUAL,), ActionStatus.DONE, "Marked done at {when} by {user}."),
    "ignore": (OPEN, ActionStatus.IGNORED, "Marked to ignore at {when} by {user}."),
    "unignore": ((ActionStatus.IGNORED,), None, ""),
}


class Approvals:
    def __init__(self, store: Store, approvers: tuple[str, ...], wake: Callable[[], None], posts: FixPosts,
                 order: threading.Lock, later: Callable[[Callable[[], None]], None] | None = None) -> None:
        """``order`` is the lock of the fix posts of the pipeline: a fix starts only after its state Queued."""
        self._store = store
        self._approvers = approvers
        self._wake = wake
        self._posts = posts
        self._order = order
        self._later = later or _thread  # posts change after the reply to Mattermost

    def handle(self, body: bytes) -> tuple[int, dict[str, object]]:
        """The HTTP status and the JSON reply to Mattermost."""
        try:
            request = as_dict(json.loads(body), "request")
            user = as_str(request.get("user_name", ""), "user_name")
            context = as_dict(request.get("context"), "context")
            op = as_str(context.get("op"), "op")
            action_id = as_str(context.get("action_id"), "action_id")
            token = as_str(context.get("token"), "token")
        except (ValueError, json.JSONDecodeError):
            return 400, {"ephemeral_text": "The request is not valid."}
        if op not in OPS:
            return 400, {"ephemeral_text": "Unknown operation."}
        if user not in self._approvers:
            log.warning("click refused: %r is not an approver", user)
            return 200, {"ephemeral_text": f"{user} cannot approve fixes."}
        action = self._store.get(action_id)
        if action is None or not action.token or not hmac.compare_digest(action.token, token):
            log.warning("click refused: a token does not match (action %s)", action_id[:40])
            return 403, {"ephemeral_text": "The request is not valid."}
        old, new, _ = OPS[op]
        self._order.acquire()  # _changed releases it
        try:
            if new is None:
                first = ActionStatus.MANUAL if action.kind is FixKind.MANUAL else ActionStatus.AWAITING
                changed = self._store.reset(action_id, ActionStatus.IGNORED, first)
            else:
                changed = self._store.transition(action_id, old, new, approved_by=user)
        except BaseException:
            self._order.release()
            raise
        if not changed:
            self._order.release()
            return 200, {"ephemeral_text": f"Not changed: the fix is {action.status.value}."}
        log.info("%s: %s by %s", op, action_id, user)
        when = stamp()
        description_post_id = action.description_post_id
        self._later(lambda: self._changed(action_id, op, user, when, description_post_id))
        return 200, {"ephemeral_text": f"{new.value.capitalize()}." if new is not None else "Unignored."}

    def _changed(self, action_id: str, op: str, user: str, when: str, description_post_id: str) -> None:
        """The state changes of the click on the post of the fix. Then the worker can start."""
        try:
            if op == "unignore":
                self._posts.reopened(action_id, description_post_id)
                return
            self._posts.change(action_id, OPS[op][2].format(when=when, user=user), approval=op == "approve")
            if op == "approve":
                self._posts.change(action_id, f"Queued at {when}.")
        finally:
            self._order.release()
        if op == "approve":
            self._wake()


def _thread(work: Callable[[], None]) -> None:
    threading.Thread(target=work, name="approvals", daemon=True).start()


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

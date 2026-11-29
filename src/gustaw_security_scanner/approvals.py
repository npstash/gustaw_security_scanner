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
from abc import ABC, abstractmethod
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .jsonutil import as_dict, as_str
from .fixposts import FixPosts
from .mattermost import stamp
from .models import ActionStatus, FixAction, FixKind
from .store import Store

log = logging.getLogger(__name__)

PATH = "/mattermost/action"
MAX_BODY = 64 * 1024


class Operation(ABC):
    """The operation of one button. ``apply`` changes the store; ``show`` changes the posts after the reply."""

    @abstractmethod
    def apply(self, store: Store, action: FixAction, user: str) -> bool:
        """Change the status. False if the fix is not in a state for this operation."""

    @abstractmethod
    def show(self, posts: FixPosts, action: FixAction, user: str, when: str) -> None:
        """Show the change on the post of the fix. ``action`` is the fix before the change."""

    @abstractmethod
    def reply(self) -> str:
        """The short reply to the user who clicked."""

    wakes_worker = False  # true: the worker can start the fix


class Transition(Operation):
    """A change from one of the statuses ``before`` to ``after``, with a status line."""

    def __init__(self, before: tuple[ActionStatus, ...], after: ActionStatus, line: str,
                 approval: bool = False) -> None:
        self._before = before
        self._after = after
        self._line = line
        self._approval = approval

    def apply(self, store: Store, action: FixAction, user: str) -> bool:
        return store.transition(action.id, self._before, self._after, approved_by=user)

    def show(self, posts: FixPosts, action: FixAction, user: str, when: str) -> None:
        posts.change(action.id, self._line.format(when=when, user=user), approval=self._approval)

    def reply(self) -> str:
        return f"{self._after.value.capitalize()}."


class Approve(Transition):
    """The approval: the approval line, then Queued. The worker can start the fix."""

    wakes_worker = True

    def __init__(self) -> None:
        super().__init__((ActionStatus.AWAITING,), ActionStatus.APPROVED, "Approved at {when} by {user}.", True)

    def show(self, posts: FixPosts, action: FixAction, user: str, when: str) -> None:
        super().show(posts, action, user, when)
        posts.change(action.id, f"Queued at {when}.")


class Unignore(Operation):
    """Put an ignored fix back into its first state, with its description and its buttons."""

    def apply(self, store: Store, action: FixAction, user: str) -> bool:
        first = ActionStatus.MANUAL if action.kind is FixKind.MANUAL else ActionStatus.AWAITING
        return store.reset(action.id, ActionStatus.IGNORED, first)

    def show(self, posts: FixPosts, action: FixAction, user: str, when: str) -> None:
        posts.reopened(action.id, action.description_post_id)

    def reply(self) -> str:
        return "Unignored."


OPEN = (ActionStatus.AWAITING, ActionStatus.MANUAL)
OPERATIONS: dict[str, Operation] = {
    "approve": Approve(),
    "mark_done": Transition((ActionStatus.MANUAL,), ActionStatus.DONE, "Marked done at {when} by {user}."),
    "ignore": Transition(OPEN, ActionStatus.IGNORED, "Marked to ignore at {when} by {user}."),
    "unignore": Unignore(),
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
            name = as_str(context.get("op"), "op")
            action_id = as_str(context.get("action_id"), "action_id")
            token = as_str(context.get("token"), "token")
        except (ValueError, json.JSONDecodeError):
            return 400, {"ephemeral_text": "The request is not valid."}
        operation = OPERATIONS.get(name)
        if operation is None:
            return 400, {"ephemeral_text": "Unknown operation."}
        if user not in self._approvers:
            log.warning("click refused: %r is not an approver", user)
            return 200, {"ephemeral_text": f"{user} cannot approve fixes."}
        action = self._store.get(action_id)
        if action is None or not action.token or not hmac.compare_digest(action.token, token):
            log.warning("click refused: a token does not match (action %s)", action_id[:40])
            return 403, {"ephemeral_text": "The request is not valid."}
        self._order.acquire()  # _changed releases it
        try:
            changed = operation.apply(self._store, action, user)
        except BaseException:
            self._order.release()
            raise
        if not changed:
            self._order.release()
            return 200, {"ephemeral_text": f"Not changed: the fix is {action.status.value}."}
        log.info("%s: %s by %s", name, action_id, user)
        when = stamp()
        self._later(lambda: self._changed(operation, action, user, when))
        return 200, {"ephemeral_text": operation.reply()}

    def _changed(self, operation: Operation, action: FixAction, user: str, when: str) -> None:
        """Show the change on the post of the fix. Then the worker can start."""
        try:
            operation.show(self._posts, action, user, when)
        finally:
            self._order.release()
        if operation.wakes_worker:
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

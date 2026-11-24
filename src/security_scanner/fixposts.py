"""The root post and the thread of each fix.

The root post shows the header, the approval line, one status line with the last other state change, and the
description while the fix is in a first state. The thread has only these replies: the description when the fix leaves its first state, the
commands when it starts, and the output when it ends. A refused post goes to the log; the state does not change.
"""
from __future__ import annotations

import logging

from .mattermost import PostError, Poster, description_reply, fix_message, status_text
from .models import FIRST_STATES, FixAction
from .store import Store

log = logging.getLogger(__name__)


class FixPosts:
    def __init__(self, store: Store, poster: Poster, callback_url: str) -> None:
        self._store = store
        self._poster = poster
        self._callback_url = callback_url

    def post(self, payload: dict[str, object], root_id: str = "") -> str:
        """Post a message or a reply. Its post ID, or "" if Mattermost refused it."""
        try:
            return self._poster.post(payload, root_id)
        except PostError as exc:
            log.error("post: %s", exc)
            return ""

    def update(self, post_id: str, payload: dict[str, object]) -> None:
        try:
            self._poster.update(post_id, payload)
        except PostError as exc:
            log.error("post: %s", exc)

    def permalink(self, post_id: str) -> str:
        return self._poster.permalink(post_id)

    def delete(self, post_id: str) -> None:
        try:
            self._poster.delete(post_id)
        except PostError as exc:
            log.error("delete: %s", exc)

    def publish(self, action: FixAction) -> None:
        """The root post of a new fix."""
        post_id = self.post(fix_message(action, self._callback_url))
        if post_id:
            self._store.set_post(action.id, post_id)

    def change(self, action_id: str, line: str, *replies: dict[str, object], approval: bool = False) -> None:
        """A state change: the status line, the description reply after the first state, other replies, the root post.

        ``approval``: the line goes into the approval line, which stays above the status line. Call it after the
        status changed in the store.
        """
        action = self._store.get(action_id)
        if action is None or not action.post_id:
            return
        self._store.set_status_line(action_id, status_text(action, line), approval)
        if action.status not in FIRST_STATES and not action.description_post_id:
            reply_id = self.post(description_reply(action), action.post_id)
            if reply_id:
                self._store.set_description_post(action_id, reply_id)
        for reply in replies:
            self.post(reply, action.post_id)
        self._refresh(action_id)

    def reopened(self, action_id: str, description_post_id: str) -> None:
        """After Unignore: delete the description reply, and show the fix in its first state again."""
        if description_post_id:
            self.delete(description_post_id)
        self._refresh(action_id)

    def _refresh(self, action_id: str) -> None:
        action = self._store.get(action_id)
        if action is not None and action.post_id:
            self.update(action.post_id, fix_message(action, self._callback_url))

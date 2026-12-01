"""Per-sender sliding-window conversation memory."""

from __future__ import annotations

from collections import deque
from threading import Lock
from typing import Literal

ChatRole = Literal["user", "assistant"]


class WindowBufferMemory:
    """Thread-safe window buffer memory keyed by `sender_id`.

    Stores up to `window_length` recent interaction turns (each turn = 1 user + 1 assistant message).
    """

    def __init__(self, window_length: int = 4) -> None:
        if window_length < 0:
            raise ValueError("window_length must be >= 0")
        self.window_length = window_length
        self._lock = Lock()
        self._sessions: dict[str, deque[tuple[str, str]]] = {}

    def get_messages(self, sender_id: str) -> list[dict[str, str]]:
        """Return recent user/assistant turns formatted as OpenAI/Groq chat messages."""
        if self.window_length == 0:
            return []
        with self._lock:
            turns = list(self._sessions.get(sender_id, ()))
        messages: list[dict[str, str]] = []
        for user_text, assistant_text in turns:
            messages.append({"role": "user", "content": user_text})
            messages.append({"role": "assistant", "content": assistant_text})
        return messages

    def add_turn(self, sender_id: str, user_text: str, assistant_text: str) -> None:
        """Append a completed user/assistant exchange for `sender_id`."""
        if self.window_length == 0:
            return
        with self._lock:
            buf = self._sessions.get(sender_id)
            if buf is None:
                buf = deque(maxlen=self.window_length)
                self._sessions[sender_id] = buf
            buf.append((user_text, assistant_text))

    def clear(self, sender_id: str | None = None) -> None:
        """Clear memory for one sender or all senders."""
        with self._lock:
            if sender_id is None:
                self._sessions.clear()
            else:
                self._sessions.pop(sender_id, None)

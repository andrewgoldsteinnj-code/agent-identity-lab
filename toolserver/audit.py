"""Audit log: one JSON line per tool call, allowed or denied.

Each line holds time (ISO-8601 UTC), agent, tool, decision and reason. JSON
encoding escapes newlines, so a caller-chosen tool name cannot forge a line.
"""

import json
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import TextIO

DECISIONS = ("allow", "deny")

# Scan finding F1: a caller-chosen value is cut to this many characters, so one
# unauthenticated request can't add tens of KB to the fail-closed log.
MAX_LOGGED_TEXT = 128


def clip(text: str) -> str:
    if len(text) <= MAX_LOGGED_TEXT:
        return text
    return f"{text[:MAX_LOGGED_TEXT]}...(+{len(text) - MAX_LOGGED_TEXT} chars)"


def _text(value) -> str | None:
    """Caller-supplied values are logged as strings (repr if not one), capped, or null."""
    if value is None:
        return None
    return clip(value if isinstance(value, str) else repr(value))


class AuditLog:
    def __init__(self, sink: TextIO, clock: Callable[[], float] = time.time):
        self._sink = sink
        self._clock = clock
        self._lock = threading.Lock()

    @classmethod
    def open(cls, path, clock: Callable[[], float] = time.time) -> "AuditLog":
        return cls(open(path, "a", encoding="utf-8"), clock=clock)

    def close(self) -> None:
        self._sink.close()

    def __enter__(self) -> "AuditLog":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def record(self, agent, tool, decision: str, reason: str) -> None:
        if decision not in DECISIONS:
            raise ValueError(f"decision must be one of {DECISIONS}")
        entry = {
            "time": datetime.fromtimestamp(self._clock(), timezone.utc).isoformat(),
            "agent": _text(agent),
            "tool": _text(tool),
            "decision": decision,
            "reason": reason,
        }
        line = json.dumps(entry, ensure_ascii=True, allow_nan=False) + "\n"
        with self._lock:
            self._sink.write(line)
            self._sink.flush()

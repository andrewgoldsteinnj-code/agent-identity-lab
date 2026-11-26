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


class AuditLog:
    def __init__(self, sink: TextIO, clock: Callable[[], float] = time.time):
        self._sink = sink
        self._clock = clock
        self._lock = threading.Lock()

    @classmethod
    def open(cls, path, clock: Callable[[], float] = time.time) -> "AuditLog":
        return cls(open(path, "a", encoding="utf-8"), clock=clock)

    def record(self, agent, tool, decision: str, reason: str) -> None:
        if decision not in DECISIONS:
            raise ValueError(f"decision must be one of {DECISIONS}")
        entry = {
            "time": datetime.fromtimestamp(self._clock(), timezone.utc).isoformat(),
            "agent": agent,
            "tool": tool,
            "decision": decision,
            "reason": reason,
        }
        # default=repr: a non-JSON tool value from a caller is logged, not a crash.
        line = json.dumps(entry, ensure_ascii=True, default=repr) + "\n"
        with self._lock:
            self._sink.write(line)
            self._sink.flush()

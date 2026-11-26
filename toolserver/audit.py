"""Audit log: one JSON line per tool call, allowed or denied."""

import time
from collections.abc import Callable
from typing import TextIO


class AuditLog:
    def __init__(self, sink: TextIO, clock: Callable[[], float] = time.time):
        raise NotImplementedError

    @classmethod
    def open(cls, path, clock: Callable[[], float] = time.time) -> "AuditLog":
        raise NotImplementedError

    def record(self, agent, tool, decision: str, reason: str) -> None:
        raise NotImplementedError

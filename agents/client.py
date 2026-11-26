"""Stub."""
from dataclasses import dataclass


@dataclass(frozen=True)
class ToolOutcome:
    agent: str
    tool: str
    decision: str
    reason: str
    result: object


class LabClient:
    def __init__(self, *a, **kw):
        raise NotImplementedError

"""The single check a tool call must pass: token, allowlist, scope. Every outcome is audited."""

import time
from collections.abc import Callable

from toolserver.audit import AuditLog


class CallDenied(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def authorize_call(
    auth_header: str | None,
    tool,
    *,
    jwks: dict,
    issuer: str,
    audience: str,
    audit: AuditLog,
    clock: Callable[[], float] = time.time,
) -> dict:
    raise NotImplementedError

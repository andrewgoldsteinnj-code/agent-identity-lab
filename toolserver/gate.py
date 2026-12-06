"""The single check a tool call must pass: token, allowlist, scope.

Every outcome writes exactly one audit line. If the audit line cannot be
written, the call is denied: nothing runs unlogged.
"""

import time
from collections.abc import Callable

from toolserver import policy
from toolserver.audit import AuditLog
from toolserver.auth import AuthError, token_from_header, verify_token

AUDIT_UNAVAILABLE = "audit_unavailable"
INTERNAL_ERROR = "internal_error"


class CallDenied(Exception):
    def __init__(self, reason: str, agent: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.agent = agent  # the verified token sub, or None if there was none


def _log(audit: AuditLog, agent, tool, decision: str, reason: str) -> None:
    try:
        audit.record(agent, tool, decision, reason)
    except Exception as exc:
        raise CallDenied(AUDIT_UNAVAILABLE) from exc


def _deny(audit: AuditLog, agent, tool, reason: str):
    _log(audit, agent, tool, "deny", reason)
    raise CallDenied(reason, agent)


def authorize_call(
    auth_header: str | None,
    tool,
    *,
    jwks: dict,
    issuer: str,
    audience: str,
    audit: AuditLog,
    clock: Callable[[], float] = time.time,
    profile=None,
) -> dict:
    """Return the verified claims if `tool` may run, else raise CallDenied.

    The returned claims carry `lab_agent`, the name Cedar decided on. `profile`
    reads identity from other token shapes (toolserver/entra_profile.py); with
    none, the agent is `sub` and the scopes come from `scope`.
    """
    try:
        return _authorize(auth_header, tool, jwks=jwks, issuer=issuer, audience=audience,
                          audit=audit, clock=clock, profile=profile)
    except CallDenied:
        raise
    except Exception as exc:
        # Anything unexpected is still a logged deny, never an unlogged crash.
        _log(audit, None, tool, "deny", INTERNAL_ERROR)
        raise CallDenied(INTERNAL_ERROR) from exc


def lab_identity(claims: dict, profile=None) -> tuple[str, list[str]]:
    """(agent, scopes) from verified claims; raises AuthError if the profile refuses them."""
    if profile is not None:
        return profile.identity(claims)
    granted = claims.get("scope")
    return claims["sub"], granted.split() if isinstance(granted, str) else []


def _authorize(auth_header, tool, *, jwks, issuer, audience, audit, clock, profile) -> dict:
    try:
        token = token_from_header(auth_header)
        claims = verify_token(token, jwks=jwks, issuer=issuer, audience=audience, clock=clock)
    except AuthError as exc:
        # No verified identity: the claimed sub is not trusted, so agent is None.
        _deny(audit, None, tool, exc.reason)

    try:
        agent, scopes = lab_identity(claims, profile)
    except AuthError as exc:
        _deny(audit, None, tool, exc.reason)

    decision = policy.check(agent, tool, scopes)
    if not decision.allowed:
        _deny(audit, agent, tool, decision.reason)

    # Second check, outside Cedar (D7, D19).
    if policy.TOOLS[tool] not in scopes:
        _deny(audit, agent, tool, "insufficient_scope")

    _log(audit, agent, tool, "allow", decision.reason)
    return {**claims, "lab_agent": agent}

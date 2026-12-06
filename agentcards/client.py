"""Fetch a partner's Agent Card and check it against what its owner approved (D32).

Approval pins three things: the signing key (kid and public JWK), and the
SHA-256 of the card's canonical form. A card is accepted only if a pinned key
signed it AND it is byte-for-byte the canonical card that was approved. The
signature catches edits by anyone without the key; the hash catches the
partner itself changing the card after approval (a rug pull).

Neither says the card's text is safe. Card text is data for the model, and
the tool server's allowlist still decides what any agent may call.

`audited_check` is the one the lab uses: it writes one audit line per check,
in the tool server's format, and refuses the card if the line can't be written.
"""

import hashlib
import json
import urllib.error
import urllib.request
from dataclasses import dataclass

from toolserver.audit import AuditLog

from agentcards.card import CardRejected, canonical_bytes, verify_card

WELL_KNOWN_PATH = "/.well-known/agent-card.json"
CARD_TOOL = "agent_card"  # the audit line's `tool` value for a card check (D33)
MAX_CARD_BYTES = 32 * 1024
_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # lab-local only


@dataclass(frozen=True)
class CardPin:
    partner: str
    sha256: str
    kid: str
    public_jwk: dict


def card_sha256(card: dict) -> str:
    return hashlib.sha256(canonical_bytes(card)).hexdigest()


def approve_card(partner: str, card: dict, public_jwk: dict) -> CardPin:
    """What a human reviewer records after reading the card. The card must verify first."""
    kid = public_jwk.get("kid")
    verify_card(card, {kid: public_jwk})
    return CardPin(partner, card_sha256(card), kid, dict(public_jwk))


def check_card(card: dict, pin: CardPin) -> dict:
    verify_card(card, {pin.kid: pin.public_jwk})
    if card_sha256(card) != pin.sha256:
        raise CardRejected("changed_since_approval")
    return card


def fetch_card(base_url: str, timeout: float = 5) -> dict:
    url = base_url.rstrip("/") + WELL_KNOWN_PATH
    try:
        with _NO_PROXY.open(url, timeout=timeout) as resp:
            data = resp.read(MAX_CARD_BYTES + 1)
    except (urllib.error.URLError, OSError) as exc:
        raise CardRejected("card_unavailable", str(exc)) from exc
    if len(data) > MAX_CARD_BYTES:
        raise CardRejected("malformed_card", "card too large")
    try:
        card = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CardRejected("malformed_card", "card is not JSON") from exc
    if not isinstance(card, dict):
        raise CardRejected("malformed_card", "card must be a JSON object")
    return card


def audited_check(base_url: str, pin: CardPin, audit: AuditLog, timeout: float = 5) -> dict:
    """Fetch and check a partner's card, logging one line: agent is the partner, tool is CARD_TOOL.

    Fails closed: if the line can't be written, the card is refused as audit_unavailable.
    """
    try:
        card = check_card(fetch_card(base_url, timeout=timeout), pin)
    except CardRejected as exc:
        _log(audit, pin.partner, "deny", exc.reason)
        raise
    _log(audit, pin.partner, "allow", "allowed")
    return card


def _log(audit: AuditLog, partner: str, decision: str, reason: str) -> None:
    try:
        audit.record(partner, CARD_TOOL, decision, reason)
    except Exception as exc:
        raise CardRejected("audit_unavailable") from exc

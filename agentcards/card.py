"""Sign and verify A2A Agent Cards (A2A spec 1.0, section 8.4; checked Dec 6, 2026).

Canonical form: the card without `signatures`, with empty arrays and objects
left out (the spec drops unset repeated fields), serialized as RFC 8785 JCS.
This module supports the JCS subset Agent Cards need here: strings, booleans,
integers up to 2**53, arrays and objects. Floats and nulls are refused rather
than canonicalized loosely, and so are keys outside the Basic Multilingual
Plane, where Python's key order and RFC 8785's UTF-16 order differ.

Signatures: detached JWS over the canonical bytes, protected header
{"alg", "typ": "JOSE", "kid"} and optional "jku". Only ES256 is accepted, keys
come only from a trusted store keyed by kid, and `jku` is never fetched: a
key URL inside the thing being verified can't vouch for it.
"""

import base64
import json
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

ALGORITHM = "ES256"
_EC = ECAlgorithm(ECAlgorithm.SHA256)
_MAX_INT = 2**53


# Every reason a card check can end with. Each one is also an audit reason (D36).
CARD_REASONS = ("unsigned_card", "unknown_signing_key", "bad_signature", "malformed_card",
                "changed_since_approval", "card_unavailable", "audit_unavailable")


class CardRejected(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64(text: str) -> bytes:
    if not isinstance(text, str):
        raise CardRejected("malformed_card", "signature parts must be strings")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (ValueError, TypeError) as exc:
        raise CardRejected("malformed_card", "bad base64url") from exc


@dataclass(frozen=True)
class CardKey:
    kid: str
    private_key: ec.EllipticCurvePrivateKey
    jku: str | None = None

    def __repr__(self) -> str:  # never print key material
        return f"CardKey(kid={self.kid!r})"

    def public_jwk(self) -> dict:
        jwk = ECAlgorithm.to_jwk(self.private_key.public_key(), as_dict=True)
        jwk.update({"kid": self.kid, "alg": ALGORITHM, "use": "sig"})
        return jwk


def generate_card_key(kid: str, jku: str | None = None) -> CardKey:
    """A P-256 key made in memory; never written to disk."""
    return CardKey(kid, ec.generate_private_key(ec.SECP256R1()), jku)


def _prune(value):
    if isinstance(value, bool) or isinstance(value, str):
        return value
    if isinstance(value, int):
        if abs(value) >= _MAX_INT:
            raise CardRejected("malformed_card", "integer out of range")
        return value
    if isinstance(value, list):
        return [_prune(v) for v in value]
    if isinstance(value, dict):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str) or any(ord(c) > 0xFFFF for c in key):
                raise CardRejected("malformed_card", "unsupported key")
            item = _prune(item)
            if item == [] or item == {}:
                continue  # unset repeated or message field
            out[key] = item
        return out
    raise CardRejected("malformed_card", f"unsupported value type {type(value).__name__}")


def canonical_bytes(card: dict) -> bytes:
    if not isinstance(card, dict):
        raise CardRejected("malformed_card", "card must be a JSON object")
    body = _prune({k: v for k, v in card.items() if k != "signatures"})
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


def sign_card(card: dict, key: CardKey) -> dict:
    header = {"alg": ALGORITHM, "typ": "JOSE", "kid": key.kid}
    if key.jku:
        header["jku"] = key.jku
    protected = _b64(json.dumps(header, separators=(",", ":")).encode())
    signing_input = f"{protected}.{_b64(canonical_bytes(card))}".encode("ascii")
    signature = _b64(_EC.sign(signing_input, key.private_key))
    signed = {k: v for k, v in card.items() if k != "signatures"}
    signed["signatures"] = [{"protected": protected, "signature": signature}]
    return signed


def verify_card(card: dict, trusted: dict[str, dict]) -> str:
    """Return the kid of a valid signature by a trusted key, or raise CardRejected."""
    signatures = card.get("signatures") if isinstance(card, dict) else None
    if not isinstance(signatures, list) or not signatures:
        raise CardRejected("unsigned_card")
    payload = _b64(canonical_bytes(card))
    tried_trusted = False
    for sig in signatures:
        if not isinstance(sig, dict):
            raise CardRejected("malformed_card", "signature entry must be an object")
        protected = sig.get("protected")
        try:
            header = json.loads(_unb64(protected))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise CardRejected("malformed_card", "protected header is not JSON") from exc
        if not isinstance(header, dict):
            raise CardRejected("malformed_card", "protected header must be an object")
        kid = header.get("kid")
        if not isinstance(kid, str) or kid not in trusted:
            continue  # jku is ignored on purpose
        tried_trusted = True
        if header.get("alg") != ALGORITHM:
            continue
        try:
            public_key = ECAlgorithm.from_jwk(trusted[kid])
            ok = _EC.verify(f"{protected}.{payload}".encode("ascii"), public_key,
                            _unb64(sig.get("signature")))
        except CardRejected:
            raise
        except Exception:
            ok = False
        if ok:
            return kid
    raise CardRejected("bad_signature" if tried_trusted else "unknown_signing_key")

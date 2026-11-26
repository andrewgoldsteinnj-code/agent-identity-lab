"""DEV-ONLY token issuer ("simulated OIDC").

This is NOT a real identity provider. It mints short-lived JWTs for the lab's
agents so the tool server has something to verify. Anyone who can reach it can
get a token for any lab agent; there is no client authentication.
"""

import time
import uuid
from collections.abc import Callable, Iterable

import jwt

from issuer.keys import ALGORITHM, SigningKey, generate_signing_key, public_jwk

DEFAULT_ISSUER = "http://localhost:8001"
DEFAULT_AUDIENCE = "agent-identity-lab-toolserver"
TOKEN_TTL_SECONDS = 300


class Issuer:
    def __init__(
        self,
        issuer_url: str = DEFAULT_ISSUER,
        audience: str = DEFAULT_AUDIENCE,
        clock: Callable[[], float] = time.time,
        signing_key: SigningKey | None = None,
    ):
        self.issuer_url = issuer_url.rstrip("/")
        self.audience = audience
        self._clock = clock
        self._key = signing_key or generate_signing_key()

    def mint(self, agent_id: str, scopes: Iterable[str], ttl: int = TOKEN_TTL_SECONDS) -> str:
        scopes = list(scopes)
        if not agent_id or not isinstance(agent_id, str):
            raise ValueError("agent_id must be a non-empty string")
        if any(not isinstance(s, str) or not s or " " in s for s in scopes):
            raise ValueError("each scope must be a non-empty string without spaces")
        if ttl <= 0:
            raise ValueError("ttl must be positive")

        now = int(self._clock())
        claims = {
            "iss": self.issuer_url,
            "sub": agent_id,
            "aud": self.audience,
            "iat": now,
            "exp": now + ttl,
            "jti": uuid.uuid4().hex,
            "scope": " ".join(scopes),
        }
        return jwt.encode(
            claims, self._key.private_key, algorithm=ALGORITHM, headers={"kid": self._key.kid}
        )

    def jwks(self) -> dict:
        return {"keys": [public_jwk(self._key)]}

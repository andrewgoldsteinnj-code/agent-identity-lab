"""Signing keys for the DEV-ONLY issuer.

The private key is generated in memory when the issuer starts and is never
written to disk. Restarting the issuer rotates the key and invalidates every
token minted before.
"""

import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm

ALGORITHM = "RS256"


@dataclass(frozen=True)
class SigningKey:
    private_key: rsa.RSAPrivateKey
    kid: str

    def __repr__(self) -> str:  # never print key material
        return f"SigningKey(kid={self.kid!r})"


def generate_signing_key() -> SigningKey:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return SigningKey(private_key=private_key, kid=secrets.token_urlsafe(8))


def public_jwk(signing_key: SigningKey) -> dict:
    jwk = RSAAlgorithm.to_jwk(signing_key.private_key.public_key(), as_dict=True)
    jwk.update({"kid": signing_key.kid, "use": "sig", "alg": ALGORITHM})
    return jwk

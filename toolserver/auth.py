"""Token checks for the tool server: signature, issuer, audience, expiry.

Every failure raises an AuthError subclass with a short, stable `reason`
string, so the audit log can record why a call was denied.
"""

import math
import time
from collections.abc import Callable

import jwt
from jwt.algorithms import RSAAlgorithm

ALGORITHM = "RS256"
REQUIRED_CLAIMS = ["exp", "iat", "iss", "aud", "sub"]


class AuthError(Exception):
    reason = "auth_error"


class MissingToken(AuthError):
    reason = "missing_token"


class InvalidSignature(AuthError):
    reason = "invalid_signature"


class WrongIssuer(AuthError):
    reason = "wrong_issuer"


class WrongAudience(AuthError):
    reason = "wrong_audience"


class TokenExpired(AuthError):
    reason = "token_expired"


class InvalidToken(AuthError):
    reason = "invalid_token"


class InsufficientScope(AuthError):
    reason = "insufficient_scope"


def token_from_header(header: str | None) -> str:
    """Return the token from an `Authorization: Bearer <token>` header value."""
    if not header:
        raise MissingToken("no Authorization header")
    scheme, _, value = header.strip().partition(" ")
    if scheme.lower() != "bearer" or not value.strip():
        raise MissingToken("Authorization header is not a Bearer token")
    return value.strip()


def _key_for(token: str, jwks: dict):
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise InvalidToken("malformed token") from exc
    if header.get("alg") != ALGORITHM:
        raise InvalidToken(f"unsupported alg {header.get('alg')!r}")
    kid = header.get("kid")
    for jwk in jwks.get("keys", []):
        if kid is not None and jwk.get("kid") == kid:
            if jwk.get("kty") != "RSA":
                raise InvalidSignature("signing key is not RSA")
            if "d" in jwk:
                raise InvalidSignature("JWKS must hold public keys only")
            try:
                return RSAAlgorithm.from_jwk(jwk)
            except (jwt.PyJWTError, ValueError, TypeError, KeyError) as exc:
                raise InvalidSignature("signing key in JWKS is malformed") from exc
    raise InvalidSignature("token not signed by a known key")


def verify_token(
    token: str | None,
    *,
    jwks: dict,
    issuer: str,
    audience: str,
    clock: Callable[[], float] = time.time,
) -> dict:
    """Verify a JWT and return its claims, or raise an AuthError."""
    if not token:
        raise MissingToken("no token")

    key = _key_for(token, jwks)
    try:
        claims = jwt.decode(
            token,
            key,
            algorithms=[ALGORITHM],
            audience=audience,
            issuer=issuer,
            # Time checks are done below with the injectable clock, leeway 0.
            options={"require": REQUIRED_CLAIMS, "verify_exp": False, "verify_iat": False,
                     "verify_nbf": False},
        )
    except jwt.InvalidSignatureError as exc:
        raise InvalidSignature("signature check failed") from exc
    except jwt.InvalidAudienceError as exc:
        raise WrongAudience("token is not for this audience") from exc
    except jwt.InvalidIssuerError as exc:
        raise WrongIssuer("token is from an unexpected issuer") from exc
    except jwt.PyJWTError as exc:
        raise InvalidToken(str(exc)) from exc

    times = {name: claims[name] for name in ("exp", "iat", "nbf") if name in claims}
    for name, value in times.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise InvalidToken(f"{name} must be a finite number")
    now = clock()
    if now >= times["exp"]:
        raise TokenExpired("token has expired")
    if times["iat"] > now:
        raise InvalidToken("token issued in the future")
    if "nbf" in times and times["nbf"] > now:
        raise InvalidToken("token not valid yet (nbf)")
    if not isinstance(claims["sub"], str) or not claims["sub"]:
        raise InvalidToken("sub must be a non-empty string")
    if not isinstance(claims.get("scope", ""), str):
        raise InvalidToken("scope must be a string")
    return claims


def require_scope(claims: dict, scope: str) -> None:
    """Raise InsufficientScope unless `scope` is one of the token's scopes."""
    granted = claims.get("scope")
    if not isinstance(granted, str) or scope not in granted.split():
        raise InsufficientScope(f"token lacks scope {scope!r}")

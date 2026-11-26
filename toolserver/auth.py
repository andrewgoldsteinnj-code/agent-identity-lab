import time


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


def token_from_header(header):
    raise NotImplementedError


def verify_token(token, *, jwks, issuer, audience, clock=time.time):
    raise NotImplementedError


def require_scope(claims, scope):
    raise NotImplementedError

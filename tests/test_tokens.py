import base64
import json
import time

import jwt
import pytest

from issuer.issuer import DEFAULT_ISSUER, TOKEN_TTL_SECONDS, Issuer
from toolserver.auth import (
    InsufficientScope,
    InvalidSignature,
    InvalidToken,
    MissingToken,
    TokenExpired,
    WrongAudience,
    WrongIssuer,
    require_scope,
    token_from_header,
    verify_token,
)


def _b64(data: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(data).encode()).rstrip(b"=").decode()


# --- control -----------------------------------------------------------------


def test_valid_token_is_accepted(issuer, verify_kwargs):
    token = issuer.mint("researcher", ["tools:read"])
    claims = verify_token(token, **verify_kwargs)
    assert claims["sub"] == "researcher"
    assert claims["scope"] == "tools:read"


def test_token_lives_five_minutes(issuer):
    token = issuer.mint("researcher", ["tools:read"])
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["exp"] - claims["iat"] == TOKEN_TTL_SECONDS == 300


def test_jwks_has_no_private_key_material(issuer):
    (key,) = issuer.jwks()["keys"]
    assert key["kty"] == "RSA"
    assert not {"d", "p", "q", "dp", "dq", "qi"} & key.keys()


# --- expiry --------------------------------------------------------------------


def test_expired_token_is_rejected(signing_key, verify_kwargs):
    past = time.time() - (TOKEN_TTL_SECONDS + 1)
    old_issuer = Issuer(signing_key=signing_key, clock=lambda: past)
    token = old_issuer.mint("researcher", ["tools:read"])
    with pytest.raises(TokenExpired):
        verify_token(token, **verify_kwargs)


def test_token_is_rejected_once_the_verifier_clock_passes_exp(issuer, verify_kwargs):
    token = issuer.mint("researcher", ["tools:read"])
    later = time.time() + TOKEN_TTL_SECONDS + 1
    with pytest.raises(TokenExpired):
        verify_token(token, **verify_kwargs, clock=lambda: later)


# --- audience / issuer -----------------------------------------------------------


def test_wrong_audience_is_rejected(signing_key, verify_kwargs):
    other = Issuer(signing_key=signing_key, audience="other-service")
    token = other.mint("researcher", ["tools:read"])
    with pytest.raises(WrongAudience):
        verify_token(token, **verify_kwargs)


def test_wrong_issuer_is_rejected(signing_key, verify_kwargs):
    other = Issuer(signing_key=signing_key, issuer_url="http://not-the-lab-issuer.localhost")
    token = other.mint("researcher", ["tools:read"])
    with pytest.raises(WrongIssuer):
        verify_token(token, **verify_kwargs)


# --- signature -------------------------------------------------------------------


def test_token_signed_by_another_key_is_rejected(verify_kwargs):
    impostor = Issuer(issuer_url=DEFAULT_ISSUER)  # same iss, its own fresh key
    token = impostor.mint("writer", ["tools:publish"])
    with pytest.raises(InvalidSignature):
        verify_token(token, **verify_kwargs)


def test_tampered_payload_is_rejected(issuer, verify_kwargs):
    token = issuer.mint("researcher", ["tools:read"])
    header, payload, signature = token.split(".")
    claims = jwt.decode(token, options={"verify_signature": False})
    claims["scope"] = "tools:publish"
    forged = ".".join([header, _b64(claims), signature])
    with pytest.raises(InvalidSignature):
        verify_token(forged, **verify_kwargs)


def test_alg_none_is_rejected(issuer, verify_kwargs):
    token = issuer.mint("researcher", ["tools:read"])
    claims = jwt.decode(token, options={"verify_signature": False})
    unsigned = ".".join([_b64({"alg": "none", "typ": "JWT"}), _b64(claims), ""])
    with pytest.raises(InvalidToken):
        verify_token(unsigned, **verify_kwargs)


# --- scope -----------------------------------------------------------------------


def test_wrong_scope_is_rejected(issuer, verify_kwargs):
    token = issuer.mint("researcher", ["tools:read"])
    claims = verify_token(token, **verify_kwargs)
    with pytest.raises(InsufficientScope):
        require_scope(claims, "tools:publish")


def test_right_scope_is_accepted(issuer, verify_kwargs):
    token = issuer.mint("writer", ["tools:publish"])
    claims = verify_token(token, **verify_kwargs)
    require_scope(claims, "tools:publish")  # does not raise


def test_scope_match_is_exact_not_substring(issuer, verify_kwargs):
    token = issuer.mint("researcher", ["tools:read"])
    claims = verify_token(token, **verify_kwargs)
    with pytest.raises(InsufficientScope):
        require_scope(claims, "tools:rea")


# --- missing / malformed ---------------------------------------------------------


@pytest.mark.parametrize("token", [None, ""])
def test_missing_token_is_rejected(token, verify_kwargs):
    with pytest.raises(MissingToken):
        verify_token(token, **verify_kwargs)


@pytest.mark.parametrize("header", [None, "", "Bearer", "Bearer ", "Basic dXNlcjpwYXNz"])
def test_missing_bearer_header_is_rejected(header):
    with pytest.raises(MissingToken):
        token_from_header(header)


def test_bearer_header_yields_token():
    assert token_from_header("Bearer abc.def.ghi") == "abc.def.ghi"


def test_garbage_token_is_rejected(verify_kwargs):
    with pytest.raises(InvalidToken):
        verify_token("not-a-jwt", **verify_kwargs)


def test_every_auth_error_has_an_audit_reason():
    from toolserver import auth

    errors = [MissingToken, InvalidSignature, WrongIssuer, WrongAudience,
              TokenExpired, InvalidToken, InsufficientScope]
    reasons = {e.reason for e in errors}
    assert len(reasons) == len(errors)
    assert all(issubclass(e, auth.AuthError) for e in errors)


# --- review regressions -----------------------------------------------------------


def _sign(signing_key, claims):
    return jwt.encode(claims, signing_key.private_key, algorithm="RS256",
                      headers={"kid": signing_key.kid})


def _claims(**overrides):
    now = int(time.time())
    base = {"iss": DEFAULT_ISSUER, "sub": "researcher", "aud": "agent-identity-lab-toolserver",
            "iat": now, "exp": now + 300, "scope": "tools:read"}
    base.update(overrides)
    return base


@pytest.mark.parametrize("bad", [float("nan"), float("inf")])
def test_non_finite_exp_is_rejected(signing_key, verify_kwargs, bad):
    token = _sign(signing_key, _claims(exp=bad))
    with pytest.raises(InvalidToken):
        verify_token(token, **verify_kwargs)


def test_future_nbf_is_rejected(signing_key, verify_kwargs):
    token = _sign(signing_key, _claims(nbf=int(time.time()) + 60))
    with pytest.raises(InvalidToken):
        verify_token(token, **verify_kwargs)


def test_private_jwk_in_jwks_is_refused(signing_key, issuer):
    from jwt.algorithms import RSAAlgorithm

    private = RSAAlgorithm.to_jwk(signing_key.private_key, as_dict=True)
    private["kid"] = signing_key.kid
    token = issuer.mint("researcher", ["tools:read"])
    with pytest.raises(InvalidSignature):
        verify_token(token, jwks={"keys": [private]}, issuer=DEFAULT_ISSUER,
                     audience="agent-identity-lab-toolserver")


def test_malformed_jwk_is_refused(signing_key, issuer):
    token = issuer.mint("researcher", ["tools:read"])
    broken = {"kty": "RSA", "kid": signing_key.kid, "n": "!!", "e": "AQAB"}
    with pytest.raises(InvalidSignature):
        verify_token(token, jwks={"keys": [broken]}, issuer=DEFAULT_ISSUER,
                     audience="agent-identity-lab-toolserver")


@pytest.mark.parametrize("scope", [None, ["tools:publish"], 5])
def test_require_scope_denies_non_string_scope(scope):
    with pytest.raises(InsufficientScope):
        require_scope({"scope": scope}, "tools:publish")

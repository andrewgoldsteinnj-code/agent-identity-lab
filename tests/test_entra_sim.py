"""Simulated Entra: federated identity credential exchange (Identity Lab v2, session 1)."""

import io
import json

import jwt
import pytest

from entra.directory import (
    TOKEN_EXCHANGE_AUDIENCE,
    Application,
    DirectoryError,
    FederatedCredential,
)
from entra.lab_tenant import (
    LAB_TENANT_ID,
    RESEARCHER_APP_ID,
    TOOLSERVER_APP_ID,
    TOOLSERVER_URI,
    WRITER_APP_ID,
    build_classic_directory,
)
from entra.sim import JWT_BEARER, EntraSim, ExchangeError
from issuer.issuer import Issuer
from issuer.keys import generate_signing_key
from toolserver.audit import AuditLog
from toolserver.auth import verify_token

UPSTREAM = "http://127.0.0.1:8001"
SIM_BASE = "http://127.0.0.1:8004"
NOW = 1_800_000_000.0


def clock():
    return NOW


@pytest.fixture
def upstream():
    """The lab issuer, minting tokens meant for Entra's token exchange audience."""
    return Issuer(issuer_url=UPSTREAM, audience=TOKEN_EXCHANGE_AUDIENCE, clock=clock)


@pytest.fixture
def fetched():
    return []


@pytest.fixture
def sim(upstream, fetched):
    def jwks_for(issuer_url):
        fetched.append(issuer_url)
        assert issuer_url == UPSTREAM
        return upstream.jwks()

    return EntraSim(build_classic_directory(UPSTREAM), SIM_BASE, jwks_for, clock=clock)


def form(assertion, client_id=RESEARCHER_APP_ID, **extra):
    body = {
        "grant_type": "client_credentials",
        "client_id": client_id,
        "scope": f"{TOOLSERVER_URI}/.default",
        "client_assertion_type": JWT_BEARER,
        "client_assertion": assertion,
    }
    body.update(extra)
    return {k: v for k, v in body.items() if v is not None}


def exchange_fails(sim, body, reason):
    with pytest.raises(ExchangeError) as err:
        sim.token(body)
    assert err.value.reason == reason
    return err.value


# --- discovery and keys -----------------------------------------------------

def test_issuer_has_entra_v2_shape(sim):
    assert sim.issuer == f"{SIM_BASE}/{LAB_TENANT_ID}/v2.0"
    disco = sim.discovery()
    assert disco["issuer"] == sim.issuer
    assert disco["token_endpoint"] == f"{SIM_BASE}/{LAB_TENANT_ID}/oauth2/v2.0/token"
    assert disco["jwks_uri"] == f"{SIM_BASE}/{LAB_TENANT_ID}/discovery/v2.0/keys"
    assert "simulated" in disco["x-lab-note"].lower()


def test_jwks_holds_public_keys_only(sim):
    keys = sim.jwks()["keys"]
    assert len(keys) == 1 and "d" not in keys[0] and keys[0]["kty"] == "RSA"


# --- allowed exchanges ------------------------------------------------------

def test_researcher_gets_entra_shaped_access_token(sim, upstream):
    resp = sim.token(form(upstream.mint("researcher", [])))
    assert resp["token_type"] == "Bearer"
    claims = verify_token(resp["access_token"], jwks=sim.jwks(), issuer=sim.issuer,
                          audience=TOOLSERVER_APP_ID, clock=clock)
    directory = build_classic_directory(UPSTREAM)
    researcher = directory.app(RESEARCHER_APP_ID)
    assert claims["tid"] == LAB_TENANT_ID
    assert claims["azp"] == RESEARCHER_APP_ID
    assert claims["oid"] == claims["sub"] == researcher.principal_id
    assert claims["idtyp"] == "app"
    assert claims["ver"] == "2.0"
    assert claims["roles"] == ["Tools.Read"]
    assert claims["exp"] - claims["iat"] == resp["expires_in"]
    assert "scope" not in claims and "scp" not in claims


def test_writer_gets_only_publish_role(sim, upstream):
    resp = sim.token(form(upstream.mint("writer", []), client_id=WRITER_APP_ID))
    claims = jwt.decode(resp["access_token"], options={"verify_signature": False})
    assert claims["roles"] == ["Tools.Publish"]
    assert claims["azp"] == WRITER_APP_ID


def test_resource_can_be_named_by_app_id(sim, upstream):
    body = form(upstream.mint("researcher", []), scope=f"{TOOLSERVER_APP_ID}/.default")
    assert sim.token(body)["access_token"]


# --- denied exchanges -------------------------------------------------------

def test_agent_cannot_present_another_agents_upstream_token(sim, upstream):
    # A compromised writer pod replays the researcher's token, or the reverse.
    exchange_fails(sim, form(upstream.mint("researcher", []), client_id=WRITER_APP_ID),
                   "subject_mismatch")


def test_untrusted_issuer_is_refused_before_any_key_fetch(sim, fetched):
    rogue = Issuer(issuer_url="http://127.0.0.1:9999", audience=TOKEN_EXCHANGE_AUDIENCE,
                   clock=clock)
    exchange_fails(sim, form(rogue.mint("researcher", [])), "issuer_not_trusted")
    assert fetched == []  # an attacker-chosen iss never makes the sim fetch anything


def test_issuer_with_trailing_whitespace_is_not_trusted(sim):
    rogue = Issuer(issuer_url=UPSTREAM, audience=TOKEN_EXCHANGE_AUDIENCE, clock=clock)
    token = jwt.encode({"iss": UPSTREAM + " ", "sub": "researcher",
                        "aud": TOKEN_EXCHANGE_AUDIENCE, "iat": int(NOW), "exp": int(NOW) + 60},
                       rogue._key.private_key, algorithm="RS256", headers={"kid": rogue._key.kid})
    exchange_fails(sim, form(token), "issuer_not_trusted")


def test_forged_assertion_with_trusted_iss_fails_signature(sim):
    forger = Issuer(issuer_url=UPSTREAM, audience=TOKEN_EXCHANGE_AUDIENCE, clock=clock,
                    signing_key=generate_signing_key())
    exchange_fails(sim, form(forger.mint("researcher", [])), "assertion_invalid_signature")


def test_assertion_with_wrong_audience_is_refused(upstream):
    sim = EntraSim(build_classic_directory(UPSTREAM), SIM_BASE, lambda _: upstream.jwks(), clock=clock)
    upstream.audience = "agent-identity-lab-toolserver"
    exchange_fails(sim, form(upstream.mint("researcher", [])), "assertion_wrong_audience")


def test_expired_assertion_is_refused(sim, upstream):
    token = upstream.mint("researcher", [], ttl=60)
    later = EntraSim(build_classic_directory(UPSTREAM), SIM_BASE, lambda _: upstream.jwks(),
                     clock=lambda: NOW + 61)
    exchange_fails(later, form(token), "assertion_token_expired")
    assert sim.token(form(token))  # same token is fine inside its lifetime


def test_alg_none_assertion_is_refused(sim):
    token = jwt.encode({"iss": UPSTREAM, "sub": "researcher", "aud": TOKEN_EXCHANGE_AUDIENCE,
                        "iat": int(NOW), "exp": int(NOW) + 60}, key=None, algorithm="none")
    exchange_fails(sim, form(token), "assertion_invalid_token")


def test_garbage_assertion_is_refused(sim):
    exchange_fails(sim, form("not-a-jwt"), "malformed_assertion")


@pytest.mark.parametrize(
    "overrides, error, reason",
    [
        ({"grant_type": "password"}, "unsupported_grant_type", "unsupported_grant_type"),
        ({"grant_type": None}, "unsupported_grant_type", "unsupported_grant_type"),
        ({"client_assertion_type": None}, "invalid_request", "client_assertion_required"),
        ({"client_assertion": None}, "invalid_request", "client_assertion_required"),
        ({"client_secret": "hunter2"}, "invalid_request", "secrets_not_supported"),
        ({"client_id": "00000000-0000-4000-8000-000000000000"}, "invalid_client", "unknown_client"),
        ({"client_id": None}, "invalid_client", "unknown_client"),
        ({"scope": f"{TOOLSERVER_URI}/Tools.Read"}, "invalid_scope", "scope_must_be_default"),
        ({"scope": "api://somewhere-else/.default"}, "invalid_scope", "unknown_resource"),
        ({"scope": None}, "invalid_scope", "scope_must_be_default"),
    ],
)
def test_bad_requests_are_refused(sim, upstream, overrides, error, reason):
    err = exchange_fails(sim, form(upstream.mint("researcher", []), **overrides), reason)
    assert err.error == error


def test_client_that_is_not_a_resource_cannot_be_the_audience(sim, upstream):
    exchange_fails(sim, form(upstream.mint("researcher", []), scope=f"{WRITER_APP_ID}/.default"),
                   "unknown_resource")


# --- directory rules (Microsoft's documented limits) ------------------------

def fic(name="fic-1", issuer=UPSTREAM, subject="s", audiences=(TOKEN_EXCHANGE_AUDIENCE,)):
    return FederatedCredential(name=name, issuer=issuer, subject=subject, audiences=audiences)


def test_at_most_twenty_federated_credentials_per_app():
    app = Application("a", "10000000-0000-4000-8000-000000000001",
                      "20000000-0000-4000-8000-000000000001")
    for i in range(20):
        app.add_federated_credential(fic(name=f"fic-{i}", subject=f"s{i}"))
    with pytest.raises(DirectoryError, match="20"):
        app.add_federated_credential(fic(name="fic-20", subject="s20"))


def test_issuer_and_subject_pair_is_unique_per_app():
    app = Application("a", "10000000-0000-4000-8000-000000000001",
                      "20000000-0000-4000-8000-000000000001")
    app.add_federated_credential(fic(name="one"))
    with pytest.raises(DirectoryError, match="issuer and subject"):
        app.add_federated_credential(fic(name="two"))
    with pytest.raises(DirectoryError, match="name"):
        app.add_federated_credential(fic(name="one", subject="other"))


@pytest.mark.parametrize(
    "kwargs",
    [
        {"subject": "system:serviceaccount:lab:*"},
        {"issuer": "http://127.0.0.1:*"},
        {"audiences": ()},
        {"audiences": (TOKEN_EXCHANGE_AUDIENCE, "api://other")},
        {"audiences": ("api://*",)},
        {"name": "-starts-with-dash"},
        {"name": "ab"},
        {"name": "has space"},
        {"subject": ""},
        {"subject": " padded"},
        {"issuer": "x" * 601},
    ],
)
def test_invalid_federated_credentials_are_rejected(kwargs):
    with pytest.raises(DirectoryError):
        fic(**kwargs)


def test_role_must_exist_on_the_resource():
    directory = build_classic_directory(UPSTREAM)
    with pytest.raises(DirectoryError, match="role"):
        directory.grant_role(RESEARCHER_APP_ID, TOOLSERVER_APP_ID, "Tools.Admin")


# --- audit ------------------------------------------------------------------

def audited_sim(upstream, sink):
    return EntraSim(build_classic_directory(UPSTREAM), SIM_BASE, lambda _: upstream.jwks(),
                    clock=clock, audit=AuditLog(sink, clock=clock))


def test_every_exchange_writes_one_audit_line(upstream):
    sink = io.StringIO()
    sim = audited_sim(upstream, sink)
    sim.token(form(upstream.mint("researcher", [])))
    with pytest.raises(ExchangeError):
        sim.token(form(upstream.mint("researcher", []), client_id=WRITER_APP_ID))
    lines = [json.loads(line) for line in sink.getvalue().splitlines()]
    assert [(l["agent"], l["tool"], l["decision"], l["reason"]) for l in lines] == [
        ("researcher", "token_exchange", "allow", "ok"),
        (None, "token_exchange", "deny", "subject_mismatch"),
    ]


def test_exchange_fails_closed_when_audit_is_down(upstream):
    sink = io.StringIO()
    sink.close()
    sim = audited_sim(upstream, sink)
    err = exchange_fails(sim, form(upstream.mint("researcher", [])), "audit_unavailable")
    assert err.status == 503

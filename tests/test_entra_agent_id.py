"""Simulated Entra Agent ID: blueprints, agent identities, the fmi_path two-step (v2 session 2)."""

import jwt
import pytest

from entra.directory import (
    TOKEN_EXCHANGE_AUDIENCE,
    AgentBlueprint,
    AgentIdentity,
    Application,
    Directory,
    DirectoryError,
    FederatedCredential,
)
from entra.lab_tenant import (
    LAB_TENANT_ID,
    RESEARCHER_AGENT_ID,
    RESEARCHER_AGENT_PRINCIPAL_ID,
    RESEARCHER_BLUEPRINT_ID,
    TOOLSERVER_APP_ID,
    TOOLSERVER_URI,
    WRITER_AGENT_ID,
    WRITER_BLUEPRINT_ID,
    build_lab_directory,
)
from entra.sim import JWT_BEARER, EntraSim, ExchangeError
from issuer.issuer import Issuer
from issuer.keys import generate_signing_key
from toolserver.auth import verify_token

UPSTREAM = "http://127.0.0.1:8001"
SIM_BASE = "http://127.0.0.1:8004"
NOW = 1_800_000_000.0


def clock():
    return NOW


@pytest.fixture
def upstream():
    return Issuer(issuer_url=UPSTREAM, audience=TOKEN_EXCHANGE_AUDIENCE, clock=clock)


@pytest.fixture
def sim(upstream):
    return EntraSim(build_lab_directory(UPSTREAM), SIM_BASE, lambda _: upstream.jwks(), clock=clock)


def step1(assertion, blueprint=RESEARCHER_BLUEPRINT_ID, agent=RESEARCHER_AGENT_ID, **extra):
    body = {
        "grant_type": "client_credentials",
        "client_id": blueprint,
        "scope": f"{TOKEN_EXCHANGE_AUDIENCE}/.default",
        "fmi_path": agent,
        "client_assertion_type": JWT_BEARER,
        "client_assertion": assertion,
        **extra,
    }
    return {k: v for k, v in body.items() if v is not None}


def step2(t1, agent=RESEARCHER_AGENT_ID, **extra):
    body = {
        "grant_type": "client_credentials",
        "client_id": agent,
        "scope": f"{TOOLSERVER_URI}/.default",
        "client_assertion_type": JWT_BEARER,
        "client_assertion": t1,
        **extra,
    }
    return {k: v for k, v in body.items() if v is not None}


def fails(sim, body, reason):
    with pytest.raises(ExchangeError) as err:
        sim.token(body)
    assert err.value.reason == reason
    return err.value


def t1_for(sim, upstream, pod="researcher", **kw):
    return sim.token(step1(upstream.mint(pod, []), **kw))["access_token"]


# --- directory model --------------------------------------------------------

def test_agent_identity_needs_a_sponsor():
    with pytest.raises(DirectoryError, match="sponsor"):
        AgentIdentity("a", "10000000-0000-4000-8000-000000000001",
                      "20000000-0000-4000-8000-000000000001", blueprint_id=RESEARCHER_BLUEPRINT_ID,
                      sponsor="")


def test_agent_identity_holds_no_credentials_of_its_own():
    agent = AgentIdentity("a", "10000000-0000-4000-8000-000000000001",
                          "20000000-0000-4000-8000-000000000001",
                          blueprint_id=RESEARCHER_BLUEPRINT_ID, sponsor="sample-user")
    with pytest.raises(DirectoryError, match="blueprint"):
        agent.add_federated_credential(
            FederatedCredential(name="nope", issuer=UPSTREAM, subject="researcher"))


def test_agent_identity_parent_must_be_a_blueprint_in_the_directory():
    directory = Directory(LAB_TENANT_ID)
    directory.add_app(Application("plain", "30000000-0000-4000-8000-000000000001",
                                  "40000000-0000-4000-8000-000000000001"))
    with pytest.raises(DirectoryError, match="blueprint"):
        directory.add_app(AgentIdentity(
            "a", "10000000-0000-4000-8000-000000000001", "20000000-0000-4000-8000-000000000001",
            blueprint_id="30000000-0000-4000-8000-000000000001", sponsor="sample-user"))


def test_lab_tenant_has_one_blueprint_per_agent():
    directory = build_lab_directory(UPSTREAM)
    assert directory.app(RESEARCHER_AGENT_ID).blueprint_id == RESEARCHER_BLUEPRINT_ID
    assert directory.app(WRITER_AGENT_ID).blueprint_id == WRITER_BLUEPRINT_ID
    assert isinstance(directory.app(RESEARCHER_BLUEPRINT_ID), AgentBlueprint)


# --- step 1: blueprint gets T1 for one child agent identity -----------------

def test_blueprint_gets_exchange_token_for_its_agent(sim, upstream):
    t1 = t1_for(sim, upstream)
    claims = verify_token(t1, jwks=sim.jwks(), issuer=sim.issuer,
                          audience=TOKEN_EXCHANGE_AUDIENCE, clock=clock)
    assert claims["sub"] == RESEARCHER_AGENT_ID
    assert claims["azp"] == RESEARCHER_BLUEPRINT_ID
    assert "roles" not in claims


def test_blueprint_cannot_impersonate_another_blueprints_agent(sim, upstream):
    fails(sim, step1(upstream.mint("researcher", []), agent=WRITER_AGENT_ID),
          "agent_not_child_of_blueprint")


def test_unknown_fmi_path_is_refused(sim, upstream):
    fails(sim, step1(upstream.mint("researcher", []), agent="00000000-0000-4000-8000-00000000dead"),
          "unknown_agent_identity")


def test_blueprint_must_name_an_agent(sim, upstream):
    fails(sim, step1(upstream.mint("researcher", []), agent=None), "fmi_path_required")


def test_blueprint_only_gets_exchange_tokens(sim, upstream):
    fails(sim, step1(upstream.mint("researcher", []), scope=f"{TOOLSERVER_URI}/.default"),
          "scope_must_be_token_exchange")


def test_writer_pod_cannot_use_the_researcher_blueprint(sim, upstream):
    fails(sim, step1(upstream.mint("writer", [])), "subject_mismatch")


def test_disabled_agent_identity_gets_nothing(upstream):
    directory = build_lab_directory(UPSTREAM)
    directory.app(RESEARCHER_AGENT_ID).enabled = False
    sim = EntraSim(directory, SIM_BASE, lambda _: upstream.jwks(), clock=clock)
    fails(sim, step1(upstream.mint("researcher", [])), "agent_identity_disabled")


def test_fmi_path_is_refused_on_a_classic_app(upstream):
    from entra.lab_tenant import RESEARCHER_APP_ID, build_classic_directory

    sim = EntraSim(build_classic_directory(UPSTREAM), SIM_BASE, lambda _: upstream.jwks(),
                   clock=clock)
    body = step1(upstream.mint("researcher", []), blueprint=RESEARCHER_APP_ID)
    fails(sim, body, "fmi_path_not_allowed")


# --- step 2: agent identity trades T1 for a resource token ------------------

def test_agent_identity_gets_resource_token_with_agent_claims(sim, upstream):
    resp = sim.token(step2(t1_for(sim, upstream)))
    claims = verify_token(resp["access_token"], jwks=sim.jwks(), issuer=sim.issuer,
                          audience=TOOLSERVER_APP_ID, clock=clock)
    assert claims["tid"] == LAB_TENANT_ID
    assert claims["azp"] == RESEARCHER_AGENT_ID
    assert claims["oid"] == claims["sub"] == RESEARCHER_AGENT_PRINCIPAL_ID
    assert claims["idtyp"] == "app"
    assert claims["xms_act_fct"].split() == ["11"]
    assert claims["xms_sub_fct"].split() == ["11"]
    assert claims["xms_par_app_azp"] == RESEARCHER_BLUEPRINT_ID
    assert claims["roles"] == ["Tools.Read"]


def test_agent_identity_cannot_use_an_upstream_token_directly(sim, upstream):
    fails(sim, step2(upstream.mint("researcher", [])), "exchange_token_required")


def test_t1_for_one_agent_cannot_be_used_by_another(sim, upstream):
    t1 = t1_for(sim, upstream)
    fails(sim, step2(t1, agent=WRITER_AGENT_ID), "exchange_token_subject_mismatch")


def test_forged_t1_fails_signature(sim):
    forger = Issuer(issuer_url=sim.issuer, audience=TOKEN_EXCHANGE_AUDIENCE, clock=clock,
                    signing_key=generate_signing_key())
    token = jwt.encode({"iss": sim.issuer, "sub": RESEARCHER_AGENT_ID, "azp": RESEARCHER_BLUEPRINT_ID,
                        "aud": TOKEN_EXCHANGE_AUDIENCE, "iat": int(NOW), "exp": int(NOW) + 60},
                       forger._key.private_key, algorithm="RS256",
                       headers={"kid": forger._key.kid})
    fails(sim, step2(token), "assertion_invalid_signature")


def test_resource_token_cannot_be_used_as_t1(sim, upstream):
    resource_token = sim.token(step2(t1_for(sim, upstream)))["access_token"]
    fails(sim, step2(resource_token), "assertion_wrong_audience")


def test_expired_t1_is_refused(sim, upstream):
    t1 = t1_for(sim, upstream)
    later = EntraSim(sim.directory, SIM_BASE, lambda _: upstream.jwks(), clock=lambda: NOW + 3600,
                     signing_key=sim._key)
    fails(later, step2(t1), "assertion_token_expired")


def test_t1_cannot_reach_the_tool_server(sim, upstream):
    from toolserver.auth import WrongAudience

    with pytest.raises(WrongAudience):
        verify_token(t1_for(sim, upstream), jwks=sim.jwks(), issuer=sim.issuer,
                     audience=TOOLSERVER_APP_ID, clock=clock)


# --- the credential boundary is the blueprint -------------------------------

def test_shared_blueprint_lets_one_pod_act_as_any_of_its_agents(upstream):
    """Not a bug in the sim: Microsoft documents blueprint credentials as shared by
    every agent identity under it. The lab gives each agent its own blueprint because of this."""
    directory = Directory(LAB_TENANT_ID)
    directory.add_app(Application("toolserver", TOOLSERVER_APP_ID, "e1a2b3c4-d5e6-4f70-8192-a3b4c5d6e7f8",
                                  identifier_uri=TOOLSERVER_URI, app_roles=("Tools.Read", "Tools.Publish")))
    shared = directory.add_app(AgentBlueprint("shared", "50000000-0000-4000-8000-000000000001",
                                              "60000000-0000-4000-8000-000000000001"))
    for subject in ("researcher", "writer"):
        shared.add_federated_credential(
            FederatedCredential(name=f"pod-{subject}", issuer=UPSTREAM, subject=subject))
    for name, n in (("researcher", 2), ("writer", 3)):
        directory.add_app(AgentIdentity(name, f"50000000-0000-4000-8000-00000000000{n}",
                                        f"60000000-0000-4000-8000-00000000000{n}",
                                        blueprint_id=shared.app_id, sponsor="sample-user"))
    directory.grant_role("50000000-0000-4000-8000-000000000003", TOOLSERVER_APP_ID, "Tools.Publish")
    sim = EntraSim(directory, SIM_BASE, lambda _: upstream.jwks(), clock=clock)

    t1 = sim.token(step1(upstream.mint("researcher", []), blueprint=shared.app_id,
                         agent="50000000-0000-4000-8000-000000000003"))["access_token"]
    resp = sim.token(step2(t1, agent="50000000-0000-4000-8000-000000000003"))
    claims = jwt.decode(resp["access_token"], options={"verify_signature": False})
    assert claims["roles"] == ["Tools.Publish"]  # the researcher pod now holds the writer's role

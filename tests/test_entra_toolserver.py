"""The tool server accepting simulated Entra Agent ID tokens (v2 session 2)."""

import io
import json

import pytest

from entra.directory import TOKEN_EXCHANGE_AUDIENCE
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
    lab_token_profile,
)
from entra.sim import JWT_BEARER, EntraSim
from issuer.issuer import Issuer
from toolserver.audit import AuditLog
from toolserver.auth import AuthError
from toolserver.entra_profile import EntraProfile
from toolserver.gate import CallDenied, authorize_call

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


def agent_token(sim, upstream, pod, blueprint, agent):
    t1 = sim.token({"grant_type": "client_credentials", "client_id": blueprint,
                    "scope": f"{TOKEN_EXCHANGE_AUDIENCE}/.default", "fmi_path": agent,
                    "client_assertion_type": JWT_BEARER,
                    "client_assertion": upstream.mint(pod, [])})["access_token"]
    return sim.token({"grant_type": "client_credentials", "client_id": agent,
                      "scope": f"{TOOLSERVER_URI}/.default", "client_assertion_type": JWT_BEARER,
                      "client_assertion": t1})["access_token"]


@pytest.fixture
def researcher(sim, upstream):
    return agent_token(sim, upstream, "researcher", RESEARCHER_BLUEPRINT_ID, RESEARCHER_AGENT_ID)


@pytest.fixture
def writer(sim, upstream):
    return agent_token(sim, upstream, "writer", WRITER_BLUEPRINT_ID, WRITER_AGENT_ID)


@pytest.fixture
def sink():
    return io.StringIO()


@pytest.fixture
def call(sim, sink):
    def run(token, tool):
        return authorize_call(f"Bearer {token}", tool, jwks=sim.jwks(), issuer=sim.issuer,
                              audience=TOOLSERVER_APP_ID, audit=AuditLog(sink, clock=clock),
                              clock=clock, profile=lab_token_profile())
    return run


def lines(sink):
    return [json.loads(line) for line in sink.getvalue().splitlines()]


def test_researcher_agent_identity_can_read(call, researcher, sink):
    claims = call(researcher, "search_docs")
    assert claims["lab_agent"] == "researcher"
    assert lines(sink)[-1] == {**lines(sink)[-1], "agent": "researcher", "decision": "allow"}


def test_researcher_agent_identity_cannot_publish(call, researcher, sink):
    with pytest.raises(CallDenied) as denied:
        call(researcher, "publish")
    assert denied.value.reason == "tool_not_allowed"
    assert denied.value.agent == "researcher"


def test_writer_agent_identity_can_publish(call, writer):
    assert call(writer, "publish")["lab_agent"] == "writer"


def test_exchange_token_is_refused_at_the_tool_server(call, sim, upstream, sink):
    t1 = sim.token({"grant_type": "client_credentials", "client_id": RESEARCHER_BLUEPRINT_ID,
                    "scope": f"{TOKEN_EXCHANGE_AUDIENCE}/.default", "fmi_path": RESEARCHER_AGENT_ID,
                    "client_assertion_type": JWT_BEARER,
                    "client_assertion": upstream.mint("researcher", [])})["access_token"]
    with pytest.raises(CallDenied) as denied:
        call(t1, "search_docs")
    assert denied.value.reason == "wrong_audience"
    assert lines(sink)[-1]["agent"] is None


def test_lab_issuer_token_is_refused_in_entra_mode(call, sink):
    lab = Issuer(issuer_url=UPSTREAM, clock=clock)
    with pytest.raises(CallDenied) as denied:
        call(lab.mint("researcher", ["tools:read"]), "search_docs")
    assert denied.value.reason == "invalid_signature"


def test_lab_profile_still_works_without_a_profile(issuer, verify_kwargs):
    sink = io.StringIO()
    claims = authorize_call("Bearer " + issuer.mint("researcher", ["tools:read"]), "search_docs",
                            audit=AuditLog(sink), **verify_kwargs)
    assert claims["lab_agent"] == "researcher"


# --- the profile on its own -------------------------------------------------

def good_claims(**over):
    claims = {"tid": LAB_TENANT_ID, "idtyp": "app", "azp": RESEARCHER_AGENT_ID,
              "oid": RESEARCHER_AGENT_PRINCIPAL_ID, "sub": RESEARCHER_AGENT_PRINCIPAL_ID,
              "xms_act_fct": "11", "xms_sub_fct": "11", "roles": ["Tools.Read"]}
    claims.update(over)
    return {k: v for k, v in claims.items() if v is not None}


def test_profile_maps_agent_and_roles():
    assert lab_token_profile().identity(good_claims()) == ("researcher", ["tools:read"])


def test_profile_ignores_unknown_roles():
    agent, scopes = lab_token_profile().identity(good_claims(roles=["Tools.Read", "Tools.Admin"]))
    assert scopes == ["tools:read"]


@pytest.mark.parametrize(
    "over, reason",
    [
        ({"tid": "00000000-0000-4000-8000-000000000000"}, "wrong_tenant"),
        ({"idtyp": "user"}, "not_app_only"),
        ({"idtyp": None}, "not_app_only"),
        ({"xms_act_fct": None}, "not_agent_identity"),
        ({"xms_act_fct": "13"}, "not_agent_identity"),
        ({"xms_sub_fct": "13"}, "not_agent_identity"),
        ({"azp": WRITER_AGENT_ID}, "identity_mismatch"),
        ({"azp": "00000000-0000-4000-8000-00000000dead"}, "unknown_agent"),
        ({"oid": "00000000-0000-4000-8000-00000000dead"}, "identity_mismatch"),
        ({"roles": "Tools.Read"}, "invalid_token"),
    ],
)
def test_profile_refuses(over, reason):
    with pytest.raises(AuthError) as err:
        lab_token_profile().identity(good_claims(**over))
    assert err.value.reason == reason


def test_facet_claims_are_multivalued_in_any_order():
    agent, _ = lab_token_profile().identity(good_claims(xms_act_fct="3 11", xms_sub_fct="11 5"))
    assert agent == "researcher"


def test_profile_needs_unique_agent_names():
    with pytest.raises(ValueError):
        EntraProfile(LAB_TENANT_ID, {"a": ("x", "p1"), "b": ("x", "p2")}, {})

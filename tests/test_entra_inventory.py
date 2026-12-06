"""Agent inventory: one file drives the sim tenant and the tool server profile (v2 session 3)."""

import io
import textwrap

import pytest

from entra.directory import TOKEN_EXCHANGE_AUDIENCE, AgentIdentity
from entra.inventory import INVENTORY_FILE, InventoryError, load_inventory, parse_inventory
from entra.lab_tenant import TOOLSERVER_APP_ID, TOOLSERVER_URI, build_lab_directory, lab_token_profile
from entra.sim import JWT_BEARER, EntraSim, ExchangeError
from issuer.issuer import Issuer
from toolserver import policy
from toolserver.audit import AuditLog
from toolserver.gate import CallDenied, authorize_call

UPSTREAM = "http://127.0.0.1:8001"
NOW = 1_800_000_000.0


def clock():
    return NOW


# --- the committed inventory agrees with everything else --------------------

def test_inventory_loads():
    inv = load_inventory()
    assert [a.name for a in inv.agents] == ["researcher", "writer"]


def test_inventory_tools_match_the_cedar_policy():
    inv = load_inventory()
    active = {a.name: frozenset(a.allowed_tools) for a in inv.agents if a.status == "active"}
    assert active == dict(policy.AGENT_TOOLS)


def test_sim_directory_holds_exactly_the_inventory_agents():
    inv = load_inventory()
    directory = build_lab_directory(UPSTREAM)
    agents = {a.app_id: a for a in directory.apps() if isinstance(a, AgentIdentity)}
    assert set(agents) == {a.agent_identity_id for a in inv.agents}
    for entry in inv.agents:
        agent = agents[entry.agent_identity_id]
        assert agent.display_name == entry.name
        assert agent.sponsor == entry.sponsor
        assert agent.blueprint_id == entry.blueprint_id
        assert agent.enabled == (entry.status == "active")


def test_granted_roles_give_exactly_the_inventory_tools():
    inv = load_inventory()
    directory = build_lab_directory(UPSTREAM)
    profile = lab_token_profile()
    for entry in inv.agents:
        roles = directory.roles_for(entry.agent_identity_id, TOOLSERVER_APP_ID)
        scopes = {profile.role_scopes[r] for r in roles}
        assert scopes == {policy.TOOLS[t] for t in entry.allowed_tools}


# --- validation -------------------------------------------------------------

GOOD = """
tenant_id: 7d3f5a10-4c2e-4b8a-9f61-0a1b2c3d4e5f
agents:
  - name: a
    status: active
    purpose: p
    owner: o@lab.example
    sponsor: s@lab.example
    risk_tier: low
    allowed_tools: [search_docs]
    upstream_subject: a
    blueprint_id: 10000000-0000-4000-8000-000000000001
    blueprint_principal_id: 10000000-0000-4000-8000-000000000002
    agent_identity_id: 10000000-0000-4000-8000-000000000003
    agent_principal_id: 10000000-0000-4000-8000-000000000004
"""


def test_good_inventory_parses():
    assert parse_inventory(GOOD).agents[0].name == "a"


@pytest.mark.parametrize(
    "old, new, match",
    [
        ("status: active", "status: paused", "status"),
        ("risk_tier: low", "risk_tier: none", "risk_tier"),
        ("sponsor: s@lab.example", "sponsor: ''", "sponsor"),
        ("owner: o@lab.example", "owner: ''", "owner"),
        ("allowed_tools: [search_docs]", "allowed_tools: [rm_rf]", "unknown tool"),
        ("allowed_tools: [search_docs]", "allowed_tools: []", "allowed_tools"),
        ("agent_identity_id: 10000000-0000-4000-8000-000000000003",
         "agent_identity_id: not-a-guid", "agent_identity_id"),
        ("    purpose: p\n", "", "purpose"),
        ("    purpose: p\n", "    purpose: p\n    extra: x\n", "unknown field"),
    ],
)
def test_bad_entries_are_rejected(old, new, match):
    assert old in GOOD
    with pytest.raises(InventoryError, match=match):
        parse_inventory(GOOD.replace(old, new))


def test_names_and_ids_must_be_unique():
    entry = GOOD.split("agents:\n")[1]
    with pytest.raises(InventoryError, match="duplicate"):
        parse_inventory(GOOD + entry)


def test_yaml_tags_are_not_executed():
    with pytest.raises(InventoryError):
        parse_inventory("!!python/object/apply:os.system ['true']")


def test_committed_file_is_the_default():
    assert INVENTORY_FILE.name == "agents.yaml" and INVENTORY_FILE.parent.name == "inventory"


# --- retiring an agent ------------------------------------------------------

@pytest.fixture
def retired_writer():
    text = INVENTORY_FILE.read_text()
    marker = "  - name: writer\n    status: active"
    assert marker in text
    return parse_inventory(text.replace(marker, "  - name: writer\n    status: retired"))


def test_retired_agent_gets_no_exchange_token(retired_writer):
    upstream = Issuer(issuer_url=UPSTREAM, audience=TOKEN_EXCHANGE_AUDIENCE, clock=clock)
    sim = EntraSim(build_lab_directory(UPSTREAM, retired_writer), "http://127.0.0.1:8004",
                   lambda _: upstream.jwks(), clock=clock)
    writer = next(a for a in retired_writer.agents if a.name == "writer")
    with pytest.raises(ExchangeError) as err:
        sim.token({"grant_type": "client_credentials", "client_id": writer.blueprint_id,
                   "scope": f"{TOKEN_EXCHANGE_AUDIENCE}/.default",
                   "fmi_path": writer.agent_identity_id, "client_assertion_type": JWT_BEARER,
                   "client_assertion": upstream.mint("writer", [])})
    assert err.value.reason == "agent_identity_disabled"


def test_token_minted_before_retirement_is_refused_by_the_tool_server(retired_writer):
    upstream = Issuer(issuer_url=UPSTREAM, audience=TOKEN_EXCHANGE_AUDIENCE, clock=clock)
    sim = EntraSim(build_lab_directory(UPSTREAM), "http://127.0.0.1:8004",
                   lambda _: upstream.jwks(), clock=clock)
    writer = next(a for a in retired_writer.agents if a.name == "writer")
    t1 = sim.token({"grant_type": "client_credentials", "client_id": writer.blueprint_id,
                    "scope": f"{TOKEN_EXCHANGE_AUDIENCE}/.default",
                    "fmi_path": writer.agent_identity_id, "client_assertion_type": JWT_BEARER,
                    "client_assertion": upstream.mint("writer", [])})["access_token"]
    token = sim.token({"grant_type": "client_credentials", "client_id": writer.agent_identity_id,
                       "scope": f"{TOOLSERVER_URI}/.default", "client_assertion_type": JWT_BEARER,
                       "client_assertion": t1})["access_token"]

    sink = io.StringIO()
    with pytest.raises(CallDenied) as denied:
        authorize_call(f"Bearer {token}", "publish", jwks=sim.jwks(), issuer=sim.issuer,
                       audience=TOOLSERVER_APP_ID, audit=AuditLog(sink, clock=clock), clock=clock,
                       profile=lab_token_profile(retired_writer))
    assert denied.value.reason == "unknown_agent"

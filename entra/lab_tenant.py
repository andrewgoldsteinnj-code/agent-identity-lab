"""The lab's sample tenant. Every id here is a fictional sample GUID.

`build_lab_directory` uses the Entra Agent ID model: each agent has its own
blueprint (the credential boundary), the blueprint trusts one subject from
the upstream issuer (the lab issuer today, a kind cluster's ServiceAccount
tokens later), and one agent identity with a sponsor sits under it.
`build_classic_directory` is the same tenant with plain app registrations,
the "before" picture of Microsoft's app-registration-to-Agent-ID migration.
toolserver is the resource: it defines app roles, and each agent is granted
only the role its tools need.
"""

from entra.directory import (
    AgentBlueprint,
    AgentIdentity,
    Application,
    Directory,
    FederatedCredential,
)
from entra.inventory import Inventory, load_inventory
from toolserver import policy
from toolserver.entra_profile import EntraProfile

_INVENTORY = load_inventory()
_RESEARCHER = _INVENTORY.agent("researcher")
_WRITER = _INVENTORY.agent("writer")

LAB_TENANT_ID = _INVENTORY.tenant_id
TOOLSERVER_APP_ID = "5b9e2c47-8d1a-4f36-a0e2-6c7d8e9f0a1b"  # sample
TOOLSERVER_PRINCIPAL_ID = "e1a2b3c4-d5e6-4f70-8192-a3b4c5d6e7f8"  # sample
TOOLSERVER_URI = "api://agent-identity-lab-toolserver"
# Classic app registrations (build_classic_directory) keep their own sample ids.
RESEARCHER_APP_ID = "3a8f1d62-0b4c-4e9a-8d75-1f2e3a4b5c6d"  # sample
RESEARCHER_PRINCIPAL_ID = "9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f"  # sample
WRITER_APP_ID = "6e2a9b13-7c5d-4f8e-9a01-2b3c4d5e6f70"  # sample
WRITER_PRINCIPAL_ID = "b4c5d6e7-f809-4a1b-9c2d-3e4f5a6b7c8d"  # sample
# Agent ID objects come from inventory/agents.yaml.
RESEARCHER_BLUEPRINT_ID = _RESEARCHER.blueprint_id
RESEARCHER_BLUEPRINT_PRINCIPAL_ID = _RESEARCHER.blueprint_principal_id
RESEARCHER_AGENT_ID = _RESEARCHER.agent_identity_id
RESEARCHER_AGENT_PRINCIPAL_ID = _RESEARCHER.agent_principal_id
WRITER_BLUEPRINT_ID = _WRITER.blueprint_id
WRITER_BLUEPRINT_PRINCIPAL_ID = _WRITER.blueprint_principal_id
WRITER_AGENT_ID = _WRITER.agent_identity_id
WRITER_AGENT_PRINCIPAL_ID = _WRITER.agent_principal_id

ROLE_READ = "Tools.Read"
ROLE_PUBLISH = "Tools.Publish"


ROLE_SCOPES = {ROLE_READ: "tools:read", ROLE_PUBLISH: "tools:publish"}


def _with_toolserver() -> Directory:
    directory = Directory(LAB_TENANT_ID)
    directory.add_app(Application(
        "toolserver", TOOLSERVER_APP_ID, TOOLSERVER_PRINCIPAL_ID,
        identifier_uri=TOOLSERVER_URI, app_roles=(ROLE_READ, ROLE_PUBLISH),
    ))
    return directory


def _role_for_tool(tool: str) -> str:
    scope = policy.TOOLS[tool]
    return next(role for role, s in ROLE_SCOPES.items() if s == scope)


def build_lab_directory(upstream_issuer: str, inventory: Inventory | None = None) -> Directory:
    """Agent ID model from the inventory: one blueprint and one agent identity per agent.

    A retired agent stays in the directory, disabled, so its exchanges are refused.
    """
    inventory = inventory or _INVENTORY
    directory = _with_toolserver()
    for entry in inventory.agents:
        blueprint = directory.add_app(AgentBlueprint(
            f"{entry.name}-blueprint", entry.blueprint_id, entry.blueprint_principal_id))
        blueprint.add_federated_credential(FederatedCredential(
            name=f"lab-{entry.name}", issuer=upstream_issuer, subject=entry.upstream_subject))
        directory.add_app(AgentIdentity(
            entry.name, entry.agent_identity_id, entry.agent_principal_id,
            blueprint_id=entry.blueprint_id, sponsor=entry.sponsor, enabled=entry.active))
        for tool in entry.allowed_tools:
            directory.grant_role(entry.agent_identity_id, TOOLSERVER_APP_ID, _role_for_tool(tool))
    return directory


def lab_token_profile(inventory: Inventory | None = None) -> EntraProfile:
    """How the tool server reads this tenant's agent tokens. Retired agents are unknown."""
    inventory = inventory or _INVENTORY
    return EntraProfile(
        inventory.tenant_id,
        {a.agent_identity_id: (a.name, a.agent_principal_id) for a in inventory.agents if a.active},
        ROLE_SCOPES,
    )


def build_classic_directory(upstream_issuer: str) -> Directory:
    """Plain app registrations, one per agent, each with its own credential."""
    directory = _with_toolserver()
    agents = [
        ("researcher", RESEARCHER_APP_ID, RESEARCHER_PRINCIPAL_ID, ROLE_READ),
        ("writer", WRITER_APP_ID, WRITER_PRINCIPAL_ID, ROLE_PUBLISH),
    ]
    for name, app_id, principal_id, role in agents:
        app = directory.add_app(Application(name, app_id, principal_id))
        app.add_federated_credential(
            FederatedCredential(name=f"lab-{name}", issuer=upstream_issuer, subject=name)
        )
        directory.grant_role(app_id, TOOLSERVER_APP_ID, role)
    return directory

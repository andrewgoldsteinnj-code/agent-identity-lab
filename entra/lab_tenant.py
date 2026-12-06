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
from toolserver.entra_profile import EntraProfile

LAB_TENANT_ID = "7d3f5a10-4c2e-4b8a-9f61-0a1b2c3d4e5f"  # sample
TOOLSERVER_APP_ID = "5b9e2c47-8d1a-4f36-a0e2-6c7d8e9f0a1b"  # sample
TOOLSERVER_PRINCIPAL_ID = "e1a2b3c4-d5e6-4f70-8192-a3b4c5d6e7f8"  # sample
TOOLSERVER_URI = "api://agent-identity-lab-toolserver"
RESEARCHER_APP_ID = "3a8f1d62-0b4c-4e9a-8d75-1f2e3a4b5c6d"  # sample
RESEARCHER_PRINCIPAL_ID = "9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f"  # sample
WRITER_APP_ID = "6e2a9b13-7c5d-4f8e-9a01-2b3c4d5e6f70"  # sample
WRITER_PRINCIPAL_ID = "b4c5d6e7-f809-4a1b-9c2d-3e4f5a6b7c8d"  # sample

RESEARCHER_BLUEPRINT_ID = "8f4c2a91-3d6e-4b7f-9a10-b2c3d4e5f607"  # sample
RESEARCHER_BLUEPRINT_PRINCIPAL_ID = "2d7e9f10-a1b2-4c3d-8e4f-5a6b7c8d9e0f"  # sample
RESEARCHER_AGENT_ID = "c6d7e8f9-0a1b-4c2d-9e3f-4a5b6c7d8e9f"  # sample
RESEARCHER_AGENT_PRINCIPAL_ID = "f0e1d2c3-b4a5-4968-8776-655443322110"  # sample
WRITER_BLUEPRINT_ID = "4b5c6d7e-8f90-4a1b-8c2d-3e4f5a6b7c8e"  # sample
WRITER_BLUEPRINT_PRINCIPAL_ID = "a9b8c7d6-e5f4-4321-9fed-cba987654321"  # sample
WRITER_AGENT_ID = "1e2f3a4b-5c6d-4e7f-8a9b-0c1d2e3f4a5b"  # sample
WRITER_AGENT_PRINCIPAL_ID = "d4e5f6a7-b8c9-4d0e-9f1a-2b3c4d5e6f7a"  # sample
SAMPLE_SPONSOR = "sample-sponsor@lab.example"  # sample user; a real sponsor is a user object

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


def build_lab_directory(upstream_issuer: str) -> Directory:
    """Agent ID model: one blueprint and one agent identity per agent."""
    directory = _with_toolserver()
    agents = [
        ("researcher", RESEARCHER_BLUEPRINT_ID, RESEARCHER_BLUEPRINT_PRINCIPAL_ID,
         RESEARCHER_AGENT_ID, RESEARCHER_AGENT_PRINCIPAL_ID, ROLE_READ),
        ("writer", WRITER_BLUEPRINT_ID, WRITER_BLUEPRINT_PRINCIPAL_ID,
         WRITER_AGENT_ID, WRITER_AGENT_PRINCIPAL_ID, ROLE_PUBLISH),
    ]
    for name, bp_id, bp_principal, agent_id, agent_principal, role in agents:
        blueprint = directory.add_app(AgentBlueprint(f"{name}-blueprint", bp_id, bp_principal))
        blueprint.add_federated_credential(
            FederatedCredential(name=f"lab-{name}", issuer=upstream_issuer, subject=name))
        directory.add_app(AgentIdentity(name, agent_id, agent_principal,
                                        blueprint_id=bp_id, sponsor=SAMPLE_SPONSOR))
        directory.grant_role(agent_id, TOOLSERVER_APP_ID, role)
    return directory


def lab_token_profile() -> EntraProfile:
    """How the tool server reads this tenant's agent tokens."""
    return EntraProfile(
        LAB_TENANT_ID,
        {RESEARCHER_AGENT_ID: ("researcher", RESEARCHER_AGENT_PRINCIPAL_ID),
         WRITER_AGENT_ID: ("writer", WRITER_AGENT_PRINCIPAL_ID)},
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

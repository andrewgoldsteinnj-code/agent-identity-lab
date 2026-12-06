"""The lab's sample tenant. Every id here is a fictional sample GUID.

researcher and writer are client apps, one per agent, each trusting one
subject from the upstream issuer (the lab issuer today, a kind cluster's
ServiceAccount tokens later). toolserver is the resource: it defines app
roles, and each agent is granted only the role its tools need.
"""

from entra.directory import Application, Directory, FederatedCredential

LAB_TENANT_ID = "7d3f5a10-4c2e-4b8a-9f61-0a1b2c3d4e5f"  # sample
TOOLSERVER_APP_ID = "5b9e2c47-8d1a-4f36-a0e2-6c7d8e9f0a1b"  # sample
TOOLSERVER_PRINCIPAL_ID = "e1a2b3c4-d5e6-4f70-8192-a3b4c5d6e7f8"  # sample
TOOLSERVER_URI = "api://agent-identity-lab-toolserver"
RESEARCHER_APP_ID = "3a8f1d62-0b4c-4e9a-8d75-1f2e3a4b5c6d"  # sample
RESEARCHER_PRINCIPAL_ID = "9c1d2e3f-4a5b-4c6d-8e7f-0a1b2c3d4e5f"  # sample
WRITER_APP_ID = "6e2a9b13-7c5d-4f8e-9a01-2b3c4d5e6f70"  # sample
WRITER_PRINCIPAL_ID = "b4c5d6e7-f809-4a1b-9c2d-3e4f5a6b7c8d"  # sample

ROLE_READ = "Tools.Read"
ROLE_PUBLISH = "Tools.Publish"


def build_lab_directory(upstream_issuer: str) -> Directory:
    directory = Directory(LAB_TENANT_ID)
    directory.add_app(Application(
        "toolserver", TOOLSERVER_APP_ID, TOOLSERVER_PRINCIPAL_ID,
        identifier_uri=TOOLSERVER_URI, app_roles=(ROLE_READ, ROLE_PUBLISH),
    ))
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

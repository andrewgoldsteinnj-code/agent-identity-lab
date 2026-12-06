"""The lab tenant's directory: apps, federated identity credentials, app roles.

Rules on federated identity credentials follow Microsoft's documented limits
(checked Dec 6, 2026, against Microsoft Learn, "Important considerations and
restrictions for federated identity credentials"):
- at most 20 per application;
- the issuer and subject pair is unique on an app;
- exactly one audience, recommended value api://AzureADTokenExchange;
- issuer, subject and audience up to 600 characters, no wildcards;
- name 3 to 120 characters, URL friendly, first character alphanumeric.
Leading or trailing whitespace is refused here too, since Entra blocks an
exchange whose issuer claim has it.
"""

import re
from dataclasses import dataclass, field

TOKEN_EXCHANGE_AUDIENCE = "api://AzureADTokenExchange"
MAX_FEDERATED_CREDENTIALS = 20
MAX_FIELD_CHARS = 600
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{2,119}")


class DirectoryError(ValueError):
    pass


def _check_value(label: str, value) -> None:
    if not isinstance(value, str) or not value:
        raise DirectoryError(f"{label} must be a non-empty string")
    if len(value) > MAX_FIELD_CHARS:
        raise DirectoryError(f"{label} is over {MAX_FIELD_CHARS} characters")
    if value != value.strip():
        raise DirectoryError(f"{label} has leading or trailing whitespace")
    if "*" in value:
        raise DirectoryError(f"{label} has a wildcard; wildcards are not supported")


@dataclass(frozen=True)
class FederatedCredential:
    name: str
    issuer: str
    subject: str
    audiences: tuple[str, ...] = (TOKEN_EXCHANGE_AUDIENCE,)

    def __post_init__(self):
        if not isinstance(self.name, str) or not _NAME.fullmatch(self.name):
            raise DirectoryError("name must be 3-120 URL-friendly characters, alphanumeric first")
        _check_value("issuer", self.issuer)
        _check_value("subject", self.subject)
        if not isinstance(self.audiences, tuple) or len(self.audiences) != 1:
            raise DirectoryError("audiences must hold exactly one value")
        _check_value("audience", self.audiences[0])


@dataclass
class Application:
    """An app registration and its service principal, as one object.

    `app_id` is the application (client) id; `principal_id` is the service
    principal's object id, which Entra puts in `oid` and `sub` of app-only
    tokens.
    """

    display_name: str
    app_id: str
    principal_id: str
    identifier_uri: str | None = None
    app_roles: tuple[str, ...] = ()
    federated_credentials: list[FederatedCredential] = field(default_factory=list)

    def add_federated_credential(self, credential: FederatedCredential) -> None:
        existing = self.federated_credentials
        if len(existing) >= MAX_FEDERATED_CREDENTIALS:
            raise DirectoryError(
                f"an app holds at most {MAX_FEDERATED_CREDENTIALS} federated credentials"
            )
        if any(c.name == credential.name for c in existing):
            raise DirectoryError(f"credential name {credential.name!r} already used")
        if any(c.issuer == credential.issuer and c.subject == credential.subject for c in existing):
            raise DirectoryError("issuer and subject pair already used on this app")
        existing.append(credential)


@dataclass
class AgentBlueprint(Application):
    """An agent identity blueprint: holds the credentials, impersonates its children.

    Microsoft documents blueprint credentials as shared by every agent identity
    created from it, so a blueprint is a credential boundary.
    """


@dataclass
class AgentIdentity(Application):
    """An agent identity: no credentials of its own, one parent blueprint, a sponsor."""

    blueprint_id: str = field(default="", kw_only=True)
    sponsor: str = field(default="", kw_only=True)
    enabled: bool = field(default=True, kw_only=True)

    def __post_init__(self):
        if not isinstance(self.sponsor, str) or not self.sponsor.strip():
            raise DirectoryError("an agent identity needs a sponsor")
        if not isinstance(self.blueprint_id, str) or not self.blueprint_id:
            raise DirectoryError("an agent identity needs a parent blueprint")

    def add_federated_credential(self, credential: FederatedCredential) -> None:
        raise DirectoryError("agent identities hold no credentials; put them on the blueprint")


class Directory:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id
        self._apps: dict[str, Application] = {}
        self._grants: dict[tuple[str, str], list[str]] = {}

    def add_app(self, app: Application) -> Application:
        if app.app_id in self._apps:
            raise DirectoryError(f"app {app.app_id} already exists")
        if isinstance(app, AgentIdentity) and not isinstance(
                self._apps.get(app.blueprint_id), AgentBlueprint):
            raise DirectoryError("an agent identity's parent must be a blueprint in this tenant")
        self._apps[app.app_id] = app
        return app

    def app(self, app_id) -> Application | None:
        return self._apps.get(app_id) if isinstance(app_id, str) else None

    def apps(self) -> list[Application]:
        return list(self._apps.values())

    def resource_for(self, name: str) -> Application | None:
        """An app that exposes roles, found by identifier URI or app id."""
        for app in self._apps.values():
            if app.app_roles and name in (app.identifier_uri, app.app_id):
                return app
        return None

    def grant_role(self, client_id: str, resource_id: str, role: str) -> None:
        client, resource = self.app(client_id), self.app(resource_id)
        if client is None or resource is None:
            raise DirectoryError("unknown client or resource app")
        if role not in resource.app_roles:
            raise DirectoryError(f"role {role!r} is not defined on {resource.display_name}")
        roles = self._grants.setdefault((client_id, resource_id), [])
        if role not in roles:
            roles.append(role)

    def roles_for(self, client_id: str, resource_id: str) -> list[str]:
        return list(self._grants.get((client_id, resource_id), []))

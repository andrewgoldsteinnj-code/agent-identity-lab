"""Read simulated Entra Agent ID tokens as lab identities (Identity Lab v2, D30).

After the gate has checked signature, issuer, audience and lifetime, a token
profile turns the claims into the lab's (agent name, scopes). This one follows
Microsoft's guidance for APIs that accept Agent ID tokens: check the tenant,
an app-only token (`idtyp=app`), agent identity facets (`xms_act_fct` and
`xms_sub_fct` contain 11), a known client (`azp`) whose object id (`oid`, and
`sub`) is the one expected, and permissions from `roles`. The blueprint
(`xms_par_app_azp`) is not used to authorize, as Microsoft advises.

Cedar keeps its agent names: the mapping from Entra ids to a name happens
here, from a fixed table, never from a display name in the token.
"""

from collections.abc import Mapping

from toolserver.auth import AuthError

AGENT_IDENTITY_FACET = "11"


class ProfileError(AuthError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _facets(value) -> list[str]:
    return value.split() if isinstance(value, str) else []


class EntraProfile:
    def __init__(self, tenant_id: str, agents: Mapping[str, tuple[str, str]],
                 role_scopes: Mapping[str, str]):
        """`agents` maps an agent identity's app id to (lab agent name, object id)."""
        names = [name for name, _ in agents.values()]
        if len(names) != len(set(names)):
            raise ValueError("each agent name must map from exactly one agent identity")
        self.tenant_id = tenant_id
        self._agents = dict(agents)
        self._role_scopes = dict(role_scopes)

    def identity(self, claims: Mapping) -> tuple[str, list[str]]:
        if claims.get("tid") != self.tenant_id:
            raise ProfileError("wrong_tenant")
        if claims.get("idtyp") != "app":
            raise ProfileError("not_app_only")
        if (AGENT_IDENTITY_FACET not in _facets(claims.get("xms_act_fct"))
                or AGENT_IDENTITY_FACET not in _facets(claims.get("xms_sub_fct"))):
            raise ProfileError("not_agent_identity")
        known = self._agents.get(claims.get("azp")) if isinstance(claims.get("azp"), str) else None
        if known is None:
            raise ProfileError("unknown_agent")
        name, object_id = known
        if claims.get("oid") != object_id or claims.get("sub") != object_id:
            raise ProfileError("identity_mismatch")
        roles = claims.get("roles", [])
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            raise ProfileError("invalid_token")
        return name, [self._role_scopes[r] for r in roles if r in self._role_scopes]

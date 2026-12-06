"""DEV-ONLY simulated Entra token endpoint ("simulated Entra").

Implements the client credentials grant with a federated client assertion,
the way a workload exchanges an external token (a Kubernetes ServiceAccount
token, a GitHub OIDC token) for an Entra access token:

    POST /{tenant}/oauth2/v2.0/token
    grant_type=client_credentials
    client_id=<app id>
    scope=<resource identifier URI or app id>/.default
    client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
    client_assertion=<external token>

Order of checks matters: the assertion's iss and sub are matched against the
client app's federated credentials BEFORE any key is fetched, so a token
naming an attacker's issuer never makes this service reach out to it.

Entra Agent ID's two-step exchange (autonomous app flow) is supported:
  1. the blueprint presents its upstream token with `fmi_path=<agent identity
     app id>` and scope api://AzureADTokenExchange/.default, and gets T1;
  2. the agent identity presents T1 as its own client_assertion and gets a
     resource token carrying the agent claims (xms_act_fct, xms_sub_fct,
     xms_par_app_azp).
T1's claim layout is the lab's own; Microsoft documents what Entra checks
about T1, not its exact contents.

Not implemented: client secrets and certificates (refused on purpose), the
on-behalf-of flow, agent user accounts, and assertion replay checks.
"""

import secrets
import time
from collections.abc import Callable, Mapping

import jwt

from entra.directory import (
    TOKEN_EXCHANGE_AUDIENCE,
    AgentBlueprint,
    AgentIdentity,
    Directory,
)
from issuer.keys import ALGORITHM, SigningKey, generate_signing_key, public_jwk
from toolserver.audit import AuditLog
from toolserver.auth import AuthError, verify_token

JWT_BEARER = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
TOKEN_TTL_SECONDS = 300
LAB_NOTE = ("DEV-ONLY simulated Entra token service for the Agent Identity Lab. "
            "Not Microsoft Entra.")
AUDIT_TOOL = "token_exchange"


class ExchangeError(Exception):
    """A refused exchange. `error` is the OAuth code, `reason` the lab's audit reason."""

    def __init__(self, error: str, reason: str, status: int = 400):
        super().__init__(reason)
        self.error = error
        self.reason = reason
        self.status = status

    def body(self) -> dict:
        return {"error": self.error, "error_description": self.reason}


class EntraSim:
    def __init__(
        self,
        directory: Directory,
        base_url: str,
        jwks_for_issuer: Callable[[str], dict],
        *,
        clock: Callable[[], float] = time.time,
        signing_key: SigningKey | None = None,
        token_ttl: int = TOKEN_TTL_SECONDS,
        audit: AuditLog | None = None,
    ):
        self.directory = directory
        self.base_url = base_url.rstrip("/")
        self._jwks_for_issuer = jwks_for_issuer
        self._clock = clock
        self._key = signing_key or generate_signing_key()
        self._ttl = token_ttl
        self._audit = audit

    @property
    def tenant_path(self) -> str:
        return f"{self.base_url}/{self.directory.tenant_id}"

    @property
    def issuer(self) -> str:
        return f"{self.tenant_path}/v2.0"

    def jwks(self) -> dict:
        return {"keys": [public_jwk(self._key)]}

    def discovery(self) -> dict:
        return {
            "issuer": self.issuer,
            "token_endpoint": f"{self.tenant_path}/oauth2/v2.0/token",
            "jwks_uri": f"{self.tenant_path}/discovery/v2.0/keys",
            "token_endpoint_auth_methods_supported": ["private_key_jwt"],
            "id_token_signing_alg_values_supported": [ALGORITHM],
            "x-lab-note": LAB_NOTE,
        }

    # -- token endpoint ----------------------------------------------------

    def token(self, form: Mapping[str, str]) -> dict:
        try:
            client, response = self._exchange(form)
        except ExchangeError as err:
            self._record(None, "deny", err.reason)
            raise
        self._record(client.display_name, "allow", "ok")
        return response

    def _record(self, agent, decision: str, reason: str) -> None:
        if self._audit is None:
            return
        try:
            self._audit.record(agent, AUDIT_TOOL, decision, reason)
        except Exception as exc:  # fail closed, as the tool gate does (D8)
            raise ExchangeError("temporarily_unavailable", "audit_unavailable", 503) from exc

    def _exchange(self, form: Mapping[str, str]):
        if form.get("grant_type") != "client_credentials":
            raise ExchangeError("unsupported_grant_type", "unsupported_grant_type")
        if "client_secret" in form:
            raise ExchangeError("invalid_request", "secrets_not_supported")
        assertion = form.get("client_assertion")
        if form.get("client_assertion_type") != JWT_BEARER or not assertion:
            raise ExchangeError("invalid_request", "client_assertion_required")

        client = self.directory.app(form.get("client_id"))
        if client is None:
            raise ExchangeError("invalid_client", "unknown_client", 401)
        fmi_path = form.get("fmi_path")
        if fmi_path is not None and not isinstance(client, AgentBlueprint):
            raise ExchangeError("invalid_request", "fmi_path_not_allowed")

        if isinstance(client, AgentIdentity):  # step 2: T1 for a resource token
            self._check_enabled(client)
            resource = self._resource(form.get("scope"))
            self._verify_exchange_token(client, assertion)
            return client, self._mint(client, resource)

        if isinstance(client, AgentBlueprint):  # step 1: upstream token for T1
            if not fmi_path:
                raise ExchangeError("invalid_request", "fmi_path_required")
            if form.get("scope") != f"{TOKEN_EXCHANGE_AUDIENCE}/.default":
                raise ExchangeError("invalid_scope", "scope_must_be_token_exchange")
            agent = self.directory.app(fmi_path)
            if not isinstance(agent, AgentIdentity):
                raise ExchangeError("invalid_request", "unknown_agent_identity")
            if agent.blueprint_id != client.app_id:
                raise ExchangeError("invalid_request", "agent_not_child_of_blueprint")
            self._check_enabled(agent)
            self._verify_upstream(client, assertion)
            return agent, self._mint_exchange_token(client, agent)

        resource = self._resource(form.get("scope"))
        self._verify_upstream(client, assertion)
        return client, self._mint(client, resource)

    @staticmethod
    def _check_enabled(agent) -> None:
        if not agent.enabled:
            raise ExchangeError("invalid_client", "agent_identity_disabled", 401)

    def _verify_upstream(self, client, assertion: str) -> None:
        credential = self._matching_credential(client, assertion)
        try:
            jwks = self._jwks_for_issuer(credential.issuer)
        except Exception as exc:
            raise ExchangeError("invalid_client", "issuer_keys_unavailable", 401) from exc
        self._verify(assertion, jwks, credential.issuer, credential.audiences[0])

    def _verify(self, assertion, jwks, issuer, audience) -> dict:
        try:
            return verify_token(assertion, jwks=jwks, issuer=issuer, audience=audience,
                                clock=self._clock)
        except AuthError as exc:
            raise ExchangeError("invalid_client", f"assertion_{exc.reason}", 401) from exc

    def _verify_exchange_token(self, agent, assertion: str) -> None:
        try:
            # Reads only `iss` to pick the verify path; the next lines verify the signature
            # against this issuer's keys before any claim is trusted.
            iss = jwt.decode(assertion, options={"verify_signature": False}).get("iss")  # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode
        except jwt.PyJWTError as exc:
            raise ExchangeError("invalid_client", "malformed_assertion", 401) from exc
        if iss != self.issuer:
            raise ExchangeError("invalid_client", "exchange_token_required", 401)
        claims = self._verify(assertion, self.jwks(), self.issuer, TOKEN_EXCHANGE_AUDIENCE)
        if claims.get("sub") != agent.app_id or claims.get("azp") != agent.blueprint_id:
            raise ExchangeError("invalid_client", "exchange_token_subject_mismatch", 401)

    def _resource(self, scope):
        if not isinstance(scope, str) or not scope.endswith("/.default") or " " in scope:
            raise ExchangeError("invalid_scope", "scope_must_be_default")
        resource = self.directory.resource_for(scope[: -len("/.default")])
        if resource is None:
            raise ExchangeError("invalid_scope", "unknown_resource")
        return resource

    def _matching_credential(self, client, assertion: str):
        try:
            # Reads `iss` and `sub` only to find the federated credential; the caller then
            # verifies the signature with that credential's issuer keys (_verify).
            unverified = jwt.decode(assertion, options={"verify_signature": False})  # nosemgrep: python.jwt.security.unverified-jwt-decode.unverified-jwt-decode
        except jwt.PyJWTError as exc:
            raise ExchangeError("invalid_client", "malformed_assertion", 401) from exc
        iss, sub = unverified.get("iss"), unverified.get("sub")
        trusted = [c for c in client.federated_credentials if c.issuer == iss]
        if not trusted:
            raise ExchangeError("invalid_client", "issuer_not_trusted", 401)
        for credential in trusted:
            if credential.subject == sub:
                return credential
        raise ExchangeError("invalid_client", "subject_mismatch", 401)

    def _sign(self, claims: dict) -> dict:
        token = jwt.encode(claims, self._key.private_key, algorithm=ALGORITHM,
                           headers={"kid": self._key.kid, "typ": "JWT"})
        return {"token_type": "Bearer", "expires_in": self._ttl, "access_token": token}

    def _base_claims(self, audience: str) -> dict:
        now = int(self._clock())
        return {
            "aud": audience,
            "iss": self.issuer,
            "iat": now,
            "nbf": now,
            "exp": now + self._ttl,
            "tid": self.directory.tenant_id,
            "idtyp": "app",
            "ver": "2.0",
            "uti": secrets.token_urlsafe(16),
        }

    def _mint_exchange_token(self, blueprint, agent) -> dict:
        # T1: bound to the blueprint (azp) and to one child agent identity (sub).
        claims = self._base_claims(TOKEN_EXCHANGE_AUDIENCE)
        claims.update({"sub": agent.app_id, "azp": blueprint.app_id, "oid": blueprint.principal_id})
        return self._sign(claims)

    def _mint(self, client, resource) -> dict:
        claims = self._base_claims(resource.app_id)
        claims.update({
            "sub": client.principal_id,
            "oid": client.principal_id,
            "azp": client.app_id,
        })
        if isinstance(client, AgentIdentity):
            claims.update({
                "xms_act_fct": "11",
                "xms_sub_fct": "11",
                "xms_idrel": "7",
                "xms_par_app_azp": client.blueprint_id,
            })
        roles = self.directory.roles_for(client.app_id, resource.app_id)
        if roles:
            claims["roles"] = roles
        return self._sign(claims)

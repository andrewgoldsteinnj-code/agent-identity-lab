"""Who is asking for a lab token, when the lab runs on Kubernetes (D33).

Each agent pod gets a projected ServiceAccount token from the kubelet: signed by
the cluster, for the audience `agent-identity-lab-issuer`, short-lived, and bound
to that pod. The agent sends it with its `/token` request, and the issuer mints a
lab token only for the agent that ServiceAccount maps to.

The issuer checks the token offline against the cluster's public signing keys
(its JWKS, copied into a ConfigMap at deploy time), so the issuer pod needs no
Kubernetes API token, no RBAC and no route to the API server. The cost: a token
stays good until it expires even if its pod is deleted, because only the API
server's TokenReview knows that (see DECISIONS D33).
"""

import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType

from issuer.agents import AGENT_SERVICE_ACCOUNTS
from toolserver.auth import AuthError, verify_token

DEFAULT_CLUSTER_AUDIENCE = "agent-identity-lab-issuer"
DEFAULT_NAMESPACE = "agent-identity-lab"
# Projected tokens in the lab ask for 600 s, the shortest the kubelet allows. Anything
# that lives longer than an hour was not made for this lab, so it is refused.
MAX_TOKEN_LIFETIME = 3600


class NotALabAgent(Exception):
    """The cluster token is genuine, but it does not belong to a lab agent's pod."""

    reason = "not_a_lab_agent"


@dataclass(frozen=True)
class ClusterTrust:
    jwks: dict
    issuer: str
    audience: str = DEFAULT_CLUSTER_AUDIENCE
    namespace: str = DEFAULT_NAMESPACE
    service_accounts: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType(dict(AGENT_SERVICE_ACCOUNTS)))
    clock: Callable[[], float] = time.time

    def agent_for(self, token: str | None) -> str:
        """Return the lab agent this cluster token speaks for.

        Raises AuthError (bad or missing token) or NotALabAgent (a real token,
        but not from a lab agent's pod in the lab namespace).
        """
        claims = verify_token(token, jwks=self.jwks, issuer=self.issuer,
                              audience=self.audience, clock=self.clock)
        if claims["exp"] - claims["iat"] > MAX_TOKEN_LIFETIME:
            raise NotALabAgent("token lives longer than a projected lab token may")
        k8s = claims.get("kubernetes.io")
        if not isinstance(k8s, dict):
            raise NotALabAgent("not a Kubernetes ServiceAccount token")
        sa = k8s.get("serviceaccount")
        pod = k8s.get("pod")
        sa_name = sa.get("name") if isinstance(sa, dict) else None
        if not isinstance(pod, dict) or not pod.get("name"):
            # `kubectl create token` makes tokens with no pod; only a pod's own
            # projected token may ask for a lab token.
            raise NotALabAgent("token is not bound to a pod")
        if k8s.get("namespace") != self.namespace:
            raise NotALabAgent("token is from another namespace")
        if not isinstance(sa_name, str) or sa_name not in self.service_accounts:
            raise NotALabAgent("ServiceAccount is not a lab agent")
        if claims["sub"] != f"system:serviceaccount:{self.namespace}:{sa_name}":
            raise NotALabAgent("sub does not match the ServiceAccount")
        return self.service_accounts[sa_name]


def load_jwks(path: str) -> dict:
    """Read the cluster's JWKS from a file and fail closed if it holds no usable keys."""
    with open(path, encoding="utf-8") as f:
        jwks = json.load(f)
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not keys:
        raise ValueError(f"{path}: no keys in the cluster JWKS")
    for key in keys:
        if not isinstance(key, dict) or "d" in key:
            raise ValueError(f"{path}: the cluster JWKS must hold public keys only")
    return jwks


__all__ = ["AuthError", "ClusterTrust", "NotALabAgent", "load_jwks",
           "DEFAULT_CLUSTER_AUDIENCE", "DEFAULT_NAMESPACE"]

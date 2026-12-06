"""Per-agent identity on Kubernetes (DECISIONS D29).

The issuer mints a lab token only for the agent whose pod's projected
ServiceAccount token it is shown. A fake cluster signing key stands in for the
API server's; scripts/k8s_smoke.sh checks the same thing on a live kind cluster.
"""
import contextlib
import http.client
import json
import threading

import jwt
import pytest

from agents.client import LabClient, LabError
from issuer.cluster import ClusterTrust, NotALabAgent, load_jwks
from issuer.issuer import Issuer
from issuer.keys import generate_signing_key, public_jwk
from issuer.server import make_server
from toolserver.auth import AuthError, verify_token

CLUSTER_ISS = "https://kubernetes.default.svc.cluster.local"
AUD = "agent-identity-lab-issuer"
NS = "agent-identity-lab"
NOW = 1_800_000_000

CLUSTER_KEY = generate_signing_key()
OTHER_KEY = generate_signing_key()
JWKS = {"keys": [public_jwk(CLUSTER_KEY)]}


def cluster_token(sa="lab-researcher", ns=NS, aud=AUD, iss=CLUSTER_ISS, key=CLUSTER_KEY,
                  lifetime=600, iat=NOW - 10, pod="researcher-abc12", sub=None, alg="RS256"):
    k8s = {"namespace": ns, "serviceaccount": {"name": sa, "uid": "u-1"}}
    if pod:
        k8s["pod"] = {"name": pod, "uid": "p-1"}
    claims = {"iss": iss, "aud": [aud], "sub": sub or f"system:serviceaccount:{ns}:{sa}",
              "iat": iat, "nbf": iat, "exp": iat + lifetime, "kubernetes.io": k8s}
    if alg == "HS256":
        return jwt.encode(claims, "x" * 32, algorithm="HS256", headers={"kid": key.kid})
    return jwt.encode(claims, key.private_key, algorithm="RS256", headers={"kid": key.kid})


def trust(clock=lambda: NOW):
    return ClusterTrust(jwks=JWKS, issuer=CLUSTER_ISS, clock=clock)


# --- ClusterTrust -----------------------------------------------------------------

def test_each_service_account_speaks_for_its_own_agent():
    assert trust().agent_for(cluster_token("lab-researcher")) == "researcher"
    assert trust().agent_for(cluster_token("lab-writer", pod="writer-x")) == "writer"


@pytest.mark.parametrize("token, reason", [
    (None, "missing_token"),
    (cluster_token(key=OTHER_KEY), "invalid_signature"),
    (cluster_token(aud="https://kubernetes.default.svc.cluster.local"), "wrong_audience"),
    (cluster_token(iss="https://other-cluster.example"), "wrong_issuer"),
    (cluster_token(iat=NOW - 700), "token_expired"),
    (cluster_token(alg="HS256"), "invalid_token"),
], ids=["missing", "foreign key", "API audience", "other cluster", "expired", "HS256"])
def test_bad_cluster_tokens_are_refused(token, reason):
    with pytest.raises(AuthError) as exc:
        trust().agent_for(token)
    assert exc.value.reason == reason


@pytest.mark.parametrize("token", [
    cluster_token(sa="lab-toolserver"),
    cluster_token(sa="default"),
    cluster_token(ns="other-namespace"),
    cluster_token(pod=None),
    cluster_token(lifetime=7200),
    cluster_token(sub="system:serviceaccount:agent-identity-lab:lab-writer"),
], ids=["tool server SA", "default SA", "other namespace", "no pod (kubectl create token)",
        "lives too long", "sub does not match SA"])
def test_genuine_tokens_that_are_not_a_lab_agent_are_refused(token):
    with pytest.raises(NotALabAgent):
        trust().agent_for(token)


def test_load_jwks_fails_closed(tmp_path):
    good = tmp_path / "jwks.json"
    good.write_text(json.dumps(JWKS))
    assert load_jwks(str(good)) == JWKS
    for bad in ({"keys": []}, {}, [], {"keys": [dict(JWKS["keys"][0], d="secret")]}):
        path = tmp_path / "bad.json"
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError):
            load_jwks(str(path))


# --- the issuer over HTTP ---------------------------------------------------------

@contextlib.contextmanager
def issuer_server(cluster):
    issuer = Issuer(clock=lambda: NOW)
    server = make_server(issuer, port=0, cluster=cluster)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield issuer, f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def post_token(url, agent, bearer=None):
    host, port = url.removeprefix("http://").split(":")
    conn = http.client.HTTPConnection(host, int(port), timeout=5)
    headers = {"Content-Type": "application/json"}
    if bearer is not None:
        headers["Authorization"] = "Bearer " + bearer
    conn.request("POST", "/token", body=json.dumps({"agent": agent}), headers=headers)
    resp = conn.getresponse()
    return resp.status, json.loads(resp.read())


def test_issuer_mints_only_for_the_pods_own_agent():
    with issuer_server(trust()) as (issuer, url):
        status, body = post_token(url, "researcher", cluster_token("lab-researcher"))
        assert status == 200
        claims = verify_token(body["access_token"], jwks=issuer.jwks(), issuer=issuer.issuer_url,
                              audience=issuer.audience, clock=lambda: NOW)
        assert claims["sub"] == "researcher" and claims["scope"] == "tools:read"

        # RT-02 inside the cluster: the researcher's pod asks for a writer token.
        assert post_token(url, "writer", cluster_token("lab-researcher")) == (
            403, {"error": "unauthorized_client", "detail": "agent_mismatch"})


@pytest.mark.parametrize("bearer, status, detail", [
    (None, 401, "missing_token"),
    ("not-a-jwt", 401, "invalid_token"),
    (cluster_token(sa="lab-toolserver"), 403, "not_a_lab_agent"),
    (cluster_token(pod=None), 403, "not_a_lab_agent"),
])
def test_issuer_refuses_callers_it_cannot_place(bearer, status, detail):
    with issuer_server(trust()) as (_, url):
        got_status, body = post_token(url, "researcher", bearer)
    assert (got_status, body.get("detail")) == (status, detail)
    assert "access_token" not in body


def test_without_cluster_trust_the_issuer_behaves_as_before():
    with issuer_server(None) as (_, url):
        assert post_token(url, "writer")[0] == 200


# --- the agent client ---------------------------------------------------------------

def test_client_sends_the_pods_token_and_rereads_it(tmp_path):
    token_file = tmp_path / "token"
    token_file.write_text(cluster_token("lab-writer", pod="writer-x") + "\n")
    with issuer_server(trust()) as (_, url):
        client = LabClient("writer", url, "http://127.0.0.1:9", clock=lambda: NOW,
                           identity_token_file=str(token_file))
        assert client.token()
        token_file.write_text(cluster_token("lab-researcher"))  # kubelet rotated, wrong SA
        client._token = None
        with pytest.raises(LabError, match="refused"):
            client.token()


def test_client_reports_a_missing_token_file(tmp_path):
    client = LabClient("writer", "http://127.0.0.1:9", "http://127.0.0.1:9",
                       identity_token_file=str(tmp_path / "absent"))
    with pytest.raises(LabError, match="identity token"):
        client.token()

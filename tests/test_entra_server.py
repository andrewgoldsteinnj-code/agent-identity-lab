"""HTTP front end of the simulated Entra token service, end to end on 127.0.0.1."""

import json
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest

from entra.directory import TOKEN_EXCHANGE_AUDIENCE
from entra.lab_tenant import LAB_TENANT_ID, RESEARCHER_APP_ID, TOOLSERVER_APP_ID, TOOLSERVER_URI
from entra.server import MAX_BODY_BYTES, fetch_issuer_jwks, make_server
from entra.lab_tenant import build_classic_directory
from entra.sim import JWT_BEARER, EntraSim
from issuer.issuer import Issuer
from issuer.server import make_server as make_issuer_server
from toolserver.auth import verify_token

NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def serve(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture
def lab():
    """The lab issuer (upstream) and the simulator, both live on 127.0.0.1."""
    upstream = Issuer(audience=TOKEN_EXCHANGE_AUDIENCE)
    up_server = make_issuer_server(upstream)
    upstream.issuer_url = serve(up_server)  # the URL is known once the port is

    sim = EntraSim(build_classic_directory("http://pending"), "http://pending", fetch_issuer_jwks)
    sim_server = make_server(sim)
    sim.base_url = serve(sim_server)
    sim.directory = build_classic_directory(upstream.issuer_url)
    yield upstream, sim, sim.base_url
    sim_server.shutdown()
    up_server.shutdown()


def post(url, body: bytes, content_type="application/x-www-form-urlencoded"):
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": content_type})
    try:
        with NO_PROXY.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def get(url):
    try:
        with NO_PROXY.open(url, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def token_form(assertion, **extra):
    fields = {
        "grant_type": "client_credentials",
        "client_id": RESEARCHER_APP_ID,
        "scope": f"{TOOLSERVER_URI}/.default",
        "client_assertion_type": JWT_BEARER,
        "client_assertion": assertion,
        **extra,
    }
    return urllib.parse.urlencode(fields).encode()


def test_round_trip_over_http(lab):
    upstream, sim, base = lab
    status, disco = get(f"{base}/{LAB_TENANT_ID}/v2.0/.well-known/openid-configuration")
    assert status == 200 and disco["issuer"] == sim.issuer
    status, jwks = get(disco["jwks_uri"])
    assert status == 200

    status, body = post(disco["token_endpoint"], token_form(upstream.mint("researcher", [])))
    assert status == 200, body
    claims = verify_token(body["access_token"], jwks=jwks, issuer=sim.issuer,
                          audience=TOOLSERVER_APP_ID)
    assert claims["roles"] == ["Tools.Read"]


def test_refusal_is_an_oauth_error_body(lab):
    upstream, _, base = lab
    status, body = post(f"{base}/{LAB_TENANT_ID}/oauth2/v2.0/token",
                        token_form(upstream.mint("writer", [])))
    assert status == 401
    assert body == {"error": "invalid_client", "error_description": "subject_mismatch"}


def test_wrong_tenant_path_is_not_found(lab):
    upstream, _, base = lab
    status, _ = post(f"{base}/00000000-0000-4000-8000-000000000000/oauth2/v2.0/token",
                     token_form(upstream.mint("researcher", [])))
    assert status == 404


def test_json_body_is_refused(lab):
    _, _, base = lab
    status, body = post(f"{base}/{LAB_TENANT_ID}/oauth2/v2.0/token", b"{}", "application/json")
    assert status == 400 and body["error"] == "invalid_request"


def test_repeated_parameter_is_refused(lab):
    upstream, _, base = lab
    body = token_form(upstream.mint("researcher", [])) + b"&client_id=" + RESEARCHER_APP_ID.encode()
    status, resp = post(f"{base}/{LAB_TENANT_ID}/oauth2/v2.0/token", body)
    assert status == 400 and resp["error_description"] == "repeated_parameter"


def test_oversized_body_is_refused(lab):
    _, _, base = lab
    status, resp = post(f"{base}/{LAB_TENANT_ID}/oauth2/v2.0/token",
                        b"a=" + b"x" * MAX_BODY_BYTES)
    assert status == 413


def test_key_fetch_refuses_jwks_on_another_origin(monkeypatch):
    import entra.server as srv

    def fake_get(url):
        return {"issuer": "http://127.0.0.1:1", "jwks_uri": "http://evil.example/keys"}

    monkeypatch.setattr(srv, "_get_json", fake_get)
    with pytest.raises(ValueError, match="origin"):
        fetch_issuer_jwks("http://127.0.0.1:1")


def test_key_fetch_refuses_discovery_for_another_issuer(monkeypatch):
    import entra.server as srv

    monkeypatch.setattr(srv, "_get_json",
                        lambda url: {"issuer": "http://127.0.0.1:2", "jwks_uri": "http://127.0.0.1:1/k"})
    with pytest.raises(ValueError, match="issuer"):
        fetch_issuer_jwks("http://127.0.0.1:1")

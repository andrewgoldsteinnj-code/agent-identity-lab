import json
import threading
import urllib.error
import urllib.request

import pytest

from issuer.issuer import DEFAULT_AUDIENCE, DEFAULT_ISSUER, Issuer
from issuer.server import make_server
from toolserver.auth import require_scope, verify_token


@pytest.fixture
def base_url(issuer):
    server = make_server(issuer, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    yield f"http://{host}:{port}"
    server.shutdown()
    server.server_close()


# Never send these localhost calls through an http_proxy from the environment.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get(url):
    with _opener.open(url, timeout=5) as resp:
        return json.load(resp)


def _post(url, body):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}
    )
    with _opener.open(req, timeout=5) as resp:
        return json.load(resp)


def test_server_binds_localhost_by_default(issuer):
    server = make_server(issuer, port=0)
    try:
        assert server.server_address[0] == "127.0.0.1"
    finally:
        server.server_close()


def test_token_endpoint_round_trip(base_url):
    body = _post(f"{base_url}/token", {"agent": "researcher"})
    assert body["token_type"] == "Bearer"
    assert body["expires_in"] == 300

    jwks = _get(f"{base_url}/.well-known/jwks.json")
    claims = verify_token(
        body["access_token"], jwks=jwks, issuer=DEFAULT_ISSUER, audience=DEFAULT_AUDIENCE
    )
    assert claims["sub"] == "researcher"
    require_scope(claims, "tools:read")


def test_discovery_document_is_labelled_simulated(base_url):
    doc = _get(f"{base_url}/.well-known/openid-configuration")
    assert doc["issuer"] == DEFAULT_ISSUER
    assert doc["jwks_uri"].endswith("/.well-known/jwks.json")
    assert "simulated" in doc["x-lab-note"].lower()


@pytest.mark.parametrize("body", [{"agent": "admin"}, {}, {"agent": ["researcher"]}])
def test_unknown_or_bad_agent_gets_400(base_url, body):
    with pytest.raises(urllib.error.HTTPError) as exc:
        _post(f"{base_url}/token", body)
    assert exc.value.code == 400


def test_unknown_path_gets_404(base_url):
    with pytest.raises(urllib.error.HTTPError) as exc:
        _get(f"{base_url}/admin")
    assert exc.value.code == 404


def test_trailing_slash_in_issuer_url_is_normalised():
    issuer = Issuer(issuer_url="http://localhost:8001/")
    assert issuer.issuer_url == "http://localhost:8001"


def test_handler_has_a_socket_timeout(issuer):
    server = make_server(issuer, port=0)
    try:
        assert 0 < server.RequestHandlerClass.timeout <= 30
    finally:
        server.server_close()

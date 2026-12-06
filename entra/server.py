"""HTTP front end for the simulated Entra token service ("simulated Entra").

Routes, with the same paths as Entra's v2.0 endpoints:
  GET  /{tenant}/v2.0/.well-known/openid-configuration
  GET  /{tenant}/discovery/v2.0/keys
  POST /{tenant}/oauth2/v2.0/token     (application/x-www-form-urlencoded)

Binds to 127.0.0.1 by default. Run with: python -m entra.server
"""

import argparse
import json
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from entra.lab_tenant import build_lab_directory
from entra.sim import EntraSim, ExchangeError
from issuer.issuer import DEFAULT_ISSUER

MAX_BODY_BYTES = 16 * 1024
MAX_FETCH_BYTES = 64 * 1024
FETCH_TIMEOUT_SECONDS = 5
FORM_TYPE = "application/x-www-form-urlencoded"
_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _get_json(url: str) -> dict:
    with _NO_PROXY.open(url, timeout=FETCH_TIMEOUT_SECONDS) as resp:
        data = resp.read(MAX_FETCH_BYTES + 1)
    if len(data) > MAX_FETCH_BYTES:
        raise ValueError("response too large")
    body = json.loads(data)
    if not isinstance(body, dict):
        raise ValueError("expected a JSON object")
    return body


def _origin(url: str) -> tuple[str, str]:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme, parts.netloc


def fetch_issuer_jwks(issuer_url: str) -> dict:
    """Keys of a trusted issuer, through its OIDC discovery document.

    Only called for an issuer that a federated credential names. The discovery
    document must name the same issuer, and its jwks_uri must be on the same
    origin, so a trusted issuer can't point the sim at some other host.
    """
    disco = _get_json(issuer_url.rstrip("/") + "/.well-known/openid-configuration")
    if disco.get("issuer") != issuer_url:
        raise ValueError("discovery document names a different issuer")
    jwks_uri = disco.get("jwks_uri")
    if not isinstance(jwks_uri, str) or _origin(jwks_uri) != _origin(issuer_url):
        raise ValueError("jwks_uri is on a different origin from the issuer")
    return _get_json(jwks_uri)


def make_server(sim: EntraSim, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "lab-entra-sim"
        sys_version = ""
        timeout = 10

        def log_message(self, format, *args):
            pass

        def _send(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _tenant_route(self) -> str | None:
            prefix = f"/{sim.directory.tenant_id}/"
            return self.path[len(prefix):] if self.path.startswith(prefix) else None

        def do_GET(self):
            route = self._tenant_route()
            if route == "v2.0/.well-known/openid-configuration":
                self._send(200, sim.discovery())
            elif route == "discovery/v2.0/keys":
                self._send(200, sim.jwks())
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self):
            if self._tenant_route() != "oauth2/v2.0/token":
                self._send(404, {"error": "not_found"})
                return
            content_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if content_type != FORM_TYPE:
                self._send(400, ExchangeError("invalid_request", "form_body_required").body())
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._send(411, ExchangeError("invalid_request", "length_required").body())
                return
            if length > MAX_BODY_BYTES:
                self._send(413, ExchangeError("invalid_request", "body_too_large").body())
                return
            try:
                raw = self.rfile.read(length).decode("ascii")
                pairs = urllib.parse.parse_qsl(raw, keep_blank_values=True, strict_parsing=True,
                                               max_num_fields=20)
            except (UnicodeDecodeError, ValueError):
                self._send(400, ExchangeError("invalid_request", "malformed_body").body())
                return
            names = [name for name, _ in pairs]
            if len(names) != len(set(names)):  # RFC 6749 3.2: no repeated parameters
                self._send(400, ExchangeError("invalid_request", "repeated_parameter").body())
                return
            try:
                self._send(200, sim.token(dict(pairs)))
            except ExchangeError as err:
                self._send(err.status, err.body())

    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    parser = argparse.ArgumentParser(description="DEV-ONLY simulated Entra token service")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8004)
    parser.add_argument("--upstream", default=DEFAULT_ISSUER,
                        help="issuer the lab's federated credentials trust")
    args = parser.parse_args()
    base = f"http://{args.host}:{args.port}"
    sim = EntraSim(build_lab_directory(args.upstream), base, fetch_issuer_jwks)
    server = make_server(sim, args.host, args.port)
    print(f"simulated Entra issuer: {sim.issuer}")
    server.serve_forever()


if __name__ == "__main__":
    main()

"""Tiny HTTP front end for the DEV-ONLY issuer ("simulated OIDC").

Routes:
  POST /token                          {"agent": "<name>"} -> access token
  GET  /.well-known/jwks.json          public signing key
  GET  /.well-known/openid-configuration

Binds to 127.0.0.1 by default. Run with: python -m issuer.server
"""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from issuer.agents import AGENT_SCOPES
from issuer.issuer import DEFAULT_AUDIENCE, DEFAULT_ISSUER, TOKEN_TTL_SECONDS, Issuer

JWKS_PATH = "/.well-known/jwks.json"
DISCOVERY_PATH = "/.well-known/openid-configuration"
MAX_BODY_BYTES = 4096
LAB_NOTE = "DEV-ONLY simulated OIDC issuer for the Agent Identity Lab. Not a real identity provider."


def make_server(issuer: Issuer, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "lab-issuer"
        timeout = 10  # seconds; stops a stalled client from holding a thread forever
        sys_version = ""

        def log_message(self, format, *args):  # keep test output quiet
            pass

        def _send(self, status: int, body: dict) -> None:
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path == JWKS_PATH:
                self._send(200, issuer.jwks())
            elif self.path == DISCOVERY_PATH:
                self._send(
                    200,
                    {
                        "issuer": issuer.issuer_url,
                        "jwks_uri": issuer.issuer_url + JWKS_PATH,
                        "token_endpoint": issuer.issuer_url + "/token",
                        "id_token_signing_alg_values_supported": ["RS256"],
                        "x-lab-note": LAB_NOTE,
                    },
                )
            else:
                self._send(404, {"error": "not_found"})

        def do_POST(self):
            if self.path != "/token":
                self._send(404, {"error": "not_found"})
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._send(400, {"error": "invalid_request", "detail": "Content-Length required"})
                return
            if not 0 < length <= MAX_BODY_BYTES:
                self._send(400, {"error": "invalid_request", "detail": "bad body size"})
                return
            try:
                body = json.loads(self.rfile.read(length))
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send(400, {"error": "invalid_request", "detail": "body must be JSON"})
                return
            agent = body.get("agent") if isinstance(body, dict) else None
            if not isinstance(agent, str) or agent not in AGENT_SCOPES:
                self._send(400, {"error": "invalid_request", "detail": "unknown agent"})
                return
            token = issuer.mint(agent, AGENT_SCOPES[agent])
            self._send(
                200,
                {"access_token": token, "token_type": "Bearer", "expires_in": TOKEN_TTL_SECONDS},
            )

    return ThreadingHTTPServer((host, port), Handler)


def main() -> None:
    parser = argparse.ArgumentParser(description=LAB_NOTE)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8001)
    parser.add_argument("--issuer-url", default=DEFAULT_ISSUER)
    parser.add_argument("--audience", default=DEFAULT_AUDIENCE,
                        help="token aud; api://AzureADTokenExchange makes upstream tokens "
                             "for the simulated Entra exchange")
    args = parser.parse_args()

    server = make_server(Issuer(issuer_url=args.issuer_url, audience=args.audience),
                         host=args.host, port=args.port)
    print(f"{LAB_NOTE}\nListening on http://{args.host}:{args.port} (iss={args.issuer_url})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()

"""Plain HTTP front end for the tool server (stdlib; DECISIONS D9). The MCP front end,
behind the same gate, is toolserver/mcp_server.py (D18); `main` serves both.

Routes:
  POST /call   {"tool": "<name>", "args": {...}}  with  Authorization: Bearer <jwt>
  GET  /healthz

Every POST /call writes one audit line, or is denied with audit_unavailable
if the line can't be written. A tool runs only after `authorize_call` allows
it. Binds 127.0.0.1 by default.
Run with: python -m toolserver.server
"""

import argparse
import json
import time
import urllib.request
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from issuer.issuer import DEFAULT_AUDIENCE, DEFAULT_ISSUER
from toolserver.audit import AuditLog, clip
from toolserver.gate import AUDIT_UNAVAILABLE, CallDenied, authorize_call
from toolserver.tools import ToolError, Tools

MAX_BODY_BYTES = 16384
INVALID_REQUEST = "invalid_request"
ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CORPUS = [ROOT / "docs", ROOT / "attacks"]

# on_decision(agent, tool, decision, reason): a hook for a readable console line.
DecisionHook = Callable[[str | None, object, str, str], None]


def make_server(
    *,
    tools: Tools,
    jwks: dict,
    issuer: str,
    audience: str,
    audit: AuditLog,
    host: str = "127.0.0.1",
    port: int = 0,
    clock: Callable[[], float] = time.time,
    on_decision: DecisionHook | None = None,
    profile=None,
) -> ThreadingHTTPServer:
    def report(agent, tool, decision, reason):
        if on_decision is not None:
            try:
                on_decision(agent, tool, decision, reason)
            except Exception:
                pass  # a console hook must never change the outcome

    class Handler(BaseHTTPRequestHandler):
        server_version = "lab-toolserver"
        timeout = 10
        sys_version = ""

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

        def do_GET(self):
            if self.path == "/healthz":
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {"error": "not_found"})

        def _invalid(self, status: int, detail: str) -> None:
            # Not a well-formed call, but still a request that reached /call: log it.
            # If the line can't be written, say so, as the gate does (DECISIONS D8, D12).
            reason = INVALID_REQUEST
            try:
                audit.record(None, None, "deny", INVALID_REQUEST)
            except Exception:
                reason = AUDIT_UNAVAILABLE
            report(None, None, "deny", reason)
            self._send(status, {"decision": "deny", "reason": reason, "detail": detail})

        def _read_call(self):
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return None, (400, "Content-Length required")
            if length > MAX_BODY_BYTES:
                self.close_connection = True  # the body is left unread
                return None, (413, "body too large")
            if length <= 0:
                return None, (400, "empty body")
            try:
                raw = self.rfile.read(length)
            except OSError:  # includes TimeoutError from a stalled body
                self.close_connection = True
                return None, (400, "body not received")
            try:
                body = json.loads(raw)
            except Exception:
                # Not only bad JSON: deep nesting raises RecursionError and an
                # over-long integer raises ValueError.
                return None, (400, "body must be JSON")
            if not isinstance(body, dict) or not isinstance(body.get("tool"), str):
                return None, (400, "body needs a string 'tool'")
            args = body.get("args", {})
            if not isinstance(args, dict):
                return None, (400, "'args' must be an object")
            return (body["tool"], args), None

        def do_POST(self):
            if self.path != "/call":
                self._send(404, {"error": "not_found"})
                return
            try:
                call, error = self._read_call()
            except Exception:  # anything unforeseen is still a logged deny
                self.close_connection = True
                call, error = None, (400, "bad request")
            if error:
                self._invalid(*error)
                return
            tool, args = call

            try:
                claims = authorize_call(self.headers.get("Authorization"), tool, jwks=jwks,
                                        issuer=issuer, audience=audience, audit=audit,
                                        clock=clock, profile=profile)
            except CallDenied as denied:
                report(denied.agent, tool, "deny", denied.reason)
                self._send(403, {"decision": "deny", "reason": denied.reason})
                return

            report(claims["lab_agent"], tool, "allow", "allowed")
            try:
                result = tools.run(tool, args)
            except ToolError as exc:
                self._send(400, {"decision": "allow", "error": exc.reason})
                return
            except Exception:
                self._send(500, {"decision": "allow", "error": "tool_failed"})
                return
            self._send(200, {"decision": "allow", "reason": "allowed", "result": result})

    return ThreadingHTTPServer((host, port), Handler)


def fetch_jwks(url: str, attempts: int = 30, delay: float = 1.0) -> dict:
    """Fetch the issuer's JWKS, retrying while the issuer starts up."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # lab-local only
    last = None
    for _ in range(attempts):
        try:
            with opener.open(url, timeout=5) as resp:
                jwks = json.load(resp)
            if isinstance(jwks, dict) and isinstance(jwks.get("keys"), list):
                return jwks
            last = ValueError("not a JWKS")
        except (OSError, ValueError) as exc:  # ValueError covers bad JSON
            last = exc
        time.sleep(delay)
    raise RuntimeError(f"could not fetch JWKS from {url}: {last}")


def _console(value) -> str:
    """Scan finding F2: one console line per decision. Control characters and
    non-ASCII are escaped (as in JSON) and the value is capped, so a caller-chosen
    tool name can't print a forged line or hide one with terminal codes."""
    if value is None or value == "":
        return "-"
    return json.dumps(clip(value if isinstance(value, str) else repr(value)))[1:-1]


def print_decision(agent, tool, decision, reason) -> None:
    print(f"{_console(agent)} {_console(tool)} {decision.upper()} {reason}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Agent Identity Lab tool server (stdlib HTTP).")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8002)
    parser.add_argument("--issuer-url", default=DEFAULT_ISSUER, help="expected token iss")
    parser.add_argument("--jwks-url", default=None, help="default: <issuer-url>/.well-known/jwks.json")
    parser.add_argument("--audience", default=DEFAULT_AUDIENCE)
    parser.add_argument("--audit-log", default="audit.jsonl")
    parser.add_argument("--entra-lab-tenant", action="store_true",
                        help="accept simulated Entra Agent ID tokens for the lab tenant "
                             "(set --issuer-url, --jwks-url and --audience to the sim's)")
    parser.add_argument("--mcp-port", type=int, default=8003, help="MCP endpoint port; -1 disables it")
    parser.add_argument("--mcp-allowed-host", action="append", default=[],
                        help="extra Host header the MCP endpoint accepts (DNS rebinding check)")
    args = parser.parse_args()

    issuer_url = args.issuer_url.rstrip("/")
    profile = None
    if args.entra_lab_tenant:
        from entra.lab_tenant import lab_token_profile
        profile = lab_token_profile()
    jwks = fetch_jwks(args.jwks_url or issuer_url + "/.well-known/jwks.json")
    with AuditLog.open(args.audit_log) as audit:
        tools = Tools(DEFAULT_CORPUS)
        server = make_server(tools=tools, jwks=jwks, issuer=issuer_url,
                             audience=args.audience, audit=audit, host=args.host,
                             port=args.port, on_decision=print_decision, profile=profile)
        print(f"Tool server on http://{args.host}:{args.port}, audit log {args.audit_log}",
              flush=True)
        mcp = None
        if args.mcp_port >= 0:
            from toolserver.mcp_server import LOCAL_HOSTS, McpServerThread, make_mcp_app
            mcp = McpServerThread(make_mcp_app(
                tools=tools, jwks=jwks, issuer=issuer_url, audience=args.audience,
                audit=audit, allowed_hosts=(*LOCAL_HOSTS, *args.mcp_allowed_host),
                on_decision=print_decision, profile=profile), host=args.host, port=args.mcp_port).start()
            print(f"MCP tool server on {mcp.url}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            if mcp is not None:
                mcp.stop()
            server.server_close()


if __name__ == "__main__":
    main()

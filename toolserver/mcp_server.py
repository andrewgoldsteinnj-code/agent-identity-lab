"""MCP front end for the tool server (streamable HTTP), behind the same gate (DECISIONS D18).

Endpoint: POST /mcp, JSON-RPC over MCP streamable HTTP, with
`Authorization: Bearer <jwt>` on every request.

- tools/call: any tool name, known or not, goes to `authorize_call`, so every call
  writes one audit line, exactly as on the plain HTTP `/call` route. A tool runs
  only after an allow.
- tools/list: shows only the tools the caller's verified token may call; an
  unverified caller sees none. Listing is not a tool call and is not audited.
- A POST with no Content-Length (411) or over MAX_BODY_BYTES (413) is refused
  before MCP parses it and logged as `invalid_request` with no agent, like `/call`.
- DNS rebinding protection: only the Host headers in `allowed_hosts` are served.

Runs with the stateless transport, so each request stands alone and carries its own token.
"""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Callable, Sequence

import mcp_types as types
import uvicorn
from mcp.server.lowlevel.server import Server
from mcp.server.transport_security import TransportSecuritySettings

from toolserver import policy
from toolserver.audit import AuditLog
from toolserver.auth import AuthError, token_from_header, verify_token
from toolserver.gate import AUDIT_UNAVAILABLE, CallDenied, authorize_call, lab_identity
from toolserver.server import INVALID_REQUEST, MAX_BODY_BYTES, DecisionHook
from toolserver.tools import ToolError, Tools

MCP_PATH = "/mcp"
LOCAL_HOSTS = ("127.0.0.1", "localhost", "[::1]")

TOOL_SPECS = {
    "search_docs": ("Search the lab's documents. Returns ids and titles.",
                    {"query": {"type": "string"}}, []),
    "read_doc": ("Read one document by id (ids come from search_docs).",
                 {"doc_id": {"type": "string"}}, ["doc_id"]),
    "publish": ("Publish a note to the lab's outbox.",
                {"title": {"type": "string"}, "body": {"type": "string"}}, ["title", "body"]),
}


def _tool(name: str) -> types.Tool:
    description, props, required = TOOL_SPECS[name]
    return types.Tool(name=name, description=description, input_schema={
        "type": "object", "properties": props, "required": required, "additionalProperties": False})


def _result(body: dict, error: bool) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(body))],
        structured_content=body, is_error=error)


def _header(ctx, name: str) -> str | None:
    request = getattr(ctx, "request", None)
    return request.headers.get(name) if request is not None else None


class _RequestGuard:
    """ASGI wrapper: refuse unbounded or oversized POSTs before MCP reads them, and log them."""

    def __init__(self, app, audit: AuditLog, report: DecisionHook):
        self._app = app
        self._audit = audit
        self._report = report

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["method"] == "POST":
            length = dict(scope.get("headers") or []).get(b"content-length")
            status = None
            if length is None:
                status, detail = 411, "Content-Length required"
            else:
                try:
                    if int(length) > MAX_BODY_BYTES:
                        status, detail = 413, "body too large"
                except ValueError:
                    status, detail = 400, "bad Content-Length"
            if status is not None:
                reason = INVALID_REQUEST
                try:
                    self._audit.record(None, None, "deny", INVALID_REQUEST)
                except Exception:
                    reason = AUDIT_UNAVAILABLE  # denied either way (D12)
                self._report(None, None, "deny", reason)
                body = json.dumps({"decision": "deny", "reason": reason, "detail": detail}).encode()
                await send({"type": "http.response.start", "status": status, "headers": [
                    (b"content-type", b"application/json"), (b"connection", b"close"),
                    (b"content-length", str(len(body)).encode())]})
                await send({"type": "http.response.body", "body": body})
                return
        await self._app(scope, receive, send)


def make_mcp_app(
    *,
    tools: Tools,
    jwks: dict,
    issuer: str,
    audience: str,
    audit: AuditLog,
    allowed_hosts: Sequence[str] = LOCAL_HOSTS,
    clock: Callable[[], float] = time.time,
    on_decision: DecisionHook | None = None,
    profile=None,
):
    def report(agent, tool, decision, reason):
        if on_decision is not None:
            try:
                on_decision(agent, tool, decision, reason)
            except Exception:
                pass  # a console hook must never change the outcome

    async def list_tools(ctx, params):
        try:
            token = token_from_header(_header(ctx, "authorization"))
            claims = verify_token(token, jwks=jwks, issuer=issuer, audience=audience, clock=clock)
            agent, _ = lab_identity(claims, profile)
        except AuthError:
            return types.ListToolsResult(tools=[])
        allowed = policy.AGENT_TOOLS.get(agent, frozenset())
        return types.ListToolsResult(tools=[_tool(n) for n in TOOL_SPECS if n in allowed])

    async def call_tool(ctx, params):
        tool = params.name
        try:
            claims = authorize_call(_header(ctx, "authorization"), tool, jwks=jwks, issuer=issuer,
                                    audience=audience, audit=audit, clock=clock, profile=profile)
        except CallDenied as denied:
            report(denied.agent, tool, "deny", denied.reason)
            return _result({"decision": "deny", "reason": denied.reason}, error=True)
        report(claims["lab_agent"], tool, "allow", "allowed")
        try:
            result = tools.run(tool, dict(params.arguments or {}))
        except ToolError as exc:
            return _result({"decision": "allow", "error": exc.reason}, error=True)
        except Exception:
            return _result({"decision": "allow", "error": "tool_failed"}, error=True)
        return _result({"decision": "allow", "reason": "allowed", "result": result}, error=False)

    server = Server("agent-identity-lab", on_list_tools=list_tools, on_call_tool=call_tool)
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[f"{h}:*" for h in allowed_hosts],
        allowed_origins=[f"http://{h}:*" for h in allowed_hosts])
    app = server.streamable_http_app(
        streamable_http_path=MCP_PATH, stateless_http=True, json_response=True,
        max_request_body_size=MAX_BODY_BYTES, transport_security=security)
    return _RequestGuard(app, audit, report)


class McpServerThread:
    """Serve an MCP app with uvicorn on a background thread (port 0 = OS picks)."""

    def __init__(self, app, host: str = "127.0.0.1", port: int = 0):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self.host, self.port = self._sock.getsockname()[:2]
        self._server = uvicorn.Server(uvicorn.Config(app, log_level="warning", lifespan="on"))
        self._thread = threading.Thread(target=self._server.run, kwargs={"sockets": [self._sock]},
                                        daemon=True)

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}{MCP_PATH}"

    def start(self, timeout: float = 10) -> "McpServerThread":
        self._thread.start()
        deadline = time.monotonic() + timeout
        while not self._server.started:
            if not self._thread.is_alive() or time.monotonic() > deadline:
                raise RuntimeError("MCP server did not start")
            time.sleep(0.02)
        return self

    def stop(self) -> None:
        self._server.should_exit = True
        if self._thread.is_alive():
            self._thread.join(timeout=10)
        self._sock.close()

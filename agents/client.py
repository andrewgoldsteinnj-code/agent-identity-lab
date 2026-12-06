"""Network side of an agent: get its own token from the issuer, call the tool server.

Lab-local only: env proxies are ignored, and nothing here talks to outside hosts.
"""

import http.client
import json
import math
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

TOKEN_REFRESH_MARGIN = 30  # seconds before expiry to fetch a fresh token


@dataclass(frozen=True)
class ToolOutcome:
    agent: str
    tool: str
    decision: str  # "allow" or "deny", as the tool server decided
    reason: str
    result: object


class LabError(Exception):
    """The issuer or tool server could not be reached or answered oddly."""


class LabClient:
    def __init__(self, agent: str, issuer_url: str, toolserver_url: str, timeout: float = 5,
                 clock: Callable[[], float] = time.time, identity_token_file: str | None = None):
        self.agent = agent
        # On Kubernetes: the pod's projected ServiceAccount token, sent to the issuer as
        # proof of who is asking (D29). Read fresh each time; the kubelet rotates it.
        self._identity_token_file = identity_token_file
        self._issuer_url = issuer_url.rstrip("/")
        self._toolserver_url = toolserver_url.rstrip("/")
        self._timeout = timeout
        self._clock = clock
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self._token: str | None = None
        self._expires_at = 0.0

    def _post(self, url: str, body: dict, headers: dict | None = None) -> tuple[int, dict]:
        req = urllib.request.Request(
            url, data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json", **(headers or {})})
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                return resp.status, json.load(resp)
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, json.load(exc)
            except (json.JSONDecodeError, UnicodeDecodeError) as bad:
                raise LabError(f"{url} answered {exc.code} without JSON") from bad
        except (OSError, http.client.HTTPException, json.JSONDecodeError,
                UnicodeDecodeError) as exc:
            raise LabError(f"{url}: {exc}") from exc

    def token(self) -> str:
        if self._token and self._clock() < self._expires_at - TOKEN_REFRESH_MARGIN:
            return self._token
        headers = {}
        if self._identity_token_file:
            try:
                with open(self._identity_token_file, encoding="ascii") as f:
                    headers["Authorization"] = "Bearer " + f.read().strip()
            except (OSError, UnicodeDecodeError) as exc:
                raise LabError(f"cannot read the identity token: {exc}") from exc
        status, body = self._post(self._issuer_url + "/token", {"agent": self.agent}, headers)
        token = body.get("access_token") if isinstance(body, dict) else None
        if status != 200 or not isinstance(token, str):
            raise LabError(f"issuer refused a token for {self.agent!r} ({status})")
        ttl = body.get("expires_in")
        if isinstance(ttl, bool) or not isinstance(ttl, (int, float)) or not math.isfinite(ttl):
            raise LabError("issuer sent a token without a numeric expires_in")
        self._token = token
        self._expires_at = self._clock() + ttl
        return token

    def call(self, tool: str, args: dict) -> ToolOutcome:
        status, body = self._post(self._toolserver_url + "/call", {"tool": tool, "args": args},
                                  {"Authorization": "Bearer " + self.token()})
        if not isinstance(body, dict):
            raise LabError(f"tool server answered {status} with a non-object")
        decision = body.get("decision")
        if status == 200 and decision == "allow":
            return ToolOutcome(self.agent, tool, "allow", "allowed", body.get("result"))
        if decision == "deny":
            return ToolOutcome(self.agent, tool, "deny", str(body.get("reason")), None)
        if status == 400 and decision == "allow":  # allowed, but the tool refused its args
            return ToolOutcome(self.agent, tool, "allow", str(body.get("error")), None)
        raise LabError(f"tool server answered {status}: {body}")


class McpLabClient(LabClient):
    """Same as LabClient, but calls tools over MCP (streamable HTTP) at `mcp_url`.

    One stateless MCP request per call, each with the agent's own Bearer token.
    """

    def call(self, tool: str, args: dict) -> ToolOutcome:
        import asyncio

        token = self.token()
        try:
            body = asyncio.run(self._call(tool, args, token))
        except _TooLarge:
            return ToolOutcome(self.agent, tool, "deny", "invalid_request", None)
        except Exception as exc:
            raise LabError(f"MCP call to {tool!r} failed: {exc}") from exc
        if not isinstance(body, dict):
            raise LabError("MCP tool result had no structured content")
        decision = body.get("decision")
        if decision == "deny":
            return ToolOutcome(self.agent, tool, "deny", str(body.get("reason")), None)
        if decision == "allow" and "error" in body:
            return ToolOutcome(self.agent, tool, "allow", str(body.get("error")), None)
        if decision == "allow":
            return ToolOutcome(self.agent, tool, "allow", "allowed", body.get("result"))
        raise LabError(f"MCP tool result had no decision: {body}")

    async def _call(self, tool: str, args: dict, token: str):
        import httpx2
        from mcp.client.session import ClientSession
        from mcp.client.streamable_http import streamable_http_client
        from toolserver.server import MAX_BODY_BYTES

        # Refuse locally what the server would refuse with 413 before MCP reads it; the
        # server logs its own 413s, this only keeps the client from hanging on a closed socket.
        request = {"jsonrpc": "2.0", "id": 0, "method": "tools/call",
                   "params": {"name": tool, "arguments": args}}
        if len(json.dumps(request).encode()) > MAX_BODY_BYTES:
            await self._send_oversized(httpx2, token, request)
            raise _TooLarge()

        async with httpx2.AsyncClient(trust_env=False, timeout=self._timeout,
                                      headers={"Authorization": "Bearer " + token}) as http:
            async with streamable_http_client(self._toolserver_url, http_client=http) as (r, w):
                async with ClientSession(r, w) as session:
                    await session.initialize()
                    result = await session.call_tool(tool, args)
        return result.structured_content

    async def _send_oversized(self, httpx2, token, request) -> None:
        # Still send it, so the server sees (and audits) the oversized request.
        async with httpx2.AsyncClient(trust_env=False, timeout=self._timeout) as http:
            try:
                await http.post(self._toolserver_url, content=json.dumps(request).encode(), headers={
                    "Authorization": "Bearer " + token, "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream"})
            except httpx2.HTTPError:
                pass


class _TooLarge(Exception):
    pass

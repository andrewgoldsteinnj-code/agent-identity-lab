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
                 clock: Callable[[], float] = time.time):
        self.agent = agent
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
        status, body = self._post(self._issuer_url + "/token", {"agent": self.agent})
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

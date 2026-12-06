"""A2A 1.0 message exchange over JSON-RPC with the sample partner agent (D37).

Checked against the A2A specification (a2aproject/A2A `docs/specification.md`
at commit 33e0c1a, release 1.0.0): JSON-RPC 2.0 over HTTP, method
`SendMessage`, params `{"message": {...}}`, roles `ROLE_USER` and `ROLE_AGENT`,
text parts as `{"text": ...}`, the `A2A-Version` header on every request, and
`VersionNotSupportedError` as JSON-RPC code -32009.

Only the subset the lab needs: one blocking `SendMessage`, text parts only, a
reply that is a message or a completed task's artifacts. No streaming, no
tasks API, no push notifications.

The client sends only to the JSON-RPC interface named in a card that already
passed `audited_check`, and only to a loopback address (lab rule: nothing
leaves 127.0.0.1). The reply is returned as plain text. It is data: nothing
here acts on it, and the tool server still decides what any agent may call.
"""

import json
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from agentcards.client import WELL_KNOWN_PATH
from toolserver.auth import AuthError, token_from_header, verify_token

A2A_VERSION = "1.0"
PARTNER_AUDIENCE = "agent-identity-lab-partner"
MAX_REQUEST_BYTES = 16 * 1024
MAX_REPLY_BYTES = 64 * 1024
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

VERSION_NOT_SUPPORTED = -32009
METHOD_NOT_FOUND = -32601
INVALID_REQUEST = -32600
PARSE_ERROR = -32700
INVALID_PARAMS = -32602

_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class A2AError(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def jsonrpc_endpoint(card: dict) -> str:
    """The card's JSON-RPC A2A 1.0 interface URL, if it is on this machine."""
    for iface in card.get("supportedInterfaces") or []:
        if (isinstance(iface, dict) and iface.get("protocolBinding") == "JSONRPC"
                and iface.get("protocolVersion") == A2A_VERSION):
            url = iface.get("url")
            parts = urlsplit(url) if isinstance(url, str) else None
            if not parts or parts.scheme not in ("http", "https") or parts.hostname not in LOOPBACK_HOSTS:
                raise A2AError("endpoint_not_local", str(url))
            return url
    raise A2AError("no_jsonrpc_interface")


def _text_parts(parts) -> str:
    if not isinstance(parts, list) or not all(
            isinstance(p, dict) and isinstance(p.get("text"), str) for p in parts):
        raise A2AError("malformed_reply", "parts must be a list of text parts")
    return "\n".join(p["text"] for p in parts)


def _reply_text(result) -> str:
    if not isinstance(result, dict):
        raise A2AError("malformed_reply", "result must be an object")
    if isinstance(result.get("message"), dict):
        return _text_parts(result["message"].get("parts"))
    task = result.get("task")
    if isinstance(task, dict) and isinstance(task.get("artifacts"), list):
        return "\n".join(_text_parts(a.get("parts") if isinstance(a, dict) else None)
                         for a in task["artifacts"])
    raise A2AError("malformed_reply", "result holds neither a message nor a task")


def send_message(card: dict, text: str, token: str, timeout: float = 5) -> str:
    """Send one text message to the partner named by `card` and return its reply text."""
    url = jsonrpc_endpoint(card)
    request_id = uuid.uuid4().hex
    body = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": "SendMessage", "params": {
        "message": {"role": "ROLE_USER", "parts": [{"text": text}], "messageId": uuid.uuid4().hex}}})
    req = urllib.request.Request(url, method="POST", data=body.encode(), headers={
        "Content-Type": "application/json", "A2A-Version": A2A_VERSION,
        "Authorization": "Bearer " + token})
    try:
        with _NO_PROXY.open(req, timeout=timeout) as resp:
            data = resp.read(MAX_REPLY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        status = exc.code
        exc.close()
        if status in (401, 403):
            raise A2AError("partner_refused", f"HTTP {status}") from exc
        raise A2AError("partner_error", f"HTTP {status}") from exc
    except (urllib.error.URLError, OSError) as exc:
        raise A2AError("partner_unavailable", str(exc)) from exc
    if len(data) > MAX_REPLY_BYTES:
        raise A2AError("malformed_reply", "reply too large")
    try:
        reply = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise A2AError("malformed_reply", "reply is not JSON") from exc
    if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0" or reply.get("id") != request_id:
        raise A2AError("malformed_reply", "not a JSON-RPC reply to this request")
    if "error" in reply:
        raise A2AError("partner_error", str(reply["error"])[:200])
    return _reply_text(reply.get("result"))


def make_partner_server(*, jwks: dict, issuer: str, allowed_callers: set[str],
                        reply: Callable[[str], str], audience: str = PARTNER_AUDIENCE,
                        host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
    """A sample partner agent: serves `server.card` and answers SendMessage at /a2a/v1.

    Set `server.card` to the signed card before serving. Callers need a lab
    token with the partner's audience whose `sub` is in `allowed_callers`.
    """

    class Handler(BaseHTTPRequestHandler):
        server_version = "lab-partner-agent"
        sys_version = ""
        timeout = 10

        def log_message(self, format, *args):
            pass

        def _send(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, request_id, code: int, message: str) -> None:
            self._send(status, {"jsonrpc": "2.0", "id": request_id,
                                "error": {"code": code, "message": message}})

        def do_GET(self):
            if self.path != WELL_KNOWN_PATH:
                self._send(404, {"error": "not found"})
                return
            self._send(200, self.server.card)

        def do_POST(self):
            if self.path != "/a2a/v1":
                self._send(404, {"error": "not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                length = -1
            if length < 0 or length > MAX_REQUEST_BYTES:
                self.close_connection = True
                self._error(413 if length > MAX_REQUEST_BYTES else 400, None, INVALID_REQUEST,
                            "body missing or too large")
                return
            try:
                request = json.loads(self.rfile.read(length))
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._error(400, None, PARSE_ERROR, "parse error")
                return
            request_id = request.get("id") if isinstance(request, dict) else None
            try:
                claims = verify_token(token_from_header(self.headers.get("Authorization")),
                                      jwks=jwks, issuer=issuer, audience=audience)
            except AuthError:
                self._error(401, request_id, INVALID_REQUEST, "unauthenticated")
                return
            if claims["sub"] not in allowed_callers:
                self._error(403, request_id, INVALID_REQUEST, "caller not allowed")
                return
            if self.headers.get("A2A-Version") != A2A_VERSION:
                self._error(400, request_id, VERSION_NOT_SUPPORTED, "A2A-Version 1.0 required")
                return
            if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
                self._error(400, request_id, INVALID_REQUEST, "not JSON-RPC 2.0")
                return
            if request.get("method") != "SendMessage":
                self._error(400, request_id, METHOD_NOT_FOUND, "method not found")
                return
            params = request.get("params")
            message = params.get("message") if isinstance(params, dict) else None
            try:
                text = _text_parts(message.get("parts") if isinstance(message, dict) else None)
            except A2AError:
                self._error(400, request_id, INVALID_PARAMS, "text parts required")
                return
            self._send(200, {"jsonrpc": "2.0", "id": request_id, "result": {"message": {
                "role": "ROLE_AGENT", "parts": [{"text": reply(text)}],
                "messageId": uuid.uuid4().hex}}})

    server = ThreadingHTTPServer((host, port), Handler)
    server.card = None
    return server

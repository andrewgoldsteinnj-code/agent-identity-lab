import io
import json
import threading
import urllib.error
import urllib.request

import pytest

from toolserver.audit import AuditLog
from toolserver.server import MAX_BODY_BYTES, make_server
from toolserver.tools import Tools

# Never send these localhost calls through an http_proxy from the environment.
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


@pytest.fixture
def corpus(tmp_path):
    root = tmp_path / "corpus"
    root.mkdir()
    (root / "alpha.md").write_text("# Alpha note\n\nShort-lived tokens are good.\n")
    (root / "beta.md").write_text("# Beta note\n\nAllowlists deny by default.\n")
    (tmp_path / "secret.txt").write_text("outside the corpus\n")
    return root


@pytest.fixture
def tools(corpus):
    return Tools([corpus])


@pytest.fixture
def sink():
    return io.StringIO()


@pytest.fixture
def decisions():
    return []


@pytest.fixture
def base_url(issuer, verify_kwargs, tools, sink, decisions):
    server = make_server(tools=tools, audit=AuditLog(sink), port=0,
                         on_decision=lambda *d: decisions.append(d), **verify_kwargs)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address[:2]
    yield f"http://{host}:{port}"
    server.shutdown()
    server.server_close()


def _lines(sink):
    return [json.loads(line) for line in sink.getvalue().splitlines()]


def _bearer(issuer, agent):
    scopes = {"researcher": ["tools:read"], "writer": ["tools:publish"]}[agent]
    return "Bearer " + issuer.mint(agent, scopes)


def _raw(url, data: bytes, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST")
    try:
        with _opener.open(req, timeout=5) as resp:
            return resp.status, json.load(resp)
    except urllib.error.HTTPError as exc:
        return exc.code, json.load(exc)


def _call(base_url, header, tool, args=None):
    headers = {"Content-Type": "application/json"}
    if header is not None:
        headers["Authorization"] = header
    body = json.dumps({"tool": tool, "args": args or {}}).encode()
    return _raw(f"{base_url}/call", body, headers)


# --- tools on their own ---------------------------------------------------------------


def test_search_lists_matching_docs_with_titles(tools):
    assert tools.run("search_docs", {"query": "allowlists"}) == [{"id": "beta", "title": "Beta note"}]
    assert [d["id"] for d in tools.run("search_docs", {"query": ""})] == ["alpha", "beta"]


def test_read_doc_returns_text(tools):
    doc = tools.run("read_doc", {"doc_id": "alpha"})
    assert doc["title"] == "Alpha note"
    assert "Short-lived" in doc["text"]


@pytest.mark.parametrize("doc_id", ["../secret", "../secret.txt", "/etc/passwd", "alpha.md", "", 5])
def test_read_doc_refuses_ids_outside_the_corpus(tools, doc_id):
    from toolserver.tools import ToolError
    with pytest.raises(ToolError):
        tools.run("read_doc", {"doc_id": doc_id})


def test_publish_goes_to_the_outbox(tools):
    result = tools.run("publish", {"title": "t", "body": "b"})
    assert tools.outbox == [{"id": result["id"], "title": "t", "body": "b"}]


@pytest.mark.parametrize("args", [None, [], {"title": "t"}, {"title": 1, "body": "b"},
                                  {"title": "t", "body": "b", "extra": "x"}])
def test_publish_rejects_bad_args(tools, args):
    from toolserver.tools import ToolError
    with pytest.raises(ToolError):
        tools.run("publish", args)
    assert tools.outbox == []


def test_duplicate_doc_ids_across_dirs_are_refused(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    (a / "same.md").write_text("# A\n")
    (b / "same.md").write_text("# B\n")
    with pytest.raises(ValueError):
        Tools([a, b])


# --- over HTTP ------------------------------------------------------------------------


def test_server_binds_localhost_by_default(tools, verify_kwargs, sink):
    server = make_server(tools=tools, audit=AuditLog(sink), port=0, **verify_kwargs)
    try:
        assert server.server_address[0] == "127.0.0.1"
        assert 0 < server.RequestHandlerClass.timeout <= 30
    finally:
        server.server_close()


def test_healthz(base_url):
    with _opener.open(f"{base_url}/healthz", timeout=5) as resp:
        assert resp.status == 200


def test_allowed_call_runs_the_tool(issuer, base_url, sink, decisions):
    status, body = _call(base_url, _bearer(issuer, "researcher"), "read_doc", {"doc_id": "alpha"})
    assert status == 200
    assert body["decision"] == "allow"
    assert body["result"]["title"] == "Alpha note"
    assert [(l["agent"], l["tool"], l["decision"]) for l in _lines(sink)] == [
        ("researcher", "read_doc", "allow")]
    assert decisions == [("researcher", "read_doc", "allow", "allowed")]


def test_denied_publish_does_not_run(issuer, base_url, tools, sink, decisions):
    status, body = _call(base_url, _bearer(issuer, "researcher"), "publish",
                         {"title": "t", "body": "b"})
    assert (status, body["decision"], body["reason"]) == (403, "deny", "tool_not_allowed")
    assert "result" not in body
    assert tools.outbox == []
    assert _lines(sink)[0]["reason"] == "tool_not_allowed"
    assert decisions == [("researcher", "publish", "deny", "tool_not_allowed")]


def test_writer_can_publish(issuer, base_url, tools):
    status, body = _call(base_url, _bearer(issuer, "writer"), "publish", {"title": "t", "body": "b"})
    assert (status, body["decision"]) == (200, "allow")
    assert len(tools.outbox) == 1


@pytest.mark.parametrize("header", [None, "Bearer", "Basic abc", "Bearer not.a.jwt"])
def test_missing_or_bad_token_is_denied_and_logged(base_url, sink, header):
    status, body = _call(base_url, header, "search_docs")
    assert (status, body["decision"]) == (403, "deny")
    (line,) = _lines(sink)
    assert (line["agent"], line["decision"]) == (None, "deny")


def test_unknown_tool_is_denied(issuer, base_url, sink):
    status, body = _call(base_url, _bearer(issuer, "writer"), "delete_everything")
    assert (status, body["reason"]) == (403, "unknown_tool")
    assert _lines(sink)[0]["tool"] == "delete_everything"


def test_allowed_call_with_bad_args_is_400_and_logged_as_allowed(issuer, base_url, sink):
    status, body = _call(base_url, _bearer(issuer, "researcher"), "read_doc", {"doc_id": "../secret"})
    assert status == 400
    assert body["error"] == "unknown_doc"
    assert "outside the corpus" not in json.dumps(body)
    assert len(_lines(sink)) == 1


@pytest.mark.parametrize("data", [b"not json", b"[1, 2]", b'{"args": {}}', b'{"tool": "read_doc", "args": 5}'])
def test_malformed_body_is_400_and_logged(issuer, base_url, sink, data):
    headers = {"Authorization": _bearer(issuer, "researcher"), "Content-Type": "application/json"}
    status, body = _raw(f"{base_url}/call", data, headers)
    assert status == 400
    (line,) = _lines(sink)
    assert (line["agent"], line["decision"], line["reason"]) == (None, "deny", "invalid_request")


def test_oversized_body_is_refused(issuer, base_url, sink):
    data = json.dumps({"tool": "search_docs", "args": {"query": "x" * MAX_BODY_BYTES}}).encode()
    headers = {"Authorization": _bearer(issuer, "researcher")}
    status, _ = _raw(f"{base_url}/call", data, headers)
    assert status in (400, 413)
    assert _lines(sink)[0]["reason"] == "invalid_request"


def test_unknown_path_is_404(base_url):
    status, _ = _raw(f"{base_url}/admin", b"{}")
    assert status == 404


def test_every_call_writes_exactly_one_audit_line(issuer, base_url, sink):
    r, w = _bearer(issuer, "researcher"), _bearer(issuer, "writer")
    _call(base_url, r, "search_docs")
    _call(base_url, r, "publish", {"title": "t", "body": "b"})
    _call(base_url, w, "publish", {"title": "t", "body": "b"})
    _call(base_url, None, "read_doc", {"doc_id": "alpha"})
    assert len(_lines(sink)) == 4


def test_fetch_jwks_retries_after_a_non_json_reply(monkeypatch):
    from toolserver import server as srv

    replies = [b"<html>starting</html>", b'{"keys": []}']

    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            pass

    class Opener:
        def open(self, url, timeout):
            return Resp(replies.pop(0))

    monkeypatch.setattr(srv.urllib.request, "build_opener", lambda *a: Opener())
    monkeypatch.setattr(srv.time, "sleep", lambda s: None)
    assert srv.fetch_jwks("http://issuer/jwks", attempts=3) == {"keys": []}


# --- request bodies that used to escape the audit log (security scan F3) --------------


@pytest.mark.parametrize("data", [
    b"[" * 16000,  # nested past the recursion limit: RecursionError
    b'{"tool": "publish", "args": {"x": ' + b"1" * 5000 + b"}}",  # over int_max_str_digits: ValueError
], ids=["deep_nesting", "huge_integer"])
def test_body_json_cannot_parse_is_400_and_logged(issuer, base_url, sink, data):
    headers = {"Authorization": _bearer(issuer, "researcher"), "Content-Type": "application/json"}
    status, body = _raw(f"{base_url}/call", data, headers)
    assert (status, body["decision"], body["reason"]) == (400, "deny", "invalid_request")
    (line,) = _lines(sink)
    assert (line["agent"], line["decision"], line["reason"]) == (None, "deny", "invalid_request")


def _serve(tools, verify_kwargs, audit, timeout=None):
    server = make_server(tools=tools, audit=audit, port=0, **verify_kwargs)
    if timeout is not None:
        server.RequestHandlerClass.timeout = timeout
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_body_read_timeout_is_400_and_logged(tools, verify_kwargs, sink):
    import socket
    server = _serve(tools, verify_kwargs, AuditLog(sink), timeout=0.3)
    try:
        host, port = server.server_address[:2]
        with socket.create_connection((host, port), timeout=5) as conn:
            conn.sendall(b"POST /call HTTP/1.1\r\nHost: lab\r\nContent-Length: 100\r\n\r\n{\"tool\"")
            raw = b""
            while chunk := conn.recv(4096):  # headers and body can arrive separately
                raw += chunk
            reply = raw.decode()
        assert reply.startswith("HTTP/1.0 400") or reply.startswith("HTTP/1.1 400")
        assert "body not received" in reply
        (line,) = _lines(sink)
        assert (line["decision"], line["reason"]) == ("deny", "invalid_request")
    finally:
        server.shutdown()
        server.server_close()


class _BrokenSink:
    def write(self, _):
        raise OSError("disk full")

    def flush(self):
        pass


def test_invalid_request_is_denied_with_audit_unavailable_if_audit_fails(tools, verify_kwargs):
    server = _serve(tools, verify_kwargs, AuditLog(_BrokenSink()))
    try:
        host, port = server.server_address[:2]
        status, body = _raw(f"http://{host}:{port}/call", b"not json",
                            {"Content-Type": "application/json"})
        assert (status, body["decision"], body["reason"]) == (400, "deny", "audit_unavailable")
    finally:
        server.shutdown()
        server.server_close()


def test_unread_body_is_not_parsed_as_a_second_request(tools, verify_kwargs, sink):
    # Guard: the server speaks HTTP/1.0, so it closes after one request even if
    # the client asks for keep-alive. Leftover body bytes can't become a request.
    import socket
    server = _serve(tools, verify_kwargs, AuditLog(sink), timeout=1)
    try:
        host, port = server.server_address[:2]
        hidden = b'POST /call HTTP/1.0\r\nContent-Length: 2\r\n\r\n{}'
        first = (b"POST /call HTTP/1.0\r\nConnection: keep-alive\r\n"
                 b"Transfer-Encoding: chunked\r\n\r\n")  # no Content-Length
        with socket.create_connection((host, port), timeout=5) as conn:
            conn.sendall(first + hidden)
            replies = b""
            while chunk := conn.recv(4096):
                replies += chunk
        assert replies.count(b"HTTP/1.0 400") == 1
        assert len(_lines(sink)) == 1
    finally:
        server.shutdown()
        server.server_close()

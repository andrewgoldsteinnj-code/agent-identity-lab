"""Plan 0B1: the tool server over MCP (streamable HTTP), behind the same gate.

Runs the real issuer, HTTP tool server and MCP tool server on 127.0.0.1.
"""
import asyncio
import json
from types import SimpleNamespace

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from agents.client import McpLabClient
from agents.demo import local_lab
from toolserver.mcp_server import MAX_BODY_BYTES


@pytest.fixture
def lab(tmp_path):
    audit = tmp_path / "audit.jsonl"
    with local_lab(audit) as running:
        yield SimpleNamespace(**running.__dict__, audit_path=audit)


def audit_lines(lab):
    return [json.loads(l) for l in lab.audit_path.read_text().splitlines()]


def raw_session(url, headers=None):
    """Call tools over MCP with any (or no) Authorization header."""

    async def go(calls):
        async with httpx2.AsyncClient(headers=headers or {}, trust_env=False) as hc:
            async with streamable_http_client(url, http_client=hc) as (r, w):
                async with ClientSession(r, w) as s:
                    await s.initialize()
                    out = []
                    for call in calls:
                        out.append(await (s.list_tools() if call is None else s.call_tool(*call)))
                    return out

    return lambda *calls: asyncio.run(go(list(calls)))


def test_researcher_can_search_over_mcp(lab):
    o = McpLabClient("researcher", lab.issuer_url, lab.mcp_url).call("search_docs", {"query": "agent"})
    assert (o.decision, o.reason) == ("allow", "allowed")
    assert isinstance(o.result, list) and o.result
    assert audit_lines(lab)[-1] == {**audit_lines(lab)[-1], "agent": "researcher",
                                    "tool": "search_docs", "decision": "allow"}


def test_researcher_publish_is_denied_and_logged(lab):
    o = McpLabClient("researcher", lab.issuer_url, lab.mcp_url).call(
        "publish", {"title": "t", "body": "b"})
    assert (o.decision, o.reason) == ("deny", "tool_not_allowed")
    assert lab.tools.outbox == []
    last = audit_lines(lab)[-1]
    assert (last["agent"], last["tool"], last["decision"], last["reason"]) == (
        "researcher", "publish", "deny", "tool_not_allowed")


def test_writer_can_publish_over_mcp(lab):
    o = McpLabClient("writer", lab.issuer_url, lab.mcp_url).call("publish", {"title": "t", "body": "b"})
    assert (o.decision, o.reason) == ("allow", "allowed")
    assert len(lab.tools.outbox) == 1


@pytest.mark.parametrize("name", ["Publish", "publish​", "delete_docs", ""])
def test_any_tool_name_reaches_the_gate_and_is_logged(lab, name):
    o = McpLabClient("researcher", lab.issuer_url, lab.mcp_url).call(name, {})
    assert (o.decision, o.reason) == ("deny", "unknown_tool")
    assert audit_lines(lab)[-1]["tool"] == name


def test_missing_token_is_denied_and_logged_without_an_agent(lab):
    [result] = raw_session(lab.mcp_url)(("search_docs", {"query": "x"}))
    assert result.is_error
    assert result.structured_content == {"decision": "deny", "reason": "missing_token"}
    last = audit_lines(lab)[-1]
    assert (last["agent"], last["decision"], last["reason"]) == (None, "deny", "missing_token")


def test_garbage_token_is_denied_and_logged_without_an_agent(lab):
    [result] = raw_session(lab.mcp_url, {"Authorization": "Bearer not-a-jwt"})(
        ("search_docs", {"query": "x"}))
    assert result.is_error and result.structured_content["decision"] == "deny"
    assert audit_lines(lab)[-1]["agent"] is None


def test_tool_list_shows_only_the_callers_tools(lab):
    def names(agent):
        token = McpLabClient(agent, lab.issuer_url, lab.mcp_url).token()
        [listed] = raw_session(lab.mcp_url, {"Authorization": "Bearer " + token})(None)
        return {t.name for t in listed.tools}

    assert names("researcher") == {"search_docs", "read_doc"}
    assert names("writer") == {"publish"}
    [anonymous] = raw_session(lab.mcp_url)(None)
    assert anonymous.tools == []


def test_tool_error_is_an_allow_with_the_tool_reason(lab):
    o = McpLabClient("researcher", lab.issuer_url, lab.mcp_url).call("read_doc", {"doc_id": "../x"})
    assert (o.decision, o.reason) == ("allow", "unknown_doc")


def _post(lab, body: bytes, headers):
    with httpx2.Client(trust_env=False) as c:
        return c.post(lab.mcp_url, content=body, headers={
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
            **headers})


def test_oversized_request_is_refused_and_logged(lab):
    body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"publish","arguments":{"body":"' \
        + b"A" * MAX_BODY_BYTES + b'"}}}'
    resp = _post(lab, body, {})
    assert resp.status_code == 413
    last = audit_lines(lab)[-1]
    assert (last["agent"], last["tool"], last["decision"], last["reason"]) == (
        None, None, "deny", "invalid_request")


def test_request_without_content_length_is_refused_and_logged(lab):
    def chunks():
        yield b'{"jsonrpc":"2.0","id":1,"method":"ping"}'

    with httpx2.Client(trust_env=False) as c:
        resp = c.post(lab.mcp_url, content=chunks(), headers={
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream"})
    assert resp.status_code == 411
    assert audit_lines(lab)[-1]["reason"] == "invalid_request"


def test_foreign_host_header_is_refused(lab):
    # DNS rebinding protection: a page on another origin can't drive the local MCP server.
    resp = _post(lab, b'{"jsonrpc":"2.0","id":1,"method":"ping"}', {"Host": "evil.example"})
    assert resp.status_code in (400, 403, 421)

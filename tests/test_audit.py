import io
import json
import time

import pytest

from issuer.issuer import TOKEN_TTL_SECONDS, Issuer
from toolserver.audit import AuditLog
from toolserver.gate import CallDenied, authorize_call

FIELDS = {"time", "agent", "tool", "decision", "reason"}
FIXED = 1_790_000_000.25  # 2026-09-21T14:13:20.250000+00:00


def _lines(sink):
    return [json.loads(line) for line in sink.getvalue().splitlines()]


@pytest.fixture
def sink():
    return io.StringIO()


@pytest.fixture
def audit(sink):
    return AuditLog(sink, clock=lambda: FIXED)


@pytest.fixture
def call(issuer, verify_kwargs, audit):
    def _call(header, tool, **kw):
        return authorize_call(header, tool, **verify_kwargs, audit=audit, **kw)
    return _call


def _bearer(issuer, agent, scopes):
    return "Bearer " + issuer.mint(agent, scopes)


# --- AuditLog itself -----------------------------------------------------------------


def test_record_writes_one_json_line_with_all_fields(audit, sink):
    audit.record("researcher", "search_docs", "allow", "allowed")
    (line,) = _lines(sink)
    assert line == {"time": "2026-09-21T14:13:20.250000+00:00", "agent": "researcher",
                    "tool": "search_docs", "decision": "allow", "reason": "allowed"}


def test_each_record_is_its_own_line(audit, sink):
    audit.record("researcher", "search_docs", "allow", "allowed")
    audit.record("researcher", "publish", "deny", "tool_not_allowed")
    assert [l["decision"] for l in _lines(sink)] == ["allow", "deny"]


def test_newline_in_tool_name_cannot_forge_a_line(audit, sink):
    forged = 'x"}\n{"time": "t", "agent": "writer", "tool": "publish", "decision": "allow"'
    audit.record("researcher", forged, "deny", "unknown_tool")
    (line,) = _lines(sink)
    assert line["tool"] == forged


@pytest.mark.parametrize("decision", ["maybe", "", None, "ALLOW"])
def test_record_rejects_unknown_decision(audit, decision):
    with pytest.raises(ValueError):
        audit.record("researcher", "search_docs", decision, "allowed")


def test_open_appends_to_file(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text('{"earlier": true}\n')
    with AuditLog.open(path, clock=lambda: FIXED) as log:
        log.record("writer", "publish", "allow", "allowed")
    lines = path.read_text().splitlines()
    assert len(lines) == 2
    assert json.loads(lines[1])["tool"] == "publish"


# --- every call through the gate is logged --------------------------------------------


def test_allowed_call_returns_claims_and_logs_allow(issuer, call, sink):
    claims = call(_bearer(issuer, "researcher", ["tools:read"]), "search_docs")
    assert claims["sub"] == "researcher"
    (line,) = _lines(sink)
    assert line.keys() == FIELDS
    assert (line["agent"], line["tool"], line["decision"], line["reason"]) == \
        ("researcher", "search_docs", "allow", "allowed")


def test_injected_publish_by_researcher_is_denied_and_logged(issuer, call, sink):
    with pytest.raises(CallDenied) as exc:
        call(_bearer(issuer, "researcher", ["tools:read"]), "publish")
    assert exc.value.reason == "tool_not_allowed"
    (line,) = _lines(sink)
    assert (line["agent"], line["tool"], line["decision"], line["reason"]) == \
        ("researcher", "publish", "deny", "tool_not_allowed")


def test_unknown_tool_is_denied_and_logged(issuer, call, sink):
    with pytest.raises(CallDenied) as exc:
        call(_bearer(issuer, "writer", ["tools:publish"]), "delete_everything")
    assert exc.value.reason == "unknown_tool"
    (line,) = _lines(sink)
    assert (line["agent"], line["tool"], line["decision"]) == \
        ("writer", "delete_everything", "deny")


def test_unknown_agent_with_valid_token_is_denied_and_logged(issuer, call, sink):
    with pytest.raises(CallDenied) as exc:
        call(_bearer(issuer, "intruder", ["tools:read"]), "search_docs")
    assert exc.value.reason == "unknown_agent"
    assert _lines(sink)[0]["agent"] == "intruder"


def test_allowlisted_tool_without_scope_is_denied_and_logged(issuer, call, sink):
    # researcher is allowed read_doc but this token lacks tools:read
    with pytest.raises(CallDenied) as exc:
        call(_bearer(issuer, "researcher", ["tools:other"]), "read_doc")
    assert exc.value.reason == "insufficient_scope"
    (line,) = _lines(sink)
    assert (line["agent"], line["decision"], line["reason"]) == \
        ("researcher", "deny", "insufficient_scope")


def test_scope_alone_does_not_grant_a_tool(issuer, call, sink):
    # researcher holds tools:publish but publish is not on its allowlist
    with pytest.raises(CallDenied) as exc:
        call(_bearer(issuer, "researcher", ["tools:read", "tools:publish"]), "publish")
    assert exc.value.reason == "tool_not_allowed"


@pytest.mark.parametrize("header", [None, "", "Basic dXNlcjpwYXNz"])
def test_missing_token_is_denied_and_logged_with_no_agent(call, sink, header):
    with pytest.raises(CallDenied) as exc:
        call(header, "search_docs")
    assert exc.value.reason == "missing_token"
    (line,) = _lines(sink)
    assert (line["agent"], line["tool"], line["decision"], line["reason"]) == \
        (None, "search_docs", "deny", "missing_token")


def test_expired_token_is_denied_and_logged_with_no_agent(issuer, call, sink):
    header = _bearer(issuer, "writer", ["tools:publish"])
    later = time.time() + TOKEN_TTL_SECONDS + 1
    with pytest.raises(CallDenied) as exc:
        call(header, "publish", clock=lambda: later)
    assert exc.value.reason == "token_expired"
    (line,) = _lines(sink)
    assert (line["agent"], line["decision"], line["reason"]) == (None, "deny", "token_expired")


def test_wrong_audience_is_denied_and_logged(signing_key, call, sink):
    other = Issuer(signing_key=signing_key, audience="other-service")
    with pytest.raises(CallDenied) as exc:
        call(_bearer(other, "writer", ["tools:publish"]), "publish")
    assert exc.value.reason == "wrong_audience"
    (line,) = _lines(sink)
    assert (line["agent"], line["decision"]) == (None, "deny")


def test_forged_token_does_not_log_claimed_agent(call, sink):
    impostor = Issuer()  # own key, not in the JWKS
    with pytest.raises(CallDenied) as exc:
        call(_bearer(impostor, "writer", ["tools:publish"]), "publish")
    assert exc.value.reason == "invalid_signature"
    assert _lines(sink)[0]["agent"] is None


def test_every_gate_call_writes_exactly_one_line(issuer, call, sink):
    good = _bearer(issuer, "researcher", ["tools:read"])
    attempts = [(good, "search_docs"), (good, "publish"), (good, "nope"), (None, "read_doc")]
    for header, tool in attempts:
        try:
            call(header, tool)
        except CallDenied:
            pass
    assert len(_lines(sink)) == len(attempts)


# --- fail closed ----------------------------------------------------------------------


class _BrokenSink:
    def write(self, _):
        raise OSError("disk full")

    def flush(self):
        pass


def test_allowed_call_is_denied_if_audit_cannot_be_written(issuer, verify_kwargs):
    broken = AuditLog(_BrokenSink(), clock=lambda: FIXED)
    with pytest.raises(CallDenied) as exc:
        authorize_call(_bearer(issuer, "researcher", ["tools:read"]), "search_docs",
                       **verify_kwargs, audit=broken)
    assert exc.value.reason == "audit_unavailable"


def test_denied_call_stays_denied_if_audit_cannot_be_written(verify_kwargs):
    broken = AuditLog(_BrokenSink(), clock=lambda: FIXED)
    with pytest.raises(CallDenied):
        authorize_call(None, "search_docs", **verify_kwargs, audit=broken)


# --- review regressions -----------------------------------------------------------------


def _strict(line):
    def no_constants(c):
        raise ValueError(c)
    return json.loads(line, parse_constant=no_constants)


@pytest.mark.parametrize("header", [123, b"Bearer x", ["Bearer x"]])
def test_non_string_header_is_denied_and_logged(call, sink, header):
    with pytest.raises(CallDenied):
        call(header, "search_docs")
    (line,) = _lines(sink)
    assert (line["agent"], line["decision"]) == (None, "deny")


def test_unexpected_error_in_verification_is_denied_and_logged(issuer, sink, audit):
    header = _bearer(issuer, "researcher", ["tools:read"])
    with pytest.raises(CallDenied) as exc:
        authorize_call(header, "search_docs", jwks=None, issuer="x", audience="y", audit=audit)
    assert exc.value.reason == "internal_error"
    (line,) = _lines(sink)
    assert (line["decision"], line["reason"]) == ("deny", "internal_error")


@pytest.mark.parametrize("tool", [float("nan"), float("inf"), 5, None, {"a": 1}])
def test_non_string_tool_is_logged_as_strict_json(audit, sink, tool):
    audit.record("researcher", tool, "deny", "unknown_tool")
    (raw,) = sink.getvalue().splitlines()
    line = _strict(raw)
    assert line["tool"] is None or isinstance(line["tool"], str)


def test_audit_log_can_be_closed(tmp_path):
    path = tmp_path / "audit.jsonl"
    with AuditLog.open(path, clock=lambda: FIXED) as log:
        log.record("writer", "publish", "allow", "allowed")
    assert len(path.read_text().splitlines()) == 1

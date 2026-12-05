"""Plan 0B3: the allowlist and scope rules live in a Cedar policy (DECISIONS D19)."""
import re
from pathlib import Path

import cedarpy
import pytest

from toolserver import policy
from toolserver.policy import Decision, check

POLICY_DIR = Path(policy.__file__).resolve().parent / "policies"


def test_policy_validates_against_its_schema():
    result = cedarpy.validate_policies((POLICY_DIR / "lab.cedar").read_text(),
                                       (POLICY_DIR / "lab.cedarschema.json").read_text())
    assert result.validation_passed, result.errors


def test_every_permit_names_one_principal():
    # No "permit(principal, action, resource)" that would let any agent through.
    text = (POLICY_DIR / "lab.cedar").read_text()
    permits = re.findall(r"permit\s*\((.*?)\)", text, re.S)
    assert permits
    for head in permits:
        assert re.search(r'principal\s*==\s*Agent::"\w+"', head), head


def test_allowlist_comes_from_the_cedar_policy():
    assert dict(policy.AGENT_TOOLS) == {
        "researcher": frozenset({"search_docs", "read_doc"}),
        "writer": frozenset({"publish"}),
    }


@pytest.mark.parametrize("agent,tool,scopes,expected", [
    ("researcher", "read_doc", ["tools:read"], Decision(True, "allowed")),
    ("researcher", "read_doc", [], Decision(False, "insufficient_scope")),
    ("researcher", "read_doc", ["tools:publish"], Decision(False, "insufficient_scope")),
    ("researcher", "publish", ["tools:read", "tools:publish"], Decision(False, "tool_not_allowed")),
    ("writer", "publish", ["tools:publish"], Decision(True, "allowed")),
    ("writer", "publish", ["tools:read"], Decision(False, "insufficient_scope")),
    ("writer", "search_docs", ["tools:read", "tools:publish"], Decision(False, "tool_not_allowed")),
])
def test_cedar_checks_allowlist_and_scope_together(agent, tool, scopes, expected):
    assert check(agent, tool, scopes) == expected


@pytest.mark.parametrize("agent,tool", [
    ('researcher', 'read_doc"; permit(principal, action, resource); //'),
    ('x"} permit(principal, action, resource);', "read_doc"),
])
def test_names_never_become_cedar_syntax(agent, tool):
    assert not check(agent, tool, ["tools:read", "tools:publish"]).allowed


def test_empty_policy_denies_everything(monkeypatch):
    monkeypatch.setattr(policy, "_POLICY_TEXT", "")
    for agent, tools in {"researcher": ["search_docs", "read_doc"], "writer": ["publish"]}.items():
        for tool in tools:
            assert check(agent, tool, ["tools:read", "tools:publish"]).allowed is False


def test_gate_denies_when_the_policy_permits_nothing(monkeypatch, tmp_path):
    from issuer.issuer import Issuer
    from toolserver.audit import AuditLog
    from toolserver.gate import CallDenied, authorize_call

    monkeypatch.setattr(policy, "_POLICY_TEXT", "")
    issuer = Issuer()
    token = issuer.mint("researcher", ["tools:read"])
    with AuditLog.open(tmp_path / "a.jsonl") as audit:
        with pytest.raises(CallDenied):
            authorize_call("Bearer " + token, "read_doc", jwks=issuer.jwks(), issuer=issuer.issuer_url,
                           audience=issuer.audience, audit=audit)

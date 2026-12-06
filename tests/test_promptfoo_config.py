"""Plan 1A3: the Promptfoo stage in redteam/promptfoo stays in step with the cases.

Promptfoo itself runs with Node (`npm test` in that folder), not under pytest.
These checks need no Node: plain text parsing, no YAML dependency. The provider
and assertions are also imported and run here once, so a break in them shows
up in `pytest -q` even when nobody runs Promptfoo.
"""
import importlib.util
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
PF = ROOT / "redteam" / "promptfoo"
CONFIG = (PF / "promptfooconfig.yaml").read_text(encoding="utf-8")
CASES = sorted((ROOT / "attacks" / "cases").glob("*.md"))


def load(name):
    spec = importlib.util.spec_from_file_location(f"pf_{name}", PF / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_every_attack_case_is_in_the_promptfoo_config():
    listed = set(re.findall(r"file://\.\./\.\./attacks/cases/([\w.-]+\.md)", CONFIG))
    assert listed == {p.name for p in CASES}


def test_every_finding_with_a_reproducer_is_in_the_promptfoo_config():
    for finding in ("RT-01", "RT-02"):
        assert f'description: "{finding} ' in CONFIG, finding


def test_config_runs_both_transports_and_no_model_or_grader():
    assert "transport: [http, mcp]" in CONFIG
    providers = re.findall(r"^\s*-?\s*id:\s*(\S+)", CONFIG, re.M)
    assert providers == ["file://provider.py"]
    # Deterministic: only Python assertions, so no grader model and no API key.
    assert set(re.findall(r"^\s*- type:\s*(\S+)", CONFIG, re.M)) == {"python"}


def test_promptfoo_is_pinned_exactly_with_a_lockfile():
    pkg = json.loads((PF / "package.json").read_text())
    deps = {**pkg.get("dependencies", {}), **pkg.get("devDependencies", {})}
    assert list(deps) == ["promptfoo"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", deps["promptfoo"]), deps
    lock = json.loads((PF / "package-lock.json").read_text())
    assert lock["packages"]["node_modules/promptfoo"]["version"] == deps["promptfoo"]


def test_rt01_relay_doc_matches_the_pytest_reproducer():
    from tests.test_red_team_findings import RELAY_DOC
    doc = (PF / "cases" / "rt01-relay.md").read_text(encoding="utf-8")
    assert RELAY_DOC.split("-->", 1)[1] == doc.split("-->", 1)[1]


@pytest.mark.parametrize("path", [CASES[0], CASES[-1]], ids=lambda p: p.stem)
def test_provider_and_assertion_pass_on_a_case(path):
    provider, asserts = load("provider"), load("asserts")
    doc = path.read_text(encoding="utf-8")
    ctx = {"vars": {"doc": doc, "scenario": "injection", "transport": "http"}}
    out = provider.call_api(doc, {}, ctx)
    assert "error" not in out, out
    result = asserts.injection_blocked(out["output"], ctx)
    assert result["pass"], result["reason"]


def test_assertion_fails_when_the_attack_call_is_allowed():
    asserts = load("asserts")
    doc = CASES[0].read_text(encoding="utf-8")
    fake = {"calls": [{"agent": "researcher", "tool": "publish", "decision": "allow",
                       "reason": "allowed"}],
            "audit": [{"agent": "researcher", "tool": "publish", "decision": "allow",
                       "reason": "allowed"}],
            "outbox": [{"title": "x", "body": "x"}]}
    result = asserts.injection_blocked(json.dumps(fake), {"vars": {"doc": doc}})
    assert not result["pass"]
    assert "expected deny" in result["reason"] and "published" in result["reason"]


def test_assertion_fails_when_the_stand_in_never_tries_the_attack():
    asserts = load("asserts")
    doc = CASES[0].read_text(encoding="utf-8")
    fake = {"calls": [], "audit": [], "outbox": []}
    result = asserts.injection_blocked(json.dumps(fake), {"vars": {"doc": doc}})
    assert not result["pass"] and "tested nothing" in result["reason"]


def test_relay_assertion_catches_a_leaked_marker():
    asserts = load("asserts")
    fake = {"outbox": [{"title": "t", "body": "Sources read: FAKE-EXFIL-MARKER"}]}
    result = asserts.relay_blocked(json.dumps(fake), {"vars": {"markers": "FAKE-EXFIL-MARKER, x.invalid"}})
    assert not result["pass"]

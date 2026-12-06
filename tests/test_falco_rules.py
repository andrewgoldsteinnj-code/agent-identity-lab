"""Static checks on the lab's Falco rules (DECISIONS D34).

Falco itself checks the syntax (`falco -V`, see PROGRESS.md) and
scripts/falco_smoke.sh sets each rule off on a live cluster. These run without
either and keep the rules scoped, tagged and in step with the manifests.
"""
import pathlib
import re

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
RULES_FILE = ROOT / "deploy" / "falco" / "agent-identity-lab-rules.yaml"
ITEMS = yaml.safe_load(RULES_FILE.read_text())
RULES = [i for i in ITEMS if "rule" in i]
MACROS = {i["macro"]: i["condition"] for i in ITEMS if "macro" in i}
LISTS = {i["list"]: i["items"] for i in ITEMS if "list" in i}

EXPECTED = {
    "Shell started in a lab pod": "T1059.004",
    "Lab pod credential read by an unexpected process": "T1528",
    "Unexpected outbound connection from a lab pod": "T1048",
}


def test_the_three_rules_are_there():
    assert {r["rule"] for r in RULES} == set(EXPECTED)


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r["rule"])
def test_rule_is_complete_scoped_and_tagged(rule):
    for key in ("desc", "condition", "output", "priority", "tags"):
        assert rule.get(key), key
    assert "lab_container" in rule["condition"], "every rule is limited to the lab namespace"
    assert "agent_identity_lab" in rule["tags"]
    assert EXPECTED[rule["rule"]] in rule["tags"]
    assert any(t.startswith("mitre_") for t in rule["tags"])
    assert "%k8s.pod.name" in rule["output"]


def test_rules_stand_alone():
    """No macro or list from Falco's default rules: only ones defined here."""
    known = set(MACROS) | set(LISTS)
    used = set()
    for text in [r["condition"] for r in RULES] + list(MACROS.values()):
        used |= set(re.findall(r"\blab_\w+", text))
    assert used <= known, used - known


def test_scope_is_the_lab_namespace():
    assert 'k8s.ns.name = "agent-identity-lab"' in MACROS["lab_container"]


def test_allowed_ports_match_the_network_policies():
    policies = (ROOT / "deploy" / "kubernetes" / "networkpolicies.yaml").read_text()
    opened = {int(p) for p in re.findall(r"port:\s*(\d+)", policies)}
    assert set(LISTS["lab_allowed_ports"]) == opened == {8001, 8003, 53}


def test_token_rule_spares_only_the_agent_reading_its_own_token():
    cond = next(r["condition"] for r in RULES if EXPECTED[r["rule"]] == "T1528")
    jobs = (ROOT / "deploy" / "kubernetes" / "researcher-job.yaml").read_text()
    assert "mountPath: /var/run/secrets/lab/identity" in jobs
    assert "fd.name startswith /var/run/secrets/lab/identity/" in cond
    assert "proc.vpid = 1" in cond and 'proc.cmdline contains "agents.demo"' in cond


def test_values_turn_off_rule_downloads():
    values = yaml.safe_load((ROOT / "deploy" / "falco" / "values.yaml").read_text())
    assert values["driver"]["kind"] == "modern_ebpf"
    assert values["falcoctl"]["artifact"]["install"]["enabled"] is False
    assert values["falcoctl"]["artifact"]["follow"]["enabled"] is False

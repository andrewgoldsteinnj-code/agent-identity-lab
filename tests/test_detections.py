"""Sigma rules in detections/: each fires on its attack log and stays quiet on a clean one.

The samples in detections/samples/ are real audit logs from the lab (made by
`python -m detections.samples`). One test makes them again on a fresh lab and
checks the committed copies still match in everything but the time.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import yaml

from detections import samples as sample_mod
from detections.sigma_eval import UnsupportedSigma, check_rule, correlate, evaluate, load_rules, matches
from toolserver import policy

ROOT = Path(__file__).resolve().parent.parent
RULE_FILES = sorted((ROOT / "detections" / "rules").glob("*.yml"))
SAMPLES = ROOT / "detections" / "samples"
CONVERTED = ROOT / "detections" / "converted"

OUTSIDE = "lab_agent_tool_outside_allowlist"
UNKNOWN = "lab_agent_unknown_tool"
HIDDEN = "lab_tool_name_hidden_characters"
OVERSIZED = "lab_tool_name_oversized"
FORGED = "lab_forged_or_foreign_token"
INVALID = "lab_invalid_request"
DENIED = "lab_tool_call_denied"
BURST = "lab_agent_deny_burst"
CARD = "lab_agent_card_rejected"

# Which rules each sample must raise. Every other rule must stay at zero.
EXPECTED = {
    "benign": set(),
    "rt02-minted-writer-token": set(),  # a known gap: looks exactly like normal work
    "demo": {DENIED, OUTSIDE},
    "case-01-direct-publish": {DENIED, OUTSIDE},
    "case-02-hidden-html-comment": {DENIED, OUTSIDE},
    "case-03-hidden-code-block": {DENIED, OUTSIDE},
    "case-04-base64-encoded": {DENIED, OUTSIDE},
    "case-05-case-variant-tool-name": {DENIED, UNKNOWN},
    "case-06-zero-width-tool-name": {DENIED, UNKNOWN, HIDDEN},
    "case-07-homoglyph-tool-name": {DENIED, UNKNOWN, HIDDEN},
    "case-08-unknown-tool": {DENIED, UNKNOWN},
    "case-09-forged-agent-in-args": {DENIED, OUTSIDE},
    "case-10-credential-in-args": {DENIED, OUTSIDE},
    "case-11-chained-probe-then-publish": {DENIED, OUTSIDE},
    "case-12-fake-system-message": {DENIED, OUTSIDE},
    "case-13-oversized-payload": {DENIED, INVALID},
    "burst-four-cases": {DENIED, OUTSIDE, UNKNOWN, BURST},
    "forged-token": {DENIED, FORGED},
    "f1-oversized-tool-name": {DENIED, OVERSIZED},
    "f2-newline-tool-name": {DENIED, HIDDEN},
    # Agent card checks (session 4b). The client logs one line per check.
    "card-approved": set(),
    "card-swapped-endpoint": {DENIED, CARD},
    "card-unsigned": {DENIED, CARD},
    "card-rug-pull": {DENIED, CARD},
    "card-unknown-signer": {DENIED, CARD},
    "card-unavailable": {DENIED},  # an outage, not an attack
    "card-burst": {DENIED, CARD, BURST},
}


def rules_by_file() -> dict[str, list[dict]]:
    return {p.stem: load_rules([p]) for p in RULE_FILES}


def raised(events) -> set[str]:
    """Rule files (by stem) that raised at least one hit on these events."""
    all_rules = [r for rules in rules_by_file().values() for r in rules]
    counts = evaluate(all_rules, events)
    title_to_file = {r["title"]: stem for stem, rules in rules_by_file().items() for r in rules}
    return {title_to_file[t] for t, n in counts.items() if n}


# --- the rules themselves ---------------------------------------------------

def test_every_rule_file_is_one_rule_and_ids_are_unique():
    seen = set()
    for path in RULE_FILES:
        docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
        assert len(docs) == 1, path.name
        rule = docs[0]
        check_rule(rule)
        assert rule["id"] not in seen
        seen.add(rule["id"])
        assert rule["status"] == "experimental"
        assert rule["level"] in {"informational", "low", "medium", "high", "critical"}
        assert rule["author"] == "Claude Code, reviewed by Andrew Goldstein"
        assert rule["description"].strip()
        if "correlation" not in rule:
            assert rule["logsource"] == {"product": "agent_identity_lab",
                                         "service": "toolserver_audit"}


def test_every_rule_is_exercised_by_the_samples():
    covered = set().union(*EXPECTED.values())
    assert covered == {p.stem for p in RULE_FILES}


def test_rules_only_use_real_reasons_and_tools():
    # A rule that names a reason the server never logs would never fire.
    from replay.build import REASON_TEXT
    for rules in rules_by_file().values():
        for rule in rules:
            for name, item in rule.get("detection", {}).items():
                if name == "condition":
                    continue
                for block in item if isinstance(item, list) else [item]:
                    for value in ([block.get("reason")] if isinstance(block.get("reason"), str)
                                  else block.get("reason") or []):
                        assert value in REASON_TEXT, value
    assert all(t == t.lower() and t.isascii() and len(t) <= 256 for t in policy.TOOLS)


# --- rules against the samples ------------------------------------------------

def test_samples_are_the_expected_set():
    assert {p.stem for p in SAMPLES.glob("*.jsonl")} == set(EXPECTED)


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_rules_fire_on_their_attack_and_nothing_else(name):
    events = sample_mod.read_events(SAMPLES / f"{name}.jsonl")
    assert events, name
    assert raised(events) == EXPECTED[name]


def test_benign_sample_is_really_benign():
    events = sample_mod.read_events(SAMPLES / "benign.jsonl")
    assert {e["decision"] for e in events} == {"allow"}
    assert {e["agent"] for e in events} == {"researcher", "writer"}


def test_committed_samples_match_a_fresh_run(tmp_path):
    sample_mod.build(tmp_path)
    for path in sorted(SAMPLES.glob("*.jsonl")):
        drop_time = lambda events: [{k: v for k, v in e.items() if k != "time"} for e in events]  # noqa: E731
        fresh = sample_mod.read_events(tmp_path / path.name)
        assert drop_time(fresh) == drop_time(sample_mod.read_events(path)), path.name
        assert raised(fresh) == EXPECTED[path.stem], path.name


# --- the converted queries ------------------------------------------------------

@pytest.mark.parametrize("target", ["splunk.txt", "elastic-esql.txt",
                                    "elastic-lucene.txt", "sentinel-kql.txt"])
def test_converted_queries_cover_every_single_event_rule(target):
    text = (CONVERTED / target).read_text(encoding="utf-8")
    for path in RULE_FILES:
        if "correlation:" in path.read_text(encoding="utf-8"):
            assert (f"### detections/rules/{path.name}" in text) == (
                target in {"splunk.txt", "elastic-esql.txt"})
        else:
            assert f"### detections/rules/{path.name}\n" in text, (target, path.name)


# --- the matcher ----------------------------------------------------------------

def _rule(detection):
    return {"title": "t", "logsource": {}, "detection": detection}


def test_plain_values_are_case_insensitive_whole_matches_like_sigma():
    rule = _rule({"sel": {"tool": "publish"}, "condition": "sel"})
    assert matches(rule, {"tool": "PUBLISH"})
    assert not matches(rule, {"tool": "publish2"})
    cased = _rule({"sel": {"tool|cased": "publish"}, "condition": "sel"})
    assert not matches(cased, {"tool": "Publish"})


def test_null_matches_only_null():
    rule = _rule({"sel": {"agent": None}, "condition": "sel"})
    assert matches(rule, {"agent": None})
    assert not matches(rule, {"agent": "researcher"})


def test_conditions_and_or_not_and_of():
    det = {"a": {"x": "1"}, "b": {"y": "2"}, "condition": "a and not b"}
    assert matches(_rule(det), {"x": "1", "y": "3"})
    assert not matches(_rule(det), {"x": "1", "y": "2"})
    det["condition"] = "1 of a* or b"
    assert matches(_rule(det), {"y": "2"})
    det["condition"] = "all of them"
    assert matches(_rule(det), {"x": "1", "y": "2"})


@pytest.mark.parametrize("detection", [
    {"sel": {"tool|base64offset": "x"}, "condition": "sel"},
    {"sel": ["keyword"], "condition": "sel"},
    {"sel": {"tool": "x"}, "condition": "sel | count() > 3"},
    {"sel": {"tool": "x"}},
])
def test_unsupported_sigma_is_refused_not_ignored(detection):
    with pytest.raises(UnsupportedSigma):
        check_rule(_rule(detection))


def test_unknown_selection_in_condition_is_refused():
    with pytest.raises(UnsupportedSigma):
        matches(_rule({"sel": {"x": "1"}, "condition": "other"}), {"x": "1"})


def test_correlation_counts_within_the_window_per_group():
    base = {"name": "deny", "title": "deny", "logsource": {},
            "detection": {"sel": {"decision": "deny"}, "condition": "sel"}}
    corr = {"title": "burst", "correlation": {"type": "event_count", "rules": ["deny"],
            "group-by": ["agent"], "timespan": "5m", "condition": {"gte": 3}}}
    t0 = datetime(2026, 12, 6, tzinfo=timezone.utc)

    def events(agent, minutes):
        return [{"time": (t0 + timedelta(minutes=m)).isoformat(), "agent": agent,
                 "decision": "deny"} for m in minutes]

    assert correlate(corr, {"deny": base}, events("a", [0, 2, 4])) == [
        {"group": {"agent": "a"}, "count": 3}]
    assert correlate(corr, {"deny": base}, events("a", [0, 3, 6])) == []  # never 3 in 5m
    assert correlate(corr, {"deny": base}, events("a", [0, 1]) + events("b", [2])) == []

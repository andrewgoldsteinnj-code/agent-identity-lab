"""Run the lab's Sigma rules against audit log lines, with no SIEM.

This is a small matcher for the part of Sigma the rules in detections/rules use.
It exists so tests can show each rule fires on its attack log and stays quiet on
a clean one. It is not a full Sigma engine: anything outside the subset below
raises UnsupportedSigma, so a rule can't pass a test by being half-read.

Supported, following the Sigma specification:
- detection items: a map (all fields must match) or a list of maps (any)
- field values: a string, number, null, or a list of them (any must match)
- plain strings match whole values, case-insensitive, with * and ? wildcards
- modifiers: contains, startswith, endswith, re, all, cased
- conditions: selection names, `and`, `or`, `not`, parentheses,
  `1 of name*`, `all of name*`, `1 of them`, `all of them`
- correlation rules of type event_count, with group-by, timespan and one
  of gt, gte, lt, lte, eq

Regex values use Python's `re`, which is close to, but not the same as, the
regex dialects of Splunk, Elastic and Kusto. Conversion with sigma-cli
(detections/README.md) is the check that the SIEM queries are valid.
"""
from __future__ import annotations

import fnmatch
import re
from datetime import datetime, timedelta
from pathlib import Path

import yaml

RULE_KEYS = {"title", "id", "name", "status", "description", "references", "author", "date",
             "modified", "tags", "logsource", "detection", "falsepositives", "level", "fields"}
CORRELATION_KEYS = RULE_KEYS - {"logsource", "detection", "fields"} | {"correlation"}
MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "cased"}
TIMESPAN_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


class UnsupportedSigma(ValueError):
    """The rule uses Sigma this matcher does not implement."""


def load_rules(paths) -> list[dict]:
    rules = []
    for path in paths:
        for doc in yaml.safe_load_all(Path(path).read_text(encoding="utf-8")):
            if doc is not None:
                check_rule(doc)
                rules.append(doc)
    return rules


def check_rule(rule: dict) -> None:
    allowed = CORRELATION_KEYS if "correlation" in rule else RULE_KEYS
    extra = set(rule) - allowed
    if extra:
        raise UnsupportedSigma(f"{rule.get('title')}: unknown keys {sorted(extra)}")
    if "correlation" in rule:
        corr = rule["correlation"]
        if corr.get("type") != "event_count":
            raise UnsupportedSigma(f"{rule['title']}: only event_count correlations")
        if set(corr) - {"type", "rules", "group-by", "timespan", "condition", "generate"}:
            raise UnsupportedSigma(f"{rule['title']}: unknown correlation keys")
        if len(corr["condition"]) != 1 or next(iter(corr["condition"])) not in _COMPARE:
            raise UnsupportedSigma(f"{rule['title']}: correlation condition")
        _timespan(corr["timespan"])
        return
    if "condition" not in rule["detection"]:
        raise UnsupportedSigma(f"{rule['title']}: no condition")
    for name, item in rule["detection"].items():
        if name != "condition":
            for block in item if isinstance(item, list) else [item]:
                if not isinstance(block, dict):
                    raise UnsupportedSigma(f"{rule['title']}: keyword searches")
                for key in block:
                    mods = key.split("|")[1:]
                    if set(mods) - MODIFIERS:
                        raise UnsupportedSigma(f"{rule['title']}: modifiers {mods}")
    _parse_condition(rule["detection"]["condition"], [])  # syntax check


# --- field matching -------------------------------------------------------

def _value_matches(actual, expected, mods: list[str]) -> bool:
    if expected is None:
        return actual is None
    if actual is None:
        return False
    actual, expected = str(actual), str(expected)
    if "re" in mods:
        return re.search(expected, actual) is not None
    cased = "cased" in mods
    if not cased:
        actual, expected = actual.lower(), expected.lower()
    if "contains" in mods:
        pattern = f"*{expected}*"
    elif "startswith" in mods:
        pattern = f"{expected}*"
    elif "endswith" in mods:
        pattern = f"*{expected}"
    else:
        pattern = expected
    # fnmatchcase treats [ ] as a class; Sigma does not, so escape them.
    pattern = pattern.replace("[", "[[]")
    return fnmatch.fnmatchcase(actual, pattern)


def _block_matches(event: dict, block: dict) -> bool:
    for key, expected in block.items():
        field, *mods = key.split("|")
        values = expected if isinstance(expected, list) else [expected]
        actual = event.get(field)
        hits = [_value_matches(actual, v, mods) for v in values]
        if not (all(hits) if "all" in mods else any(hits)):
            return False
    return True


def _item_matches(event: dict, item) -> bool:
    blocks = item if isinstance(item, list) else [item]
    return any(_block_matches(event, b) for b in blocks)


# --- condition -------------------------------------------------------------

_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


def _tokens(text: str) -> list[str]:
    out, pos = [], 0
    text = text.strip()
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise UnsupportedSigma(f"condition: cannot read {text[pos:]!r}")
        out.append(m.group(1))
        pos = m.end()
    return out


def _parse_condition(text: str, names: list[str]):
    toks = _tokens(text)
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def take():
        nonlocal pos
        pos += 1
        return toks[pos - 1]

    def expr():
        node = term()
        while peek() == "or":
            take()
            node = ("or", node, term())
        return node

    def term():
        node = factor()
        while peek() == "and":
            take()
            node = ("and", node, factor())
        return node

    def factor():
        tok = take() if peek() else None
        if tok == "not":
            return ("not", factor())
        if tok == "(":
            node = expr()
            if take() != ")":
                raise UnsupportedSigma("condition: missing )")
            return node
        if tok in ("1", "all"):
            if take() != "of":
                raise UnsupportedSigma("condition: expected 'of'")
            return ("any" if tok == "1" else "all", take())
        if tok is None or tok in ("and", "or", ")", "of"):
            raise UnsupportedSigma(f"condition: unexpected {tok!r}")
        return ("name", tok)

    node = expr()
    if pos != len(toks):
        raise UnsupportedSigma(f"condition: trailing {toks[pos:]}")
    return node


def _eval(node, event: dict, detection: dict) -> bool:
    kind = node[0]
    if kind == "name":
        if node[1] not in detection or node[1] == "condition":
            raise UnsupportedSigma(f"condition names unknown selection {node[1]!r}")
        return _item_matches(event, detection[node[1]])
    if kind == "not":
        return not _eval(node[1], event, detection)
    if kind == "and":
        return _eval(node[1], event, detection) and _eval(node[2], event, detection)
    if kind == "or":
        return _eval(node[1], event, detection) or _eval(node[2], event, detection)
    names = [n for n in detection if n != "condition"
             and (node[1] == "them" or fnmatch.fnmatchcase(n, node[1]))]
    if not names:
        raise UnsupportedSigma(f"condition pattern {node[1]!r} names nothing")
    hits = (_item_matches(event, detection[n]) for n in names)
    return any(hits) if kind == "any" else all(hits)


def matches(rule: dict, event: dict) -> bool:
    det = rule["detection"]
    return _eval(_parse_condition(det["condition"], list(det)), event, det)


# --- correlation -----------------------------------------------------------

_COMPARE = {"gt": lambda a, b: a > b, "gte": lambda a, b: a >= b, "lt": lambda a, b: a < b,
            "lte": lambda a, b: a <= b, "eq": lambda a, b: a == b}


def _timespan(text: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([smhd])", str(text))
    if not m:
        raise UnsupportedSigma(f"timespan {text!r}")
    return timedelta(**{TIMESPAN_UNITS[m.group(2)]: int(m.group(1))})


def correlate(rule: dict, base_rules: dict[str, dict], events: list[dict]) -> list[dict]:
    """Return one alert per group and window where the event count meets the condition."""
    corr = rule["correlation"]
    span = _timespan(corr["timespan"])
    (op, limit), = corr["condition"].items()
    refs = corr["rules"]
    if any(r not in base_rules for r in refs):
        raise UnsupportedSigma(f"{rule['title']}: refers to an unknown rule")
    group_by = corr.get("group-by", [])
    hits = [e for e in events if any(matches(base_rules[r], e) for r in refs)]
    groups: dict[tuple, list[datetime]] = {}
    for e in hits:
        key = tuple(e.get(f) for f in group_by)
        groups.setdefault(key, []).append(datetime.fromisoformat(e["time"]))
    alerts = []
    for key, times in groups.items():
        times.sort()
        start = 0
        for end in range(len(times)):
            while times[end] - times[start] > span:
                start += 1
            if _COMPARE[op](end - start + 1, limit):
                alerts.append({"group": dict(zip(group_by, key)), "count": end - start + 1})
                break
    return alerts


def evaluate(rules: list[dict], events: list[dict]) -> dict[str, int]:
    """Return, for each rule title, how many events (or correlation alerts) it raised."""
    by_name = {r["name"]: r for r in rules if "name" in r and "detection" in r}
    out = {}
    for rule in rules:
        if "correlation" in rule:
            out[rule["title"]] = len(correlate(rule, by_name, events))
        else:
            out[rule["title"]] = sum(1 for e in events if matches(rule, e))
    return out

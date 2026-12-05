"""Tests for scripts/osv_gate.py: the CI blocking threshold for dependency findings.

Policy (DECISIONS D14): block on high or critical findings that have a fix.
Medium and low are reported, not blocking. A finding with no known severity
and a fix blocks (fail closed). A report that can't be read blocks.
"""
import json

import pytest

from scripts import osv_gate


def vuln(vid, aliases=(), severity=None, fixed="2.0.0", name="demo", ecosystem="PyPI"):
    entry = {
        "id": vid,
        "aliases": list(aliases),
        "affected": [
            {
                "package": {"name": name, "ecosystem": ecosystem},
                "ranges": [
                    {
                        "type": "ECOSYSTEM",
                        "events": [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else []),
                    }
                ],
            }
        ],
    }
    if severity is not None:
        entry["database_specific"] = {"severity": severity}
    return entry


def report(*vulns, name="demo", version="1.0.0", groups=None):
    pkg = {
        "package": {"name": name, "version": version, "ecosystem": "PyPI"},
        "vulnerabilities": list(vulns),
    }
    if groups is not None:
        pkg["groups"] = groups
    return {"results": [{"source": {"path": "requirements-lock.txt", "type": "lockfile"}, "packages": [pkg]}]}


def blocking(rep):
    return osv_gate.split(osv_gate.findings(rep))[0]


def test_empty_report_has_no_findings():
    assert osv_gate.findings({"results": []}) == []
    assert osv_gate.findings({}) == []


@pytest.mark.parametrize("sev", ["HIGH", "CRITICAL", "high"])
def test_high_or_critical_with_fix_blocks(sev):
    assert len(blocking(report(vuln("GHSA-1", severity=sev)))) == 1


@pytest.mark.parametrize("sev", ["MODERATE", "MEDIUM", "LOW"])
def test_medium_or_low_does_not_block(sev):
    rep = report(vuln("GHSA-1", severity=sev))
    block, report_only = osv_gate.split(osv_gate.findings(rep))
    assert block == []
    assert len(report_only) == 1


def test_high_without_fix_does_not_block():
    rep = report(vuln("GHSA-1", severity="HIGH", fixed=None))
    block, report_only = osv_gate.split(osv_gate.findings(rep))
    assert block == []
    assert report_only[0].fixed == ()


def test_unknown_severity_with_fix_blocks():
    assert len(blocking(report(vuln("PYSEC-1")))) == 1


def test_aliases_merge_into_one_finding_and_take_the_highest_severity():
    # Real pattern: PYSEC entry has no severity, its GHSA alias says HIGH.
    rep = report(
        vuln("PYSEC-2018-28", aliases=["CVE-2018-18074", "GHSA-x84v-xcm2-53pg"]),
        vuln("GHSA-x84v-xcm2-53pg", aliases=["CVE-2018-18074", "PYSEC-2018-28"], severity="HIGH"),
    )
    found = osv_gate.findings(rep)
    assert len(found) == 1
    assert found[0].severity == "HIGH"
    assert "GHSA-x84v-xcm2-53pg" in found[0].ids and "PYSEC-2018-28" in found[0].ids


def test_alias_merge_keeps_medium_when_one_side_is_unknown():
    rep = report(
        vuln("PYSEC-1", aliases=["GHSA-1"]),
        vuln("GHSA-1", aliases=["PYSEC-1"], severity="MODERATE"),
    )
    assert blocking(rep) == []


@pytest.mark.parametrize(
    "score,expected",
    [("9.8", "CRITICAL"), ("7.5", "HIGH"), ("5.0", "MEDIUM"), ("2.1", "LOW")],
)
def test_group_max_severity_score_is_used(score, expected):
    rep = report(vuln("PYSEC-1"), groups=[{"ids": ["PYSEC-1"], "max_severity": score}])
    assert osv_gate.findings(rep)[0].severity == expected


def test_fix_must_be_for_the_scanned_package():
    rep = report(vuln("GHSA-1", severity="HIGH", name="other"), name="demo")
    assert osv_gate.findings(rep)[0].fixed == ()


def test_package_names_are_compared_normalized():
    rep = report(vuln("GHSA-1", severity="HIGH", name="Typing_Extensions"), name="typing-extensions")
    assert len(blocking(rep)) == 1


def test_git_commit_fixes_do_not_count_as_a_release_fix():
    v = vuln("PYSEC-1", severity="HIGH", fixed=None)
    v["affected"][0]["ranges"].append({"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "abc123"}]})
    assert blocking(report(v)) == []


def test_main_exit_codes(tmp_path, capsys):
    clean = tmp_path / "clean.json"
    clean.write_text(json.dumps({"results": []}))
    assert osv_gate.main([str(clean)]) == 0

    medium = tmp_path / "medium.json"
    medium.write_text(json.dumps(report(vuln("GHSA-m", severity="MODERATE"))))
    assert osv_gate.main([str(medium)]) == 0
    assert "GHSA-m" in capsys.readouterr().out

    high = tmp_path / "high.json"
    high.write_text(json.dumps(report(vuln("GHSA-h", severity="HIGH"))))
    assert osv_gate.main([str(high)]) == 1
    assert "GHSA-h" in capsys.readouterr().out


@pytest.mark.parametrize("content", [None, "not json", "[]", '{"results": "x"}'])
def test_unreadable_report_fails_closed(tmp_path, content):
    path = tmp_path / "osv.json"
    if content is not None:
        path.write_text(content)
    assert osv_gate.main([str(path)]) == 2


def test_main_needs_exactly_one_argument():
    assert osv_gate.main([]) == 2

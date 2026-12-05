"""Plan 0C1: Semgrep findings threshold (DECISIONS D20). Block on ERROR; report the rest."""
import json

import pytest

from scripts import semgrep_gate


def finding(sev, rule="python.lang.security.audit.subprocess-shell-true", path="toolserver/x.py", line=3):
    return {"check_id": rule, "path": path, "start": {"line": line},
            "extra": {"severity": sev, "message": "msg"}}


def write(tmp_path, report):
    p = tmp_path / "semgrep.json"
    p.write_text(json.dumps(report))
    return str(p)


def test_clean_scan_passes(tmp_path):
    assert semgrep_gate.main([write(tmp_path, {"results": [], "errors": []})]) == 0


def test_error_severity_blocks(tmp_path, capsys):
    assert semgrep_gate.main([write(tmp_path, {"results": [finding("ERROR")], "errors": []})]) == 1
    assert "subprocess-shell-true" in capsys.readouterr().out


@pytest.mark.parametrize("sev", ["WARNING", "INFO"])
def test_lower_severities_are_reported_not_blocking(tmp_path, capsys, sev):
    assert semgrep_gate.main([write(tmp_path, {"results": [finding(sev)], "errors": []})]) == 0
    assert "REPORT" in capsys.readouterr().out


def test_unknown_severity_blocks(tmp_path):
    assert semgrep_gate.main([write(tmp_path, {"results": [finding("WEIRD")], "errors": []})]) == 1


def test_scan_errors_fail_closed(tmp_path):
    report = {"results": [], "errors": [{"level": "error", "message": "rule download failed"}]}
    assert semgrep_gate.main([write(tmp_path, report)]) == 2


def test_scan_warnings_do_not_fail(tmp_path):
    report = {"results": [], "errors": [{"level": "warn", "message": "skipped a file"}]}
    assert semgrep_gate.main([write(tmp_path, report)]) == 0


@pytest.mark.parametrize("content", [None, "not json", "[]", '{"errors": []}'])
def test_unreadable_report_fails_closed(tmp_path, content):
    p = tmp_path / "semgrep.json"
    if content is not None:
        p.write_text(content)
    assert semgrep_gate.main([str(p)]) == 2

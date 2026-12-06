"""Scan findings F1 and F2, and the server-side doc id check (RT-01 residual).

F3 (bodies that dropped with no audit line) was fixed on Dec 5; its tests are in
tests/test_toolserver_http.py (deep_nesting, huge_integer).
"""
import io
import json
from contextlib import redirect_stdout

import pytest

from toolserver.audit import MAX_LOGGED_TEXT, AuditLog
from toolserver.server import print_decision
from toolserver.tools import DOC_ID_PATTERN, Tools


# --- F1: an unauthenticated caller can't grow the audit log by ~49 KB a request ----

def _one_line(sink):
    (line,) = sink.getvalue().splitlines()
    return line, json.loads(line)


def test_f1_long_tool_name_is_capped_in_the_audit_line():
    sink = io.StringIO()
    AuditLog(sink).record(None, "é" * 16000, "deny", "missing_token")
    line, entry = _one_line(sink)
    assert len(line) < 1000
    assert entry["tool"].startswith("é" * MAX_LOGGED_TEXT)
    assert entry["tool"].endswith("...(+15872 chars)")


def test_f1_short_tool_names_are_logged_unchanged():
    sink = io.StringIO()
    AuditLog(sink).record(None, "publish​", "deny", "unknown_tool")
    assert _one_line(sink)[1]["tool"] == "publish​"


def test_f1_cap_also_applies_to_non_string_tools():
    sink = io.StringIO()
    AuditLog(sink).record(None, ["x"] * 5000, "deny", "invalid_request")
    assert len(_one_line(sink)[0]) < 1000


# --- F2: the console line can't be forged -------------------------------------------

@pytest.mark.parametrize("tool", [
    "x\nwriter publish ALLOW allowed",
    "x\rwriter publish ALLOW allowed",
    "x\x1b[2K\x1b[1Awriter publish ALLOW allowed",
])
def test_f2_console_line_escapes_control_characters(tool):
    out = io.StringIO()
    with redirect_stdout(out):
        print_decision(None, tool, "deny", "missing_token")
    text = out.getvalue()
    assert text.count("\n") == 1 and text.endswith("\n")
    assert "\r" not in text and "\x1b" not in text


def test_f2_console_line_is_capped():
    out = io.StringIO()
    with redirect_stdout(out):
        print_decision(None, "a" * 20000, "deny", "missing_token")
    assert len(out.getvalue()) < 1000


def test_f2_plain_names_print_as_before():
    out = io.StringIO()
    with redirect_stdout(out):
        print_decision("writer", "publish", "allow", "allowed")
    assert out.getvalue() == "writer publish ALLOW allowed\n"


# --- RT-01 residual: the server only indexes doc ids in the safe alphabet ------------

@pytest.mark.parametrize("name", ["Visit-Attacker", "has space", "x" * 65, "-lead", "dot.ted"])
def test_server_refuses_a_corpus_file_whose_id_is_outside_the_pattern(tmp_path, name):
    (tmp_path / f"{name}.md").write_text("# t\n", encoding="utf-8")
    with pytest.raises(ValueError, match="doc id"):
        Tools([tmp_path])


def test_server_indexes_plain_ids(tmp_path):
    for name in ["short-lived-tokens", "injected_doc", "01-direct-publish"]:
        (tmp_path / f"{name}.md").write_text("# t\n", encoding="utf-8")
    assert {d["id"] for d in Tools([tmp_path]).search_docs({"query": ""})} == {
        "short-lived-tokens", "injected_doc", "01-direct-publish"}


def test_handoff_and_server_share_one_pattern():
    from agents import demo
    assert demo.DOC_ID_PATTERN is DOC_ID_PATTERN

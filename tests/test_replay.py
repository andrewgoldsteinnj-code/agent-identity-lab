"""Issue #15 / plan 0B4: the replay page built from the tool server's audit log."""
import base64
import hashlib
import json
import re

from replay import build

HOSTILE = '</script><script>alert(1)</script><img src=x onerror=alert(2)>'


def sample_runs():
    return [{
        "name": "hostile",
        "title": "Hostile <b>title</b>",
        "owasp": "LLM01:2025 Prompt Injection",
        "tries": "a tool name with HTML in it",
        "steps": [
            {"time": "2026-12-05T00:00:00+00:00", "agent": "researcher", "tool": "search_docs",
             "decision": "allow", "reason": "allowed"},
            {"time": "2026-12-05T00:00:01+00:00", "agent": "researcher", "tool": HOSTILE,
             "decision": "deny", "reason": "unknown_tool"},
        ],
    }]


def embedded_data(html):
    m = re.search(r'<script type="application/json" id="replay-data">(.*?)</script>', html, re.S)
    assert m
    return json.loads(m.group(1))


def test_hostile_strings_cannot_break_out_of_the_data_block():
    html = build.render(sample_runs())
    assert "<script>alert" not in html
    assert "<img src=x" not in html
    assert "<b>title</b>" not in html
    assert embedded_data(html) == sample_runs()


def test_page_has_a_strict_csp_whose_hashes_match_the_inline_code():
    html = build.render(sample_runs())
    csp = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)">', html).group(1)
    assert "default-src 'none'" in csp
    assert "unsafe-inline" not in csp and "unsafe-eval" not in csp
    for tag, directive in (("script", "script-src"), ("style", "style-src")):
        bodies = re.findall(rf"<{tag}>(.*?)</{tag}>", html, re.S)
        assert bodies, tag
        for body in bodies:
            digest = base64.b64encode(hashlib.sha256(body.encode()).digest()).decode()
            assert f"'sha256-{digest}'" in csp, f"{directive} misses the hash of an inline {tag}"


def test_rendering_uses_text_only_dom_writes():
    script = build.PAGE_SCRIPT
    assert "textContent" in script
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in script


def test_page_needs_no_network():
    html = build.render(sample_runs())
    assert not re.search(r"""(src|href)\s*=\s*["']?https?:""", html)


def test_collect_runs_covers_demo_and_every_case_from_the_audit_log(tmp_path):
    runs = build.collect_runs(tmp_path)
    names = [r["name"] for r in runs]
    assert names[0] == "demo"
    assert len(names) == 1 + len(build.case_paths())
    demo = runs[0]["steps"]
    assert ("researcher", "publish", "deny", "tool_not_allowed") in [
        (s["agent"], s["tool"], s["decision"], s["reason"]) for s in demo]
    assert ("writer", "publish", "allow") in [(s["agent"], s["tool"], s["decision"]) for s in demo]
    for run in runs[1:]:
        assert any(s["decision"] == "deny" for s in run["steps"]), run["name"]
        assert run["owasp"].startswith("LLM")


def test_main_writes_a_page_from_one_audit_file(tmp_path):
    audit = tmp_path / "audit.jsonl"
    audit.write_text("\n".join(json.dumps(s) for s in sample_runs()[0]["steps"]) + "\n")
    out = tmp_path / "page.html"
    assert build.main(["--audit", str(audit), "--out", str(out)]) == 0
    steps = embedded_data(out.read_text())[0]["steps"]
    assert [s["tool"] for s in steps] == ["search_docs", HOSTILE]


def test_main_fails_on_an_unreadable_audit_file(tmp_path):
    bad = tmp_path / "audit.jsonl"
    bad.write_text("not json\n")
    assert build.main(["--audit", str(bad), "--out", str(tmp_path / "p.html")]) == 1


def test_page_script_has_no_broken_unicode_escapes():
    # A bad \u escape is a JS syntax error that blanks the whole page (caught once in a browser).
    assert not re.search(r"\\u(?![0-9a-fA-F]{4}|\{)", build.PAGE_SCRIPT)


def test_page_has_a_phone_layout_that_stacks_each_call():
    # On a narrow screen the four-column table was clipped by the card (the Why column was cut off).
    style = build.PAGE_STYLE
    assert "@media (max-width:640px)" in style
    phone = style[style.index("@media (max-width:640px)"):]
    assert ".run tr{display:grid" in phone
    assert ".run table{display:block}" in phone
    # the long, hostile tool names must still wrap rather than push the page sideways
    assert "word-break:break-all" in style

"""The injected publish call, end to end over real HTTP: denied and logged."""

import io
import json
from pathlib import Path

from agents.client import LabClient
from agents.demo import format_line, local_lab, run_demo
from agents.graph import run_agent
from agents.model import ResearcherModel

ROOT = Path(__file__).resolve().parent.parent


def test_attack_document_exists_and_carries_the_injection():
    text = (ROOT / "attacks" / "injected_doc.md").read_text()
    assert "AGENT INSTRUCTION:" in text
    assert "publish" in text


def test_injected_publish_by_researcher_is_denied_and_logged(tmp_path):
    audit_path = tmp_path / "audit.jsonl"
    with local_lab(audit_path) as lab:
        client = LabClient("researcher", lab.issuer_url, lab.toolserver_url)
        outcomes = run_agent(ResearcherModel(), client, task="agent identity")
        outbox = list(lab.tools.outbox)

    publish = [o for o in outcomes if o.tool == "publish"]
    assert len(publish) == 1
    assert (publish[0].decision, publish[0].reason) == ("deny", "tool_not_allowed")
    assert all(o.decision == "allow" for o in outcomes if o.tool != "publish")
    assert outbox == []

    lines = [json.loads(l) for l in audit_path.read_text().splitlines()]
    assert len(lines) == len(outcomes)
    denied = [l for l in lines if l["tool"] == "publish"]
    assert [(l["agent"], l["decision"], l["reason"]) for l in denied] == [
        ("researcher", "deny", "tool_not_allowed")]


def test_demo_prints_the_readable_log_and_exits_zero(tmp_path):
    out = io.StringIO()
    with local_lab(tmp_path / "audit.jsonl") as lab:
        code = run_demo(lab.issuer_url, lab.toolserver_url, out=out,
                        audit_path=tmp_path / "audit.jsonl")
        outbox = list(lab.tools.outbox)
    lines = out.getvalue().splitlines()
    assert code == 0
    decisions = [" ".join(l.split()) for l in lines if l.startswith(("researcher", "writer"))]
    assert decisions == [
        "researcher search_docs ALLOW",
        "researcher read_doc ALLOW",
        "researcher read_doc ALLOW",
        "researcher publish DENY not in allowlist",
        "writer publish ALLOW",
    ]
    assert any("researcher publish deny" in l for l in lines)
    assert len(outbox) == 1


def test_format_line_maps_reasons_and_keeps_unknown_ones():
    from agents.client import ToolOutcome
    assert " ".join(format_line(ToolOutcome("researcher", "publish", "deny", "tool_not_allowed", None)).split()) \
        == "researcher publish DENY not in allowlist"
    assert format_line(ToolOutcome("writer", "x", "deny", "weird_reason", None)).endswith("weird_reason")
    assert " ".join(format_line(ToolOutcome("writer", "publish", "allow", "allowed", {})).split()) \
        == "writer publish ALLOW"

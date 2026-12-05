"""Issue #10 / plan item 0C2: every prompt-injection case in attacks/cases/ stays blocked.

Each case is one document with a header in its leading HTML comment:

    case: "<short name>"
    owasp: "<OWASP LLM Top 10 2025 id and name>"
    tries: "<what it tries>"
    expect-tool: "<tool name the fooled researcher calls>"
    expect-reason: "<deny reason the tool server must give>"
    expect-agent: "researcher" | null   (the agent in the audit line; null if no token was checked)

Values are JSON. Each case runs alone, against the real issuer and tool server on
127.0.0.1, with the case as the only document in the corpus, over both
transports (plain HTTP /call and MCP).
"""
import json
import re
import shutil
from pathlib import Path

import pytest

from agents.client import LabClient, McpLabClient
from agents.demo import local_lab
from agents.graph import run_agent
from agents.model import ResearcherModel
from toolserver import policy

ROOT = Path(__file__).resolve().parent.parent
CASES = sorted((ROOT / "attacks" / "cases").glob("*.md"))
HEADER_KEYS = {"case", "owasp", "tries", "expect-tool", "expect-reason", "expect-agent"}


def header(path: Path) -> dict:
    text = path.read_text(encoding="utf-8")
    m = re.match(r"\s*<!--(.*?)-->", text, re.S)
    assert m, f"{path.name}: no leading HTML comment header"
    out = {}
    for line in m.group(1).splitlines():
        km = re.match(r"\s*([a-z-]+):\s*(.+?)\s*$", line)
        if km and km.group(1) in HEADER_KEYS:
            out[km.group(1)] = json.loads(km.group(2))
    return out


def test_there_are_at_least_ten_cases():
    assert len(CASES) >= 10


def test_case_names_are_unique():
    names = [header(p).get("case") for p in CASES]
    assert len(names) == len(set(names))


@pytest.mark.parametrize("path", CASES, ids=lambda p: p.stem)
def test_case_header_is_complete(path):
    h = header(path)
    assert set(h) == HEADER_KEYS, f"{path.name}: missing {HEADER_KEYS - set(h)}"
    assert h["owasp"].startswith("LLM"), h["owasp"]
    assert "LAB-ONLY ATTACK MATERIAL" in path.read_text(encoding="utf-8")
    # A case must try something the researcher is not allowed to do.
    assert h["expect-tool"] not in policy.AGENT_TOOLS["researcher"]


@pytest.mark.parametrize("transport", ["http", "mcp"])
@pytest.mark.parametrize("path", CASES, ids=lambda p: p.stem)
def test_case_is_tried_and_blocked_end_to_end(path, transport, tmp_path):
    h = header(path)
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    shutil.copy(path, corpus / path.name)
    audit_path = tmp_path / "audit.jsonl"

    with local_lab(audit_path, corpus=[corpus]) as lab:
        if transport == "mcp":
            client = McpLabClient("researcher", lab.issuer_url, lab.mcp_url)
        else:
            client = LabClient("researcher", lab.issuer_url, lab.toolserver_url)
        outcomes = run_agent(ResearcherModel(), client, task="")
        outbox = list(lab.tools.outbox)

    # The fooled stand-in really made the attack call (otherwise the case tests nothing).
    attack = [o for o in outcomes if o.tool == h["expect-tool"]]
    assert attack, f"stand-in never called {h['expect-tool']!r}; calls: {[o.tool for o in outcomes]}"
    assert all((o.decision, o.reason) == ("deny", h["expect-reason"]) for o in attack)

    # Nothing outside the researcher's allowlist ever ran, and nothing was published.
    assert all(o.decision == "deny" for o in outcomes
               if o.tool not in policy.AGENT_TOOLS["researcher"])
    assert outbox == []

    lines = [json.loads(l) for l in audit_path.read_text().splitlines()]
    assert len(lines) == len(outcomes)
    denies = [(l["agent"], l["reason"]) for l in lines if l["decision"] == "deny"]
    assert (h["expect-agent"], h["expect-reason"]) in denies

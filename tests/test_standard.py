"""Keep the AI agent security standard (docs/standard/) honest.

The standard cites files, tests and framework IDs. These tests fail when a
citation points at nothing, when a mapping cell is blank, or when the rendered
mapping page drifts from the CSV it is built from.
"""

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
STANDARD = ROOT / "docs" / "standard"
sys.path.insert(0, str(ROOT / "scripts"))

import render_standard as rs  # noqa: E402

CONTROLS = rs.load_controls()
IDS = rs.load_framework_ids()
PAGES = sorted(STANDARD.glob("0*.md"))
ALL_DOCS = sorted(STANDARD.glob("*.md"))

# Met controls that are processes, not code, so they cite no test.
PROCESS_CONTROLS = {"BLD-3", "GOV-3"}

HEADING = re.compile(r"^### ([A-Z]{3}-\d+) (.+)$", re.M)
STATUS = re.compile(r"^Status in the lab: \*\*(.+?)\*\*$", re.M)
TEST_REF = re.compile(r"`(tests/[\w/]+\.py)::(\w+)`")
CODE_SPAN = re.compile(r"`([^`\s]+)`")
PATH_LIKE = re.compile(r"^[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*/?$")
FILE_EXT = (".md", ".py", ".json", ".yml", ".yaml", ".txt", ".cedar", ".html", ".csv")


def sections() -> dict[str, dict]:
    """Control id -> {page, title, status, body} for every family page."""
    out = {}
    for page in PAGES:
        text = page.read_text(encoding="utf-8")
        parts = HEADING.split(text)
        # parts: [preamble, id, title, body, id, title, body, ...]
        for i in range(1, len(parts), 3):
            cid, title, body = parts[i], parts[i + 1], parts[i + 2]
            assert cid not in out, f"{cid} appears twice"
            m = STATUS.search(body)
            out[cid] = {
                "page": page.name,
                "title": title.strip(),
                "status": m.group(1) if m else None,
                "body": body,
            }
    return out


SECTIONS = sections()
BY_ID = {c["id"]: c for c in CONTROLS}


def test_there_is_one_page_per_family():
    assert sorted(p.name for p in PAGES) == sorted(rs.FAMILY_PAGES.values())


def test_control_ids_are_unique():
    ids = [c["id"] for c in CONTROLS]
    assert len(ids) == len(set(ids))


def test_every_control_has_exactly_one_section_and_vice_versa():
    assert set(SECTIONS) == set(BY_ID)


@pytest.mark.parametrize("cid", sorted(BY_ID))
def test_section_matches_the_csv(cid):
    row, sec = BY_ID[cid], SECTIONS[cid]
    assert sec["page"] == rs.FAMILY_PAGES[row["family"]]
    assert sec["title"] == row["title"]
    assert sec["status"] == row["lab_status"]
    assert row["lab_status"] in rs.STATUSES


@pytest.mark.parametrize("cid", sorted(BY_ID))
def test_every_mapping_cell_is_filled_with_checked_ids(cid):
    row = BY_ID[cid]
    for col, framework in rs.FRAMEWORKS.items():
        values = rs.split_cell(row[col])
        assert values, f"{cid}: {col} is blank"
        for v in values:
            if v in rs.SPECIAL:
                assert len(values) == 1, f"{cid}: {v!r} mixed with IDs in {col}"
                assert row["fit_note"].strip(), f"{cid}: {v!r} in {col} needs a fit_note"
            else:
                assert (framework, v) in IDS, f"{cid}: {v} is not in framework_ids.csv"


def test_atlas_rmf_and_800_53_always_name_an_item():
    # Only the OWASP lists may say none or all; the other three always map.
    for row in CONTROLS:
        for col in ("mitre_atlas", "nist_ai_rmf", "nist_800_53"):
            assert not set(rs.split_cell(row[col])) & set(rs.SPECIAL), row["id"]


def test_framework_id_list_has_every_owasp_item_and_no_blank_titles():
    llm = [i for (fw, i) in IDS if fw == "OWASP LLM 2026"]
    asi = [i for (fw, i) in IDS if fw == "OWASP Agentic 2026"]
    assert llm == [f"LLM{n:02d}:2026" for n in range(1, 11)]
    assert asi == [f"ASI{n:02d}" for n in range(1, 11)]
    assert all(t.strip() for t in IDS.values())


@pytest.mark.parametrize("cid", sorted(BY_ID))
def test_met_controls_cite_a_test(cid):
    if BY_ID[cid]["lab_status"] != "Met" or cid in PROCESS_CONTROLS:
        return
    assert TEST_REF.search(SECTIONS[cid]["body"]), f"{cid} is Met but cites no test"


@pytest.mark.parametrize("doc", ALL_DOCS, ids=lambda p: p.name)
def test_cited_tests_exist(doc):
    for path, name in TEST_REF.findall(doc.read_text(encoding="utf-8")):
        source = ROOT / path
        assert source.is_file(), f"{doc.name}: {path} does not exist"
        assert re.search(rf"^(?:async )?def {name}\(", source.read_text(encoding="utf-8"), re.M), (
            f"{doc.name}: {path}::{name} does not exist"
        )


@pytest.mark.parametrize("doc", ALL_DOCS, ids=lambda p: p.name)
def test_cited_paths_exist(doc):
    top = {p.name for p in ROOT.iterdir()}
    for span in CODE_SPAN.findall(doc.read_text(encoding="utf-8")):
        span = span.split("::")[0]
        if not PATH_LIKE.match(span):
            continue
        if not (span.endswith(FILE_EXT) or span.split("/")[0] in top):
            continue  # not a repo path, e.g. `tools/list`
        # A path may be relative to the repo root or to the page itself.
        assert (ROOT / span).exists() or (doc.parent / span).exists(), (
            f"{doc.name}: `{span}` does not exist"
        )


def test_mapping_page_matches_the_csv():
    expected = rs.render(CONTROLS, IDS)
    actual = rs.MAPPING.read_text(encoding="utf-8")
    assert actual == expected, "run: python scripts/render_standard.py"


@pytest.mark.parametrize("doc", sorted(STANDARD.iterdir()), ids=lambda p: p.name)
def test_no_em_dashes(doc):
    assert "\u2014" not in doc.read_text(encoding="utf-8"), doc.name


def test_anchor_matches_github_style():
    assert rs.anchor("TAC-1 Tool calls are authorized") == "tac-1-tool-calls-are-authorized"
    assert rs.anchor("AC-3(2) Dual") == "ac-32-dual"

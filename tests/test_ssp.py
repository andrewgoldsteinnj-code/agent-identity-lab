"""Keep the SSP practice package (docs/ssp/) true to the standard and the code.

The package restates the standard's 800-53 mapping as control narratives and
tracks every weakness in a POA&M. These tests fail when the two drift apart,
when a citation points at nothing, or when the ports table stops matching the
Kubernetes manifests.
"""

import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
SSP = ROOT / "docs" / "ssp"
sys.path.insert(0, str(ROOT / "scripts"))

import render_ssp as rssp  # noqa: E402
import render_standard as rs  # noqa: E402

CONTROLS = rs.load_controls()
IDS = rs.load_framework_ids()
STD = {c["id"]: c for c in CONTROLS}
NARRATIVES = rssp.load_narratives()
POAM = rssp.load_poam()
POAM_BY_ID = {r["id"]: r for r in POAM}
DOCS = sorted(SSP.rglob("*.md"))

MET_OR_NA = {"Met", "Not applicable"}
TEST_REF = re.compile(r"`(tests/[\w/]+\.py)::(\w+)`")
CODE_SPAN = re.compile(r"`([^`\s]+)`")
PATH_LIKE = re.compile(r"^[A-Za-z0-9_.\-]+(?:/[A-Za-z0-9_.\-]+)*/?$")
FILE_EXT = (".md", ".py", ".json", ".yml", ".yaml", ".txt", ".cedar", ".html", ".csv")


def mapped_800_53() -> dict[str, list[str]]:
    """800-53 id -> standard control ids that map to it, in CSV order."""
    out: dict[str, list[str]] = {}
    for row in CONTROLS:
        for cid in rs.split_cell(row["nist_800_53"]):
            out.setdefault(cid, []).append(row["id"])
    return out


MAPPED = mapped_800_53()


def test_every_mapped_800_53_control_has_one_narrative():
    assert set(NARRATIVES) == set(MAPPED)


def test_narrative_pages_are_the_family_pages():
    pages = {p.name for p in (SSP / "controls").glob("*.md")} - {"README.md"}
    assert pages == set(rssp.FAMILIES)
    for cid, n in NARRATIVES.items():
        assert n["page"] == cid.split("-")[0].lower() + ".md", cid


@pytest.mark.parametrize("cid", sorted(MAPPED))
def test_narrative_header_matches_the_standard(cid):
    n = NARRATIVES[cid]
    assert n["title"] == IDS[("NIST SP 800-53", cid)]
    assert n["status"] in rssp.STATUSES, f"{cid}: status {n['status']!r}"
    assert n["origination"] and n["origination"].split(" (")[0] in rssp.ORIGINATIONS, cid
    if n["origination"] != "System specific":
        assert "(" in n["origination"], f"{cid}: say what is inherited"
    assert sorted(n["standard"]) == sorted(MAPPED[cid]), f"{cid}: standard controls differ from the mapping"


@pytest.mark.parametrize("cid", sorted(MAPPED))
def test_narrative_status_follows_the_standard(cid):
    n = NARRATIVES[cid]
    std_statuses = {STD[s]["lab_status"] for s in n["standard"]}
    if n["status"] == "Implemented":
        assert std_statuses <= MET_OR_NA, f"{cid}: Implemented but the standard has {std_statuses}"
    if n["status"] == "Not applicable":
        assert std_statuses == {"Not applicable"}, cid
    if n["status"] in ("Partially implemented", "Planned"):
        assert n["poam"], f"{cid}: {n['status']} needs a POA&M row"
    if not std_statuses <= MET_OR_NA:
        assert n["status"] in ("Partially implemented", "Planned"), cid
    if n["status"] != "Implemented" and std_statuses <= MET_OR_NA and n["status"] != "Not applicable":
        # Rated below the standard on purpose: the narrative must say why.
        assert "Status is set below" in n["body"] or std_statuses == {"Not applicable"}, cid


@pytest.mark.parametrize("cid", sorted(MAPPED))
def test_narrative_has_implementation_and_evidence(cid):
    body = NARRATIVES[cid]["body"]
    assert "**Implementation.**" in body, cid
    assert "**Evidence.**" in body, cid
    if NARRATIVES[cid]["status"] == "Implemented":
        assert TEST_REF.search(body), f"{cid} is Implemented but cites no test"


def test_poam_ids_are_unique_and_in_order():
    ids = [r["id"] for r in POAM]
    assert ids == [f"P-{n:02d}" for n in range(1, len(ids) + 1)]


@pytest.mark.parametrize("row", POAM, ids=lambda r: r["id"])
def test_poam_row_is_complete_and_uses_checked_ids(row):
    for field in ("weakness", "description", "source", "identified", "milestone", "mitigation"):
        assert row[field].strip(), f"{row['id']}: {field} is blank"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["identified"]), row["id"]
    assert row["risk"] in rssp.RISKS, row["id"]
    assert row["status"] in rssp.POAM_STATUSES, row["id"]
    if row["status"] == "Risk accepted":
        assert row["deviation"].strip(), f"{row['id']}: say why the risk is accepted"
    for cid in rs.split_cell(row["controls_800_53"]):
        assert ("NIST SP 800-53", cid) in IDS, f"{row['id']}: {cid} is not a checked id"
    for sid in rs.split_cell(row["standard_controls"]):
        assert sid in STD, f"{row['id']}: {sid} is not a standard control"


def test_narratives_and_poam_rows_point_at_each_other():
    for cid, n in NARRATIVES.items():
        for pid in n["poam"]:
            assert pid in POAM_BY_ID, f"{cid} cites {pid}, which does not exist"
            assert cid in rs.split_cell(POAM_BY_ID[pid]["controls_800_53"]), f"{pid} does not list {cid}"
    for row in POAM:
        for cid in rs.split_cell(row["controls_800_53"]):
            assert row["id"] in NARRATIVES[cid]["poam"], f"{cid} does not cite {row['id']}"


def test_every_partial_or_gap_standard_control_has_a_poam_row():
    covered = {s for r in POAM for s in rs.split_cell(r["standard_controls"])}
    weak = {c["id"] for c in CONTROLS if c["lab_status"] in ("Partial", "Gap")}
    assert weak <= covered, f"no POA&M row for {sorted(weak - covered)}"


def test_red_team_findings_open_or_accepted_have_a_poam_row():
    report = (ROOT / "reports" / "red-team-report.md").read_text(encoding="utf-8")
    findings = set(re.findall(r"^\| (RT-\d+) \|.*\| (?:Accepted risk|Open|Fixed, with a residual) \|$", report, re.M))
    assert findings, "summary table not found in the red team report"
    sources = " ".join(r["source"] for r in POAM)
    for rt in findings:
        assert rt in sources, f"{rt} has no POA&M row"


def test_security_md_known_issues_are_in_the_poam():
    assert any("SECURITY.md" in r["source"] and r["status"] == "Risk accepted" for r in POAM)


def _container_ports() -> set[tuple[str, int]]:
    out = set()
    for path in sorted((ROOT / "deploy" / "kubernetes").glob("*.yaml")):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if not doc or doc.get("kind") not in ("Deployment", "Job"):
                continue
            for c in doc["spec"]["template"]["spec"]["containers"]:
                for p in c.get("ports", []):
                    out.add((doc["metadata"]["name"], p["containerPort"]))
    return out


def _ports_table() -> set[tuple[str, int]]:
    text = (SSP / "system.md").read_text(encoding="utf-8")
    section = text.split("## Ports, protocols and services", 1)[1].split("\n## ", 1)[0]
    return {(m.group(1), int(m.group(2))) for m in re.finditer(r"^\| ([\w-]+) \| (\d+) \|", section, re.M)}


def test_every_deployed_port_is_in_the_ports_table():
    ports = _container_ports()
    assert ports, "no container ports found in deploy/kubernetes/"
    assert ports <= _ports_table(), f"missing from the ports table: {sorted(ports - _ports_table())}"


def test_ports_table_lists_no_lab_port_that_is_not_deployed():
    lab = {(name, port) for name, port in _ports_table() if name != "kube-dns"}
    assert lab <= _container_ports()


def test_generated_pages_match_their_sources():
    assert (SSP / "poam.md").read_text(encoding="utf-8") == rssp.render_poam(POAM), "run: python scripts/render_ssp.py"
    index = (SSP / "controls" / "README.md").read_text(encoding="utf-8")
    assert index == rssp.render_index(NARRATIVES), "run: python scripts/render_ssp.py"


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: str(p.relative_to(SSP)))
def test_cited_tests_exist(doc):
    for path, name in TEST_REF.findall(doc.read_text(encoding="utf-8")):
        source = ROOT / path
        assert source.is_file(), f"{doc.name}: {path} does not exist"
        assert re.search(rf"^(?:async )?def {name}\(", source.read_text(encoding="utf-8"), re.M), (
            f"{doc.name}: {path}::{name} does not exist"
        )


@pytest.mark.parametrize("doc", DOCS + [SSP / "poam.csv"], ids=lambda p: str(p.relative_to(SSP)))
def test_cited_paths_exist(doc):
    top = {p.name for p in ROOT.iterdir()}
    for span in CODE_SPAN.findall(doc.read_text(encoding="utf-8")):
        span = span.split("::")[0]
        if not PATH_LIKE.match(span):
            continue
        if not (span.endswith(FILE_EXT) or span.split("/")[0] in top):
            continue  # not a repo path, e.g. `tools/list`
        assert (ROOT / span).exists() or (doc.parent / span).exists(), f"{doc.name}: `{span}` does not exist"


@pytest.mark.parametrize("doc", DOCS + [SSP / "poam.csv"], ids=lambda p: str(p.relative_to(SSP)))
def test_no_em_dashes_and_labelled_as_practice(doc):
    text = doc.read_text(encoding="utf-8")
    assert "—" not in text, f"{doc.name} has an em dash"
    if doc.suffix == ".md":
        assert "not an ATO" in text, f"{doc.name} must say it is a practice package, not an ATO"

"""CI blocking threshold for OSV-Scanner results (DECISIONS D14).

Usage: python scripts/osv_gate.py osv.json

Reads OSV-Scanner's JSON output and decides:
- block (exit 1): a high or critical finding that has a fixed release, or a
  finding with no known severity that has a fixed release (fail closed);
- report only (exit 0): medium and low findings, and anything with no fix yet.
  These go on the known-issues list in SECURITY.md.
- exit 2: the report is missing or not in the expected shape (fail closed).

Entries that are aliases of each other (a PYSEC id and its GHSA id) count as one
finding and take the highest severity any of them carries. Stdlib only.
"""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass

RANK = {"UNKNOWN": -1, "LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
BLOCKING = {"HIGH", "CRITICAL", "UNKNOWN"}
RELEASE_RANGES = {"ECOSYSTEM", "SEMVER"}


@dataclass(frozen=True)
class Finding:
    package: str
    version: str
    ids: tuple[str, ...]
    severity: str
    fixed: tuple[str, ...]

    @property
    def blocks(self) -> bool:
        return bool(self.fixed) and self.severity in BLOCKING


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name)).lower()


def _label(value) -> str:
    text = str(value or "").strip().upper()
    if text == "MODERATE":
        return "MEDIUM"
    return text if text in RANK else "UNKNOWN"


def _from_score(value) -> str:
    try:
        score = float(value)
    except (TypeError, ValueError):
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def _higher(a: str, b: str) -> str:
    return a if RANK[a] >= RANK[b] else b


def _fixes(vuln: dict, package: str) -> set[str]:
    out = set()
    for affected in vuln.get("affected") or []:
        if _norm((affected.get("package") or {}).get("name", "")) != _norm(package):
            continue
        for rng in affected.get("ranges") or []:
            if rng.get("type") not in RELEASE_RANGES:
                continue
            for event in rng.get("events") or []:
                if "fixed" in event:
                    out.add(str(event["fixed"]))
    return out


def _package_findings(entry: dict) -> list[Finding]:
    pkg = entry.get("package") or {}
    name, version = str(pkg.get("name", "?")), str(pkg.get("version", "?"))
    vulns = entry.get("vulnerabilities") or []

    # Union-find over ids and aliases, so alias entries become one finding.
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        parent[find(a)] = find(b)

    for v in vulns:
        vid = str(v.get("id", "?"))
        find(vid)
        for alias in v.get("aliases") or []:
            union(vid, str(alias))

    severity: dict[str, str] = {}
    fixed: dict[str, set[str]] = {}
    ids: dict[str, set[str]] = {}
    for v in vulns:
        vid = str(v.get("id", "?"))
        root = find(vid)
        ids.setdefault(root, set()).add(vid)
        sev = _label((v.get("database_specific") or {}).get("severity"))
        severity[root] = _higher(severity.get(root, "UNKNOWN"), sev)
        fixed.setdefault(root, set()).update(_fixes(v, name))

    for group in entry.get("groups") or []:
        members = [str(i) for i in group.get("ids") or [] if str(i) in parent]
        if members:
            root = find(members[0])
            severity[root] = _higher(severity.get(root, "UNKNOWN"), _from_score(group.get("max_severity")))

    return [
        Finding(name, version, tuple(sorted(ids[r])), severity.get(r, "UNKNOWN"), tuple(sorted(fixed[r])))
        for r in sorted(ids)
    ]


def findings(report: dict) -> list[Finding]:
    """Every finding in an OSV-Scanner JSON report."""
    out: list[Finding] = []
    for result in report.get("results") or []:
        for entry in result.get("packages") or []:
            out.extend(_package_findings(entry))
    return out


def split(found: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """(blocking, report_only)."""
    return [f for f in found if f.blocks], [f for f in found if not f.blocks]


def _line(f: Finding) -> str:
    fix = ", ".join(f.fixed) if f.fixed else "no fix yet"
    return f"{f.package} {f.version}: {' / '.join(f.ids)} [{f.severity}] fixed in: {fix}"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: osv_gate.py OSV_JSON", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as fh:
            report = json.load(fh)
        if not isinstance(report, dict) or not isinstance(report.get("results", []), list):
            raise ValueError("unexpected report shape")
        found = findings(report)
    except Exception as exc:  # fail closed on anything unexpected
        print(f"FAIL: could not read OSV report: {exc}", file=sys.stderr)
        return 2

    block, report_only = split(found)
    for f in block:
        print("BLOCK  " + _line(f))
    for f in report_only:
        print("REPORT " + _line(f))
    if block:
        print(f"{len(block)} blocking finding(s): high, critical or unknown severity with a fix. Upgrade, then rerun.")
        return 1
    if report_only:
        print(f"{len(report_only)} non-blocking finding(s). Add them to the known issues in SECURITY.md.")
    else:
        print("No known vulnerabilities in the scanned lockfile.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

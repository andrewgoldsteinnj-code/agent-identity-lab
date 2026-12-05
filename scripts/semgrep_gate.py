"""CI threshold for Semgrep findings (DECISIONS D20).

Usage: python scripts/semgrep_gate.py semgrep.json

- block (exit 1): any finding with severity ERROR, or a severity it doesn't know;
- report only (exit 0): WARNING and INFO findings. Real ones go on SECURITY.md's
  known-issues list; false positives get a `# nosemgrep: <rule>` with a reason;
- exit 2: the report is missing or malformed, or the scan itself hit an error
  (for example the rules failed to download). Fail closed. Stdlib only.
"""
from __future__ import annotations

import json
import sys

REPORT_ONLY = {"WARNING", "INFO"}


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        print("usage: semgrep_gate.py SEMGREP_JSON", file=sys.stderr)
        return 2
    try:
        with open(argv[0], encoding="utf-8") as fh:
            report = json.load(fh)
        if not isinstance(report, dict) or not isinstance(report.get("results"), list):
            raise ValueError("unexpected report shape")
        results = report["results"]
        errors = report.get("errors") or []
    except Exception as exc:
        print(f"FAIL: could not read Semgrep report: {exc}", file=sys.stderr)
        return 2

    scan_errors = [e for e in errors if not isinstance(e, dict) or e.get("level") == "error"]
    for e in scan_errors:
        print(f"SCAN ERROR: {e.get('message') if isinstance(e, dict) else e}")
    if scan_errors:
        return 2

    blocking = 0
    for r in results:
        sev = str((r.get("extra") or {}).get("severity", "")).upper()
        where = f"{r.get('path')}:{(r.get('start') or {}).get('line')}"
        rule = str(r.get("check_id", "?")).rsplit(".", 1)[-1]
        if sev in REPORT_ONLY:
            print(f"REPORT {sev} {rule} {where}")
        else:
            blocking += 1
            print(f"BLOCK  {sev or 'UNKNOWN'} {rule} {where}")
    if blocking:
        print(f"{blocking} blocking Semgrep finding(s). Fix them, or mark a false positive with a reasoned nosemgrep.")
        return 1
    print("No blocking Semgrep findings." if not results else f"{len(results)} non-blocking finding(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

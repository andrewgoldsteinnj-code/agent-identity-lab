"""Run the real lab (simulated OIDC, scripted stand-in model) and write what happened to session.json.

    python demo/build/capture.py        (from the repo root, with requirements.txt installed and pytest for the test count)

The recorder replays this file as a terminal. The demo output, the audit lines of the demo and of each of the
13 attack cases, and the test count all come from the running code. Everything runs on 127.0.0.1 in this process.
"""
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from replay.build import collect_runs  # noqa: E402


def main() -> None:
    out = {}
    p = subprocess.run([sys.executable, "-m", "agents.demo", "--local"], cwd=ROOT, capture_output=True, text=True, timeout=120, check=True)
    out["demo_output"] = p.stdout.rstrip().splitlines()
    with tempfile.TemporaryDirectory() as t:
        runs = collect_runs(t)
    out["demo"] = runs[0]["steps"]
    out["cases"] = [{"name": r["name"], "title": r["title"].split(": ", 1)[1], "tries": r["tries"], "steps": r["steps"]} for r in runs[1:]]
    out["injected_doc"] = (ROOT / "attacks" / "injected_doc.md").read_text().splitlines()
    t = subprocess.run([sys.executable, "-m", "pytest"], cwd=ROOT, capture_output=True, text=True, timeout=900)
    last = t.stdout.strip().splitlines()[-1]
    m = re.search(r"(\d+) passed", last)
    out["tests"] = {"line": last, "passed": int(m.group(1)) if m else 0, "code": t.returncode}
    (ROOT / "demo" / "build" / "session.json").write_text(json.dumps(out, indent=1) + "\n")
    print("captured:", len(out["cases"]), "cases;", last)


if __name__ == "__main__":
    main()

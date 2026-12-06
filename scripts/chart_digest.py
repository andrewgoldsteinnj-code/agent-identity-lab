"""Prints one sha256 over every file in charts/agent-identity-lab/ (path and bytes),
so tests can tell whether charts/rendered/default.yaml was made from the chart as it is."""
import hashlib
import pathlib

CHART = pathlib.Path(__file__).resolve().parent.parent / "charts" / "agent-identity-lab"


def digest() -> str:
    h = hashlib.sha256()
    for path in sorted(p for p in CHART.rglob("*") if p.is_file()):
        h.update(path.relative_to(CHART).as_posix().encode() + b"\0")
        h.update(path.read_bytes() + b"\0")
    return h.hexdigest()


if __name__ == "__main__":
    print(digest())

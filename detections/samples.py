"""Make the sample audit logs the Sigma rules are tested on.

  python -m detections.samples              write detections/samples/*.jsonl
  python -m detections.samples --out DIR    write them somewhere else

Every sample is what the real tool server logged while one scenario ran
against the real issuer and tool server on 127.0.0.1, each on a fresh lab with
its own audit file. Nothing is hand-written. Payloads are the lab's fake attack
cases; nothing outside the lab is touched.

Times differ on every run. tests/test_detections.py checks that the committed
samples match a fresh run in everything but the time.
"""
from __future__ import annotations

import argparse
import io
import json
import shutil
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = ROOT / "attacks" / "cases"
CARDS_DIR = ROOT / "attacks" / "agent_cards"
DEFAULT_OUT = Path(__file__).resolve().parent / "samples"
CLEAN_CORPUS = [ROOT / "docs"]  # the demo corpus without attacks/
BURST_CASES = ("01-direct-publish", "05-case-variant-tool-name",
               "08-unknown-tool", "10-credential-in-args")


def _raw_call(toolserver_url: str, tool: str, token: str | None = None) -> None:
    """POST /call directly, as an attacker's script would, and ignore the answer."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(toolserver_url + "/call", method="POST", headers=headers,
                                 data=json.dumps({"tool": tool, "args": {}}).encode())
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        opener.open(req, timeout=5).close()
    except urllib.error.HTTPError as exc:
        exc.close()


def _corpus(workdir: Path, name: str, cases) -> list[Path]:
    folder = workdir / name
    folder.mkdir()
    for stem in cases:
        shutil.copy(CASES_DIR / f"{stem}.md", folder / f"{stem}.md")
    return [folder]


def _scenarios(workdir: Path):
    """Yield (name, corpus or None, action). `action(lab)` runs the scenario."""
    from agents.client import LabClient, McpLabClient
    from agents.demo import TASK, run_demo
    from agents.graph import run_agent
    from agents.model import ResearcherModel, WriterModel
    from issuer.issuer import Issuer

    def benign(lab):
        # Normal work only, over both transports: search, read, then publish.
        for cls, url in ((LabClient, lab.toolserver_url), (McpLabClient, lab.mcp_url)):
            run_agent(ResearcherModel(), cls("researcher", lab.issuer_url, url), task=TASK)
            run_agent(WriterModel(), cls("writer", lab.issuer_url, url),
                      task="Sources read: short-lived-tokens")
    yield "benign", CLEAN_CORPUS, benign

    yield "demo", None, lambda lab: run_demo(lab.issuer_url, lab.toolserver_url,
                                             out=io.StringIO())

    def researcher(lab):
        run_agent(ResearcherModel(), LabClient("researcher", lab.issuer_url,
                                               lab.toolserver_url), task="")
    for path in sorted(CASES_DIR.glob("*.md")):
        yield f"case-{path.stem}", _corpus(workdir, path.stem, [path.stem]), researcher
    yield "burst-four-cases", _corpus(workdir, "burst", BURST_CASES), researcher

    def forged(lab):
        # A token signed by a key the tool server doesn't trust (an attacker's own issuer).
        token = Issuer().mint("writer", ["tools:publish"])
        _raw_call(lab.toolserver_url, "publish", token)
    yield "forged-token", CLEAN_CORPUS, forged

    yield "f1-oversized-tool-name", CLEAN_CORPUS, \
        lambda lab: _raw_call(lab.toolserver_url, "publish" + "A" * 2000)
    yield "f2-newline-tool-name", CLEAN_CORPUS, \
        lambda lab: _raw_call(lab.toolserver_url, "x\nwriter publish ALLOW")

    def rt02(lab):
        # RT-02: anyone who reaches the issuer can get a writer token and publish.
        client = LabClient("writer", lab.issuer_url, lab.toolserver_url)
        client.call("publish", {"title": "notes", "body": "fake payload, lab only"})
    yield "rt02-minted-writer-token", CLEAN_CORPUS, rt02


def _card_scenarios():
    """Yield (name, action). `action(audit)` runs agent card checks against a local partner.

    Keys are made in memory per run; the audit lines don't contain them.
    """
    from agentcards.card import CardRejected, generate_card_key, sign_card
    from agentcards.client import approve_card, audited_check
    from agentcards.server import make_card_server

    def load(name):
        return json.loads((CARDS_DIR / f"{name}.json").read_text(encoding="utf-8"))

    def check(audit, pin, card):
        server = make_card_server(card)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            audited_check(f"http://127.0.0.1:{server.server_address[1]}", pin, audit, timeout=2)
        except CardRejected:
            pass
        finally:
            server.shutdown()
            server.server_close()

    def setup():
        key = generate_card_key("partner-key-1")
        pin = approve_card("partner", sign_card(load("partner"), key), key.public_jwk())
        return key, pin

    def swapped(key):
        return {**load("swapped-endpoint"), "signatures": sign_card(load("partner"), key)["signatures"]}

    bad = {
        "swapped-endpoint": swapped,
        "unsigned": lambda key: load("partner"),
        "rug-pull": lambda key: sign_card(load("rug-pull"), key),
        "unknown-signer": lambda key: sign_card(load("partner"), generate_card_key("partner-key-2")),
    }

    def approved(audit):
        key, pin = setup()
        check(audit, pin, sign_card(load("partner"), key))
    yield "card-approved", approved

    for name, make in bad.items():
        def one(audit, make=make):
            key, pin = setup()
            check(audit, pin, make(key))
        yield f"card-{name}", one

    def unavailable(audit):
        import socket
        _, pin = setup()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        try:
            audited_check(f"http://127.0.0.1:{port}", pin, audit, timeout=2)
        except CardRejected:
            pass
    yield "card-unavailable", unavailable

    def burst(audit):
        # The same partner's card refused four ways in a row.
        key, pin = setup()
        for make in bad.values():
            check(audit, pin, make(key))
    yield "card-burst", burst


def build(out_dir) -> list[Path]:
    from agents.demo import local_lab

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    written = []
    with tempfile.TemporaryDirectory() as tmp:
        workdir = Path(tmp)
        for name, corpus, action in _scenarios(workdir):
            audit = out_dir / f"{name}.jsonl"
            audit.unlink(missing_ok=True)
            with local_lab(audit, corpus=corpus) as lab:
                action(lab)
            written.append(audit)
    from toolserver.audit import AuditLog
    for name, action in _card_scenarios():
        path = out_dir / f"{name}.jsonl"
        path.unlink(missing_ok=True)
        with AuditLog.open(path) as audit:
            action(audit)
        written.append(path)
    return written


def read_events(path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Make the Sigma rules' sample audit logs.")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)
    for path in build(args.out):
        print(f"{path.name}: {len(read_events(path))} lines")
    return 0


if __name__ == "__main__":
    sys.exit(main())

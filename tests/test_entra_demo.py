"""One-command Entra demo: issuer, sim and tool server live on 127.0.0.1 (v2 session 3)."""

from entra.demo import EXPECTED, run_demo


def test_demo_outcomes_match_expectations():
    outcomes = run_demo(print_lines=False)
    assert [(o.step, o.decision, o.reason) for o in outcomes] == EXPECTED


def test_issuer_cli_accepts_an_audience():
    import subprocess
    import sys

    out = subprocess.run([sys.executable, "-m", "issuer.server", "--help"], capture_output=True,
                         text=True, check=True).stdout
    assert "--audience" in out

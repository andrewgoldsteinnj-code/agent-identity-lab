# Agent Identity Lab: rules for Claude Code

Read SPEC.md and DECISIONS.md before starting work. Log finished work in PROGRESS.md.

## Rules
- Build fresh. No code, configs or client details from any company or college.
- No secrets ever. Keys are generated at runtime. Never commit keys, tokens or .env files. Point nothing at real accounts.
- Attack material targets only this lab, in Docker, on localhost. No scanning or testing of outside services.
- Honest labels: "simulated OIDC" until real Google-signed tokens exist. The README lists known limits and says it was built with Claude Code and reviewed by Andrew Goldstein.
- Andrew reviews and merges every change. Ask before adding any dependency or cloud resource that costs money.
- Small and done beats big. New ideas go in NEXT.md, not into the current task.

## Workflow
- Work on a feature branch and open a draft PR. Never push to main.
- One issue per session. Stay inside its scope.
- Tests must pass before finishing (a Stop hook runs `pytest -q`).
- Dev tools: `pip install -r requirements-dev.txt`.
- Before every push or PR, run `scripts/check.sh` (tests, secret scan, dependency scan, Semgrep, the same checks CI runs) and paste its summary block into the PR description. GitHub Actions may be unavailable, so don't rely on it. `scripts/check.sh --install-hook` runs it on every push.

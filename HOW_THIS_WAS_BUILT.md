# How this was built

This lab was built with Claude Code and reviewed by Andrew Goldstein. This page
explains how the AI was controlled while it worked, what checks every change
had to pass, and where those controls are weak. Every claim points at a file
in this repo, so you can check it.

## How much did the AI write?

Almost all of it. Claude Code wrote the code, the tests and most of the docs.
Andrew set the scope (SPEC.md, the phase plan), made the design calls that are
marked "chosen with Andrew" or "approved by Andrew" in DECISIONS.md, approved
every new package, and reviewed and merged every pull request.

Git authorship undercounts the AI's share. Before some early merges, Claude's
commits were re-authored under Andrew's GitHub identity (PROGRESS.md,
"Housekeeping"). Later sessions left them authored as `Claude`.

## The rules Claude Code works under

`CLAUDE.md` is read at the start of every session:

- Build fresh: no code, configs or client details from any employer or school.
- No secrets: keys are generated at runtime, never committed.
- Attack material targets only this lab, in Docker or on localhost.
- Honest labels: the issuer is "simulated OIDC" until real Google tokens exist.
- One issue per session, a feature branch, a draft PR. Never push to `main`.
- Ask before adding any dependency or anything that costs money.
- New ideas go in NEXT.md instead of growing the current task.

## Guardrails on the agent itself

`.claude/settings.json` holds the project's Claude Code settings:

- **Deny rules** stop the agent from reading `.env*`, `*.pem` and `*.key` files
  and from running `git push` commands that target `main`.
- **A Stop hook** (`.claude/hooks/pytest-gate.sh`) runs `pytest -q` whenever the
  agent tries to finish. If any test fails, the agent is sent back to fix it.

Where these are weak, said plainly:

- The push deny rules match command patterns, so an unusual spelling of the
  same push can get past them (NEXT.md). The real guard is a branch ruleset on
  `main`, which GitHub only offers on this private repo with a paid plan. It
  goes on when the repo goes public (DECISIONS D15).
- The read deny rules cover Claude Code's file-read tool, not shell commands
  like `cat` (NEXT.md).
- Cloud sessions run under their own platform settings as well, which this
  repo doesn't control.

## The loop every change goes through

1. **An issue or a plan item** with a measurable "done when".
2. **Tests first, committed failing.** Each feature has a "(red)" commit with
   the new tests failing, then a "(green)" commit that makes them pass. There
   are ten red commits in the history as of v0.1. This shows the tests were
   written to the requirement, not fitted to the code afterwards.
3. **Security tests from the threat model.** Each threat in THREAT_MODEL.md
   lists the tests that cover it.
4. **Mutation checks.** For the security controls, the server was broken on
   purpose (letting the researcher publish, matching tool names
   case-insensitively, skipping the gate in the MCP handler, loosening the
   Cedar policy) to confirm the tests catch it. Results are in PROGRESS.md.
5. **A review pass** (`/code-review`) before the PR. Its findings and what was
   done about each are logged in PROGRESS.md, including the ones left unfixed.
6. **A draft PR.** CI must be green. Andrew reviews and merges.
7. **A PROGRESS.md entry** with what was built, what was checked, and how.

## What CI checks on every push

`.github/workflows/ci.yml`:

| Job | What it does | Blocks on |
|---|---|---|
| `test` | pytest, installed from the pinned lockfile | any failure |
| `secret-scan` | gitleaks over the full history, binary pinned by checksum | any secret |
| `dependency-scan` | OSV-Scanner on `requirements-lock.txt`, binary pinned by checksum | high or critical findings with a fix (D14) |
| `sast` | Semgrep `p/python` and `p/security-audit` | ERROR findings or a failed scan (D20) |

The tests include 13 prompt-injection cases (`attacks/cases/`), each run end to
end over both the MCP and plain HTTP transports and each required to stay
blocked.

The pipeline itself is hardened: every Action is pinned to a full commit SHA,
the workflow token is read-only, Dependabot watches Actions, pip and the Docker
base image, and `tests/test_repo_hygiene.py` fails if any of that slips.

## New packages need a human yes

`mcp`, `cedarpy` and Semgrep (CI only) were each approved by Andrew on a
decision card before they went in, then vetted against the checklist in
SECURITY.md: it exists under that exact name, it's maintained, the license is
fine, it's pinned and locked, and OSV finds nothing blocking. `langgraph`, the
first package, came in during Sessions 3 + 4, which Andrew planned with Claude
before they started (PROGRESS.md), before the checklist existed.

## Things the process caught

A few examples, all recorded in PROGRESS.md:

- A security scan found three low-severity issues in how the tool server
  handled unauthenticated requests. One (requests that left no audit line) was
  fixed with tests; the other two are tracked in NEXT.md.
- A headless browser check of the replay page found a JavaScript syntax error
  that blanked the page. The unit tests had passed. It was fixed, and a test
  now checks for it.
- The Docker build could only be run in the cloud session with the session's
  proxy certificate added to a scratch copy of the Dockerfile. That is written
  down rather than claimed as a clean build.
- Early merge commits carried a personal email address. That was noticed and
  logged. Whether to rewrite `main` before going public is Andrew's call.

## What Andrew checked

_To be written by Andrew: what he read line by line, what he ran himself,
and what he took on trust from the tests and CI._

## Limits of this approach

- Tests show the controls hold for the cases someone thought of. The red team
  phase (plan Phase 1) is meant to find the ones nobody did.
- The stand-in model is scripted to be fooled. It shows the server stops a
  fooled model, not how often a real model gets fooled.
- Review by one person who also directed the work is not independent review.

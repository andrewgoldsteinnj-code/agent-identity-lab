# Next: ideas, not scheduled

Collected during setup and Session 1. None of these are in v0 scope unless Andrew moves them in.

## Repo and GitHub settings (Andrew's to change)
- **Branch protection on main.** The push deny rules in `.claude/settings.json` match on patterns and can be bypassed (`git -C . push ...`).
- **"Keep my email addresses private"** in GitHub settings. GitHub-made merge commits used the real email.
- **Delete the merged `setup`, `issuer`, `policy` and `progress-update` branches.**
- **Create the five session issues on GitHub**, if wanted.

## Guardrails
- **PreToolUse hook that parses `git push` targets.** Sturdier than deny patterns for blocking pushes to main.
- **Bash deny rules for reading secret files** (`cat .env*` and similar). The Read deny doesn't cover Bash.
- **CI runs twice on PR branches** (push + pull_request). Could limit `push` to main.

## Identity
- **Issuer client authentication** (per-agent secret or mTLS). Today any local caller gets any agent's token.
- **Key rotation with several `kid`s in the JWKS**, so a restart doesn't invalidate live tokens.
- **Real Google-signed tokens** in place of simulated OIDC. Then drop the "simulated" label.

## Tool server and audit log
Collected during Session 2.
- **Keep the original deny reason when the audit write fails.** Today the caller only sees `audit_unavailable`. This was the one /code-review finding left unfixed.
- **Token `jti` in each audit line**, so a call can be traced back to the token that made it.
- **Tamper-evident audit log**: each line carries a hash of the previous one, plus rotation. Today it's a plain append-only file.
- **Several processes writing one audit file.** The lock in `AuditLog` only covers threads in one process.
- **Allowlist from a config file** if the agents or tools grow past a handful (D6 keeps it in code for now).
- **Tick the SPEC.md checkboxes** for the merged items (allowlist, deny by default, audit log, CI).

## Agents and tool server (from Sessions 3 + 4)
- **MCP transport** for the tool server (D9). Needs the `mcp` dependency, which needs approval.
- **Real model through an env var** (D10), e.g. a provider package behind `LAB_MODEL`. Needs a dependency, which needs approval.
- **Refetch the JWKS on an unknown `kid`**, so an issuer restart doesn't need a tool server restart.
- **Pin the base image by digest** in the Dockerfile.
- **Record tool errors in the audit log**, not just the authorization decision.

## From the secure template session (Dec 5)
- **Turn on the main ruleset the day the repo goes public** (D15): PR required, required checks `test`, `secret-scan`, `dependency-scan`, no force push, no deletion.
- **Dockerfile installs from `requirements-lock.txt`**, so the image gets the same versions CI scans.
- **Pin the gitleaks and OSV-Scanner versions through Dependabot or a scheduled check.** Dependabot doesn't see binaries fetched with curl.
- **SAST stage** (Semgrep Community or CodeQL, from plan item 0C1). CodeQL on a private repo needs a paid plan.
- **A workflow that files GitHub issues for medium and low findings**, with an `issues: write` token scoped to that one job.

## From issue #10 (injection cases)
- **Mention the 13 cases in README.md and THREAT_MODEL.md** once PR #7 is merged.
- **Promptfoo version of these cases** (plan item 1A3), once a real model is wired up. The stand-in only shows the server holds when a model is fooled.

# Next: ideas, not scheduled

Collected during setup and Session 1. None of these are in v0 scope unless Andrew moves them in.

## Repo and GitHub settings (Andrew's to change)
- **Branch protection on main.** The push deny rules in `.claude/settings.json` match on patterns and can be bypassed (`git -C . push ...`).
- **"Keep my email addresses private"** in GitHub settings. GitHub-made merge commits used the real email.
- **Delete the merged `setup` and `issuer` branches.**
- **Create the five session issues on GitHub**, if wanted.

## Guardrails
- **PreToolUse hook that parses `git push` targets.** Sturdier than deny patterns for blocking pushes to main.
- **Bash deny rules for reading secret files** (`cat .env*` and similar). The Read deny doesn't cover Bash.
- **Pin pytest's version** in requirements-dev.txt.
- **CI runs twice on PR branches** (push + pull_request). Could limit `push` to main.

## Identity
- **Issuer client authentication** (per-agent secret or mTLS). Today any local caller gets any agent's token.
- **Key rotation with several `kid`s in the JWKS**, so a restart doesn't invalidate live tokens.
- **Real Google-signed tokens** in place of simulated OIDC. Then drop the "simulated" label.

## Agents and tool server (from Sessions 3 + 4)
- **MCP transport** for the tool server (D9). Needs the `mcp` dependency, which needs approval.
- **Real model through an env var** (D10), e.g. a provider package behind `LAB_MODEL`. Needs a dependency, which needs approval.
- **Refetch the JWKS on an unknown `kid`**, so an issuer restart doesn't need a tool server restart.
- **Pin the base image by digest** in the Dockerfile.
- **Record tool errors in the audit log**, not just the authorization decision.

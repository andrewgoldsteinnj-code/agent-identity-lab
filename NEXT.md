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

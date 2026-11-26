# Progress

## Done

### 2026-11-26: Setup (merged as PR #1, 5028e89)
- SPEC.md, CLAUDE.md, .gitignore, requirements-dev.txt, empty NEXT/PROGRESS/DECISIONS.
- `.claude/settings.json`: deny reading `.env*`/`*.pem`/`*.key`, deny pushes to main, Stop hook running `pytest -q`.

### 2026-11-26: Session 1, CI + issuer + token checks (merged as PR #2, cbb5b0a)
- CI (`.github/workflows/ci.yml`): pytest on Python 3.12, plus a pinned, checksum-verified gitleaks scan of full history, on every push and PR.
- `issuer/`: DEV-ONLY simulated OIDC issuer. RSA key generated in memory at startup, 5-minute RS256 JWTs with per-agent scopes, JWKS + discovery over a stdlib HTTP server on 127.0.0.1.
- `toolserver/auth.py`: verifies signature, issuer, audience, expiry (leeway 0), plus `require_scope`. Each failure is a typed error with an audit `reason`.
- Tests written first and committed red (8dd9b84: 6 failed, 23 errors, 1 passed), then green.
- `/code-review` found 9 nits, all fixed with regression tests: non-finite exp/iat, nbf ignored, bad or private JWK crashing the verifier, non-string scope, no server socket timeout, trailing slash in issuer URL, HTTP tests using env proxies, a loose alg:none assertion, and this file.
- 40 tests pass on main. CI green (tests + secret scan). gitleaks: no leaks.

### 2026-11-26: Housekeeping
- Branch commits re-authored with the GitHub noreply email and force-pushed before merge. The repo-local git config uses the noreply address.
- DECISIONS D2 corrected: andrewgoldsteinnj-code is a user account, not an organization.
- Still carrying `[personal email removed]` on main: the Initial commit (f99b0a2) and both GitHub-made merge commits (5028e89, cbb5b0a). Rewriting main is Andrew's call.

## Known limits so far
- The issuer has no client authentication: any local caller can get a token for any lab agent.
- Restarting the issuer rotates the key, so every earlier token becomes invalid.

## Next (proposed, not yet approved)
Deadline Sun Nov 29. Four sessions left.

- **Session 2:** tool server allowlist (agent → tools), deny by default, audit log (agent, tool, decision, reason, time) behind an MCP tool server. Needs the `mcp` SDK dependency, which needs approval.
- **Session 3:** LangGraph agents, researcher (read tools) and writer (publish), with a scripted stand-in model by default and a real model only via env var. Needs `langgraph`, which needs approval.
- **Session 4:** `attacks/` injection document, a test that researcher → publish is denied and logged, and `docker-compose.yml` to run everything with one command.
- **Session 5:** README.md (known limits, built with Claude Code and reviewed by Andrew Goldstein), THREAT_MODEL.md, final check against SPEC.md.

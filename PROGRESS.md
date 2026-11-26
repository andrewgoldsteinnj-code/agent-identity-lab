# Progress

## 2026-11-26: Setup (branch `setup`, PR #1)
- SPEC.md, CLAUDE.md, .gitignore, requirements-dev.txt, empty NEXT/PROGRESS/DECISIONS.
- `.claude/settings.json`: deny reading `.env*`/`*.pem`/`*.key`, deny pushes to main, Stop hook running `pytest -q`.

## 2026-11-26: Session 1, CI + issuer + token checks (branch `issuer`)
- CI (`.github/workflows/ci.yml`): pytest on Python 3.12, plus a pinned, checksum-verified gitleaks scan of full history, on every push and PR.
- `issuer/`: DEV-ONLY simulated OIDC issuer. RSA key generated in memory at startup, 5-minute RS256 JWTs with per-agent scopes, JWKS + discovery over a stdlib HTTP server on 127.0.0.1.
- `toolserver/auth.py`: verifies signature, issuer, audience, expiry (leeway 0), plus `require_scope`. Each failure is a typed error with an audit `reason`.
- Tests written first and committed red (6 failed, 23 errors, 1 passed), then green.
- `/code-review` found 9 nits, all fixed with regression tests: non-finite exp/iat, nbf ignored, bad or private JWK crashing the verifier, non-string scope, no server socket timeout, trailing slash in issuer URL, HTTP tests using env proxies, a loose alg:none assertion, and this file.
- 40 tests pass locally (Python 3.13). gitleaks: no leaks.

### Known limits so far
- The issuer has no client authentication: any local caller can get a token for any lab agent.
- Restarting the issuer rotates the key, so every earlier token becomes invalid.

## 2026-11-26: Session 2, agent tool allowlist + audit log (branch `policy`)
- `toolserver/policy.py`: tool registry (tool -> required scope) and per-agent allowlist. researcher: `search_docs`, `read_doc`. writer: `publish`. Deny by default with reasons `unknown_agent`, `unknown_tool`, `tool_not_allowed`. Exact, case-sensitive matching.
- `toolserver/audit.py`: one JSON line per call with time (ISO-8601 UTC), agent, tool, decision (`allow`/`deny`), reason. Strict JSON, newlines escaped, non-string values logged as their repr.
- `toolserver/gate.py`: `authorize_call` runs token checks, then the allowlist, then the scope, and writes exactly one audit line per call. It fails closed if the audit write fails.
- Tests written first and committed red (28 failed, 20 errors, 40 passed; the 40 are Session 1's), then green. They include an unknown tool being denied and the researcher-calls-publish injection being denied and logged.
- `/code-review` found 5 issues. 4 fixed with regression tests: non-string header or an unexpected error escaped the gate unlogged, a NaN tool value wrote invalid JSON, `AuditLog.open` had no way to close, and this file. 1 skipped: on an audit failure the caller sees `audit_unavailable` instead of the original deny reason (the call is still denied).
- 98 tests pass locally (Python 3.13).

### Known limits added in Session 2
- No MCP server wiring yet. `authorize_call` is the check a tool handler will call. The MCP SDK would be a new dependency, so it waits for approval.
- Tool names are placeholders until `agents/` exists.
- The audit log is a local append-only file. It is not tamper-proof, and nothing rotates it.

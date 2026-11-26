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
- PROGRESS.md and NEXT.md updated after Session 1 (merged as PR #4, 2bf4760).
- Still carrying `[personal email removed]` on main: the Initial commit (f99b0a2) and every GitHub-made merge commit so far (5028e89, cbb5b0a, 2bf4760, f6f2972). Rewriting main is Andrew's call.

### 2026-11-26: Session 2, tool allowlist + audit log (merged as PR #3, f6f2972)
- `toolserver/policy.py`: tool registry (tool -> required scope) and per-agent allowlist. researcher: `search_docs`, `read_doc`. writer: `publish`. Deny by default with reasons `unknown_agent`, `unknown_tool`, `tool_not_allowed`. Exact, case-sensitive matching.
- `toolserver/audit.py`: one JSON line per call with time (ISO-8601 UTC), agent, tool, decision (`allow`/`deny`), reason. Strict JSON, newlines escaped, non-string values logged as their repr.
- `toolserver/gate.py`: `authorize_call` runs token checks, then the allowlist, then the scope, and writes exactly one audit line per call. It fails closed if the audit write fails.
- Tests written first and committed red (028b060: 28 failed, 20 errors, 40 passed; the 40 are Session 1's), then green. They include an unknown tool being denied and the researcher-calls-publish injection being denied and logged.
- `/code-review` found 5 issues. 4 fixed with regression tests: non-string header or an unexpected error escaped the gate unlogged, a NaN tool value wrote invalid JSON, `AuditLog.open` had no way to close, and this file. 1 skipped: on an audit failure the caller sees `audit_unavailable` instead of the original deny reason (the call is still denied).
- DECISIONS D6 to D8.
- Two merges from main into the branch (0f505e4, 40fce68). The second one resolved PROGRESS/NEXT conflicts with PR #4.
- 98 tests pass on main. CI green (tests + secret scan).

## Known limits so far
- The issuer has no client authentication: any local caller can get a token for any lab agent.
- Restarting the issuer rotates the key, so every earlier token becomes invalid.
- No MCP server wiring yet. `authorize_call` is the check a tool handler will call.
- Tool names (`search_docs`, `read_doc`, `publish`) are placeholders until `agents/` exists.
- The audit log is a local append-only file. It is not tamper-proof, and nothing rotates it.

## Next (proposed, not yet approved)
Deadline Sun Nov 29. Setup, Session 1 and the Session 2 policy work are merged. Left: the MCP server, then Sessions 3 to 5.

- **Session 2b:** put `authorize_call` behind an MCP tool server, so each tool handler calls it before it runs and every call lands in the audit log. Needs the `mcp` SDK dependency, which needs approval. The tool names get fixed here or in Session 3.
- **Session 3:** LangGraph agents, researcher (read tools) and writer (publish), with a scripted stand-in model by default and a real model only via env var. Needs `langgraph`, which needs approval.
- **Session 4:** `attacks/` injection document, an end-to-end test that the researcher, fed that document, tries publish and is denied and logged, and `docker-compose.yml` to run everything with one command. (The gate-level version of that test already exists in `tests/test_audit.py`.)
- **Session 5:** README.md (known limits, built with Claude Code and reviewed by Andrew Goldstein), THREAT_MODEL.md, final check against SPEC.md.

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

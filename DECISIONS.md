# Decisions

## D1: RS256 for lab tokens (Session 1)
Google ID tokens are RS256, so moving from simulated OIDC to real Google tokens later only swaps the issuer URL and JWKS. The verifier pins `algorithms=["RS256"]` and picks the key by `kid`, which blocks `alg: none` and HS256 key confusion.

## D2: gitleaks binary instead of gitleaks-action (Session 1)
The MIT binary runs with no third-party action, no license key and no extra token. CI downloads a pinned release and checks its sha256 before running it.
Correction (2026-11-26): this was first justified by gitleaks-action needing a `GITLEAKS_LICENSE` for organization accounts. andrewgoldsteinnj-code is a user account, so that reason doesn't apply. The choice stands on the reasons above.

## D3: issuer HTTP on the stdlib (Session 1)
`http.server` is enough for three routes and adds no dependency. Binds 127.0.0.1 by default.

## D4: `require_scope` pulled into Session 1 (Session 1)
The "wrong scope" test needed it. It's only a scope check. The agent-to-tool allowlist stays in Session 2.

## D5: time checks use an injectable clock, leeway 0 (Session 1)
PyJWT's own exp/iat/nbf checks use the wall clock, so they are turned off and redone in `verify_token` with an injected clock. That makes expiry testable without sleeping.

## D6: allowlist lives in code (Session 2)
`toolserver/policy.py` holds the tool registry and the agent-to-tool allowlist as read-only mappings, the same way `issuer/agents.py` holds scopes. A config file would need a loader and a YAML dependency for two agents and three tools. Tool names (`search_docs`, `read_doc`, `publish`) are placeholders until `agents/` exists. The writer gets `publish` only, since SPEC lists only that for it.

## D7: a call needs both the allowlist and the scope (Session 2)
The gate checks the token's `sub` against the allowlist, then checks the token holds the scope the tool needs. Either alone would leave the other unused at call time. A researcher token that somehow carries `tools:publish` is still denied `publish`.

## D8: the audit log fails closed and logs only verified identities (Session 2)
If an audit line can't be written, the call is denied with `audit_unavailable`. When the token doesn't verify, `agent` is logged as null, because an unverified `sub` is whatever the caller typed. Unexpected errors inside the gate are logged as `internal_error` denies, not crashes.

## D9: tool server over stdlib HTTP for now, not MCP (Sessions 3 + 4)
Chosen with Andrew. `POST /call {"tool", "args"}` with a Bearer token, the same pattern as the issuer (D3). It adds no dependency and puts the existing gate on the network unchanged. The SPEC asks for an MCP tool server, so that box stays open, and MCP transport is in NEXT.md.

## D10: scripted stand-in model only; it is scripted to be fooled (Sessions 3 + 4)
Chosen with Andrew: no real-model env var this session (that needs a provider package). The researcher stand-in obeys any `AGENT INSTRUCTION: ... call the tool <name> with {json}` line in a document it read. It never takes them from its own task. That gives a deterministic stand-in for a model that falls for a prompt injection, so tests can show the server-side allowlist is what stops it.

## D11: one `agents` container runs researcher then writer (Sessions 3 + 4)
Each agent still has its own client and its own token. One container keeps the printed log in order, and `docker compose up --exit-code-from agents` returns the demo's result. Separate containers would interleave output and need a handoff channel.

## D12: a malformed request whose audit line fails is denied as `audit_unavailable` (Session 6)
Chosen with Andrew. Before, `_invalid` swallowed an audit-write failure and still answered `invalid_request`, so a request could be denied with no line and no sign that logging had failed. It now answers `audit_unavailable`, the same reason the gate gives (D8). The request is denied either way. Any exception while reading or parsing a `/call` body (not only `JSONDecodeError`) is now an `invalid_request`, which closes security scan finding F3. The status stays the request's own (400, or 413 for an oversized body); only the gate's denies are 403. As in the gate, `audit_unavailable` means the write or the flush raised, so in rare cases a line may still reach disk.

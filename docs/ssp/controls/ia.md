# IA: Identification and Authentication

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### IA-3 Device Identification and Authentication

Implementation status: **Planned**
Origination: System specific
Standard controls: AID-4
POA&M: P-01

**Implementation.** Not implemented. The issuer (simulated OIDC) mints a token
for whichever known agent the caller names, without authenticating the workload
that asks. Red team finding RT-02 shows any process that can reach the issuer
getting a writer token and publishing.

**Evidence.** `tests/test_red_team_findings.py::test_rt02_open_any_caller_can_mint_a_writer_token_and_publish`
passes while the weakness is open (D21).

**Gap.** Plan 2B1: the issuer checks a projected, audience-bound Kubernetes
ServiceAccount token before it mints (P-01).

### IA-4 Identifier Management

Implementation status: **Implemented**
Origination: System specific
Standard controls: AID-1

**Implementation.** Each agent has its own identifier, its name, which becomes
the `sub` of every token it holds (`issuer/agents.py`, `agents/client.py`).
Identifiers are assigned in code, reviewed by the owner, and never shared
between agents. Names are matched exactly, with no case folding or Unicode
normalisation.

**Evidence.** `tests/test_issuer_http.py::test_token_endpoint_round_trip`,
`tests/test_audit.py::test_allowed_call_returns_claims_and_logs_allow`,
`tests/test_policy.py::test_tool_match_is_exact`.

### IA-5 Authenticator Management

Implementation status: **Implemented**
Origination: System specific
Standard controls: AID-2; AID-3; AID-5
POA&M: P-07

**Implementation.** The authenticator is a JWT signed RS256 by the issuer. It
lives 300 seconds (`TOKEN_TTL_SECONDS` in `issuer/issuer.py`) and names the tool
server as its audience. The signing key is made in memory when the issuer
starts (`issuer/keys.py`) and never written to disk, and only its public half
is published. Agents hold only their current token, never a long-lived secret.
gitleaks scans the history on every change.

**Evidence.** `tests/test_tokens.py::test_token_lives_five_minutes`,
`tests/test_tokens.py::test_expired_token_is_rejected`,
`tests/test_tokens.py::test_jwks_has_no_private_key_material`.

**Limit.** Inside its 5 minutes a token can be replayed, because the `jti` is
not checked (P-07).

### IA-9 Service Identification and Authentication

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: AID-1; AID-4
POA&M: P-01; P-17

**Implementation.** The agents are the services that call the tool server, and
the tool server authenticates each one on every call by verifying its token's
signature, issuer, audience, expiry and not-before (`toolserver/auth.py`). The
key is picked by `kid` from the issuer's published JWKS.

**Evidence.** `tests/test_tokens.py::test_wrong_audience_is_rejected`,
`tests/test_tokens.py::test_token_signed_by_another_key_is_rejected`,
`tests/test_tokens.py::test_alg_none_is_rejected`.

**Gap.** The issuer does not authenticate the agent before it mints (P-01),
except on kind, where it checks the pod's projected ServiceAccount token
(DECISIONS D33). There, anyone who can create pods in the namespace can still
run one under an agent's ServiceAccount (P-17). The tool server's
fetch of the issuer's keys is not authenticated (P-03, under SC-8).

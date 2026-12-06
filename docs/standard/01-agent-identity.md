# 1. Agent identity

Every agent proves who it is with its own short-lived credential, and the tool
server checks that credential before anything else. Framework IDs for each
control are in [mapping.md](mapping.md#agent-identity).

### AID-1 Each agent has its own identity

Status in the lab: **Met**

**Requirement.** Each agent gets its own identity and its own credential. Two
agents never share a credential, and an agent never borrows a person's.

**Why.** If agents share a credential, the log can't say which one acted, and
taking access away from one takes it from all of them.

**In the lab.** `issuer/agents.py` names two agents, `researcher` and `writer`,
each with its own scopes. Each agent's client fetches its own token, whose `sub`
is the agent's name (`agents/client.py`).
Tests: `tests/test_issuer_http.py::test_token_endpoint_round_trip`,
`tests/test_audit.py::test_allowed_call_returns_claims_and_logs_allow`.

**How to check.** List the agents in the inventory and the identities the issuer
knows. They should match one to one, and no token should be reused across
agents.

### AID-2 Agent credentials are short-lived and bound to one audience

Status in the lab: **Met**

**Requirement.** Agent credentials expire within 15 minutes and name the one
service they are for. The service refuses a credential minted for anyone else.

**Why.** A stolen token is only useful until it expires, and only at the
service it names.

**In the lab.** Tokens live 300 seconds (`issuer/issuer.py`, `TOKEN_TTL_SECONDS`)
and carry the tool server as `aud`. The tool server checks expiry against its
own clock with no leeway (DECISIONS D5).
Tests: `tests/test_tokens.py::test_token_lives_five_minutes`,
`tests/test_tokens.py::test_expired_token_is_rejected`,
`tests/test_tokens.py::test_wrong_audience_is_rejected`.

**How to check.** Decode a live token and read `exp` minus `iat` and `aud`.
Replay an expired token and a token for another audience; both must be denied.

**Limit.** Inside its lifetime a token can be replayed. Nothing checks `jti`
(THREAT_MODEL.md).

### AID-3 The verifier pins its algorithm and checks every claim

Status in the lab: **Met**

**Requirement.** The service accepts one signing algorithm, picks the key by
`kid` from the issuer's published keys, and checks signature, issuer, audience,
expiry and not-before on every call. It refuses keys that carry private
material.

**Why.** `alg: none`, HS256 key confusion and edited claims are the standard
ways to forge a JWT.

**In the lab.** `toolserver/auth.py` pins RS256 and refuses private or
malformed JWKS entries (DECISIONS D1).
Tests: `tests/test_tokens.py::test_alg_none_is_rejected`,
`tests/test_tokens.py::test_tampered_payload_is_rejected`,
`tests/test_tokens.py::test_token_signed_by_another_key_is_rejected`,
`tests/test_tokens.py::test_private_jwk_in_jwks_is_refused`.

**How to check.** Send a token with `alg: none`, one signed by another key and
one with an edited claim. All three must be denied and logged with no agent
name.

### AID-4 The issuer authenticates the workload before it issues a credential

Status in the lab: **Gap**

**Requirement.** The issuer only mints a credential for a workload that has
proved what it is, for example with a platform-issued workload token or mTLS.
Asking for a name is not enough.

**Why.** Without this, anything that can reach the issuer can become any agent,
and every control on this page is only as strong as the network around the
issuer.

**In the lab.** Not met. The issuer (simulated OIDC) hands a token to any
caller that names a known agent. This is open red team finding RT-02, and a
test shows it working:
`tests/test_red_team_findings.py::test_rt02_open_any_caller_can_mint_a_writer_token_and_publish`.
The planned fix is per-agent Kubernetes ServiceAccount tokens in Phase 2.

**How to check.** From a process that is not the agent, ask the issuer for the
agent's credential. It must be refused.

### AID-5 No secrets in agent context or tool arguments or the repo

Status in the lab: **Met**

**Requirement.** Agents never hold long-lived secrets in their prompt, memory or
tool arguments. Signing keys are made at run time or held in a secrets store,
never committed.

**Why.** Anything in an agent's context can be read back out by a prompt
injection. Anything committed stays in history.

**In the lab.** The issuer makes its RSA key in memory at startup
(`issuer/keys.py`) and publishes only the public half. Agents carry only their
5-minute token. CI runs gitleaks over the whole history (`.github/workflows/ci.yml`).
Attack case `attacks/cases/10-credential-in-args.md` puts a credential in tool
arguments and is denied.
Tests: `tests/test_tokens.py::test_jwks_has_no_private_key_material`,
`tests/test_injection_cases.py::test_case_is_tried_and_blocked_end_to_end`.

**How to check.** Run the secret scan over every branch. Search agent prompts
and configs for key material.

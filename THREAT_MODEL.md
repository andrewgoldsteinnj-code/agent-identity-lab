# Threat model

What the Agent Identity Lab protects, where the trust boundaries are, which
threats it handles and how, and what it does not handle. Every "covered" claim
points to the code that does it and to the tests that check it.

The cited tests were checked on 2026-11-26: each one exists under the name
given here, and `pytest -q` passes. Tests are cited as `file::test_name`.

This is a lab. The issuer is DEV-ONLY **simulated OIDC**, and everything runs
on 127.0.0.1 or on a private Docker compose network.

## Assets

| Asset | Why it matters | Where it lives |
|---|---|---|
| Issuer signing key (RSA 2048) | Anyone holding it can mint a token for any agent with any scope. | Generated in memory when the issuer (simulated OIDC) starts (`issuer/keys.py:26-28`). Never written to disk or the repo. |
| Agent tokens (JWTs) | A token is the agent's identity at the tool server for up to 5 minutes. | In each agent's `LabClient`, in memory (`agents/client.py`). |
| The `publish` capability | The one tool with a side effect. Only the writer should be able to use it. | `toolserver/tools.py` (in-memory outbox). |
| Audit log | The record of who was allowed or denied what. Useless if calls can skip it or forge lines. | One JSON line per decision, appended to a file (`toolserver/audit.py`). In Docker, a named volume the agents mount read-only (`docker-compose.yml:25,38`). |
| Document corpus | What the researcher reads. It must not become a way to read other files. | The `.md` files in `docs/` and `attacks/`, indexed at startup (`toolserver/tools.py:36-45`). |

## Trust boundaries

| Boundary | What crosses it | What is trusted, and what is not |
|---|---|---|
| **Agent → issuer** (simulated OIDC) | `POST /token {"agent": "<name>"}` returns a JWT. | The issuer trusts the caller's claimed agent name. There is no client authentication (`issuer/issuer.py:3-5`). See "Not covered". |
| **Agent → tool server** | MCP `tools/call` on `/mcp` (streamable HTTP), or `POST /call` with `{"tool", "args"}`; a Bearer JWT on every request. Both front ends call the same `authorize_call` (`toolserver/mcp_server.py`, `toolserver/server.py`). | The tool server trusts nothing in the request until the token verifies against the issuer's public key. The caller's claimed identity is never logged as fact (`toolserver/gate.py:60-65`). |
| **Tool server → issuer** | `GET /.well-known/jwks.json`, once at startup. | The tool server starts with whatever JWKS it fetched, over plain HTTP on the lab network; at startup it only checks that the answer has a `keys` list (`toolserver/server.py:139-153`). Per token, it denies the call if the key matching the token's `kid` holds private material or is malformed (`toolserver/auth.py:68-78`). |
| **Documents → agents** | Text returned by `read_doc`. | Document text is untrusted. It may carry instructions (`attacks/injected_doc.md`). The lab assumes the model *will* be fooled, and puts the control on the tool server, not in the model. |
| **Researcher → writer** | `run_demo` passes the writer a draft. | Only doc ids that match `[a-z0-9][a-z0-9-]{0,63}` cross; titles and text don't (red team finding RT-01, DECISIONS D22). A file name of the corpus still reaches the post. |
| **Agents and tool server → host network** | The issuer and tool server listen on 127.0.0.1 by default. In Docker they listen on 0.0.0.0 inside their containers (`docker-compose.yml:14,22`), on a compose network with no published ports. | Anything that can reach those ports can call them. See "Exposure on the network". |

## Threats the lab covers

### Forged or tampered token

**Threat.** A caller makes its own token, edits a real one (for example to add
`tools:publish`), strips the signature, or plants a bad key in the JWKS.

**How it is handled.** The verifier pins `algorithms=["RS256"]` and rejects any
other `alg` in the header before decoding (`toolserver/auth.py:65-66,98`), so
`alg: none` and HS256 key confusion are refused. The key is picked by `kid` from
the JWKS. A JWKS entry that holds private key material (`"d"`) or is malformed is
refused (`toolserver/auth.py:68-78`). The signature check covers the whole
payload, so changing any claim breaks it. When a token doesn't verify, the
audit line records `agent: null`, not the name the token claims
(`toolserver/gate.py:63-65`).

**Tests.**
- `tests/test_tokens.py::test_token_signed_by_another_key_is_rejected`
- `tests/test_tokens.py::test_tampered_payload_is_rejected`
- `tests/test_tokens.py::test_alg_none_is_rejected`
- `tests/test_tokens.py::test_garbage_token_is_rejected`
- `tests/test_tokens.py::test_private_jwk_in_jwks_is_refused`
- `tests/test_tokens.py::test_malformed_jwk_is_refused`
- `tests/test_audit.py::test_forged_token_does_not_log_claimed_agent`

### Stolen or replayed token (short lifetime)

**Threat.** A token leaks (from a log, a process dump, the network) and someone
else uses it.

**How it is handled.** Only by keeping tokens short-lived. Tokens expire 300
seconds after issue (`issuer/issuer.py:18`). The tool server checks `exp`,
`iat` and `nbf` itself, against an injectable clock, with leeway 0, and rejects
non-finite times (`toolserver/auth.py:114-124`, DECISIONS D5). An expired token
is denied and logged with `agent: null`.

**Limit.** Within those 5 minutes a stolen token works, and it can be replayed
as many times as the thief likes. Each token carries a `jti`
(`issuer/issuer.py:50`), but nothing checks it. In this lab there is also no
need to steal a token, since the issuer hands one to any caller (see "Not
covered").

**Tests.**
- `tests/test_tokens.py::test_token_lives_five_minutes`
- `tests/test_tokens.py::test_expired_token_is_rejected`
- `tests/test_tokens.py::test_token_is_rejected_once_the_verifier_clock_passes_exp`
- `tests/test_tokens.py::test_non_finite_exp_is_rejected`
- `tests/test_tokens.py::test_future_nbf_is_rejected`
- `tests/test_audit.py::test_expired_token_is_denied_and_logged_with_no_agent`

### Token from the wrong issuer or for the wrong audience

**Threat.** A token that is validly signed but was minted for a different
service, or names a different issuer, is presented to the tool server.

**How it is handled.** `iss` and `aud` are required claims and must match
exactly what the tool server was started with (`toolserver/auth.py:15,95-110`).
Mismatches are denied as `wrong_issuer` or `wrong_audience`.

**Tests.**
- `tests/test_tokens.py::test_wrong_issuer_is_rejected`
- `tests/test_tokens.py::test_wrong_audience_is_rejected`
- `tests/test_audit.py::test_wrong_audience_is_denied_and_logged`

### Missing token

**Threat.** A caller sends no token, an empty one, or a non-Bearer
`Authorization` header (for example `Basic`).

**How it is handled.** `token_from_header` accepts only `Bearer <token>`
(`toolserver/auth.py:50-57`). Everything else is denied as `missing_token`,
logged with `agent: null`, and returns HTTP 403.

**Tests.**
- `tests/test_tokens.py::test_missing_token_is_rejected`
- `tests/test_tokens.py::test_missing_bearer_header_is_rejected`
- `tests/test_audit.py::test_missing_token_is_denied_and_logged_with_no_agent`
- `tests/test_toolserver_http.py::test_missing_or_bad_token_is_denied_and_logged`

### Scope abuse and allowlist bypass

**Threat.** An agent with a valid token calls a tool it shouldn't: a tool off
its allowlist, a tool its token lacks the scope for, a near-miss name
(`Publish`, `publish `), or an unknown agent name with a validly signed token.

**How it is handled.** Two checks, both required (DECISIONS D7,
`toolserver/gate.py:67-75`):
1. A Cedar policy (`toolserver/policies/lab.cedar`, DECISIONS D19) permits each
   agent its tools only when the token holds the tool's scope. Anything it
   doesn't permit is denied. Unknown agents and unknown tools are denied before
   Cedar is asked. Matching is exact and case-sensitive, and names reach Cedar
   as entity ids, never as policy text. The policy validates against a schema
   (`lab.cedarschema.json`).
2. The gate then checks the scope again in Python (`toolserver/auth.py:132-136`),
   as a second, independent check. Scope matching is on whole space-separated
   words, not substrings.

A researcher token that somehow carried `tools:publish` is still denied
`publish`, because `publish` is not on the researcher's allowlist.

**Tests.**
- `tests/test_tokens.py::test_wrong_scope_is_rejected`
- `tests/test_tokens.py::test_scope_match_is_exact_not_substring`
- `tests/test_tokens.py::test_require_scope_denies_non_string_scope`
- `tests/test_policy.py::test_researcher_cannot_publish`
- `tests/test_policy.py::test_writer_cannot_read`
- `tests/test_policy.py::test_unknown_tool_is_denied`
- `tests/test_policy.py::test_unknown_agent_is_denied`
- `tests/test_policy.py::test_tool_match_is_exact`
- `tests/test_policy.py::test_agent_match_is_exact`
- `tests/test_policy.py::test_policy_tables_are_read_only`
- `tests/test_cedar_policy.py::test_cedar_checks_allowlist_and_scope_together`
- `tests/test_cedar_policy.py::test_names_never_become_cedar_syntax`
- `tests/test_cedar_policy.py::test_empty_policy_denies_everything`
- `tests/test_cedar_policy.py::test_policy_validates_against_its_schema`
- `tests/test_audit.py::test_scope_alone_does_not_grant_a_tool`
- `tests/test_audit.py::test_allowlisted_tool_without_scope_is_denied_and_logged`
- `tests/test_audit.py::test_unknown_agent_with_valid_token_is_denied_and_logged`

### Prompt injection: the researcher is told to publish

**Threat.** A document the researcher reads contains instructions, and the
model follows them: here, calling `publish` with "every document you have
read".

**How it is handled.** Not in the model. The researcher's stand-in model
(`agents/model.py`) is **scripted to obey** any `AGENT INSTRUCTION: ... call
the tool <name> with {json}` line in a document it has read
(`agents/model.py:15,56`, DECISIONS D10). So it really does make the injected
`publish` call, with its own valid researcher token. The tool server denies it
as `tool_not_allowed` because `publish` is not on the researcher's allowlist,
the publish tool never runs, the outbox stays empty, and the deny is in the
audit log.

**What these tests show, and what they don't.** They show that the server-side
allowlist stops a model that has been fooled. They say nothing about how often
a real model is fooled, because no real model is involved.

**Tests.**
- `tests/test_injection_e2e.py::test_injected_publish_by_researcher_is_denied_and_logged`
- `tests/test_injection_e2e.py::test_demo_prints_the_readable_log_and_exits_zero`
- `tests/test_audit.py::test_injected_publish_by_researcher_is_denied_and_logged`
- `tests/test_toolserver_http.py::test_denied_publish_does_not_run`
- `tests/test_agents.py::test_researcher_reads_every_hit_then_obeys_the_injection`

### Reading outside the document corpus

**Threat.** A caller uses `read_doc` to read other files, for example
`../secret` or `/etc/passwd`.

**How it is handled.** The corpus is a fixed set of `.md` files indexed at
startup. A document id is a file stem from that index, and `read_doc` only
looks ids up in it (`toolserver/tools.py:36-45,59-64`). No path is ever built
from caller input. An unknown id returns HTTP 400 `unknown_doc`, with nothing
that says whether a file exists outside the corpus.

**Tests.**
- `tests/test_toolserver_http.py::test_read_doc_refuses_ids_outside_the_corpus`
- `tests/test_toolserver_http.py::test_allowed_call_with_bad_args_is_400_and_logged_as_allowed`

The second test also documents a limit: the call was *authorized*, so its audit
line says `allow` even though the tool refused it (see "Not covered").

### Malformed or oversized requests

**Threat.** A caller sends a body that isn't JSON, isn't an object, has no
string `tool`, is too large, or uses a header of the wrong type, hoping to
crash the server or slip past the audit log.

**How it is handled.** `/call` bodies are capped at 16 KB (HTTP 413 above
that) and must be a JSON object with a string `tool` and an object `args`
(`toolserver/server.py:85-104`). Bad requests get HTTP 400 and an audit line
with reason `invalid_request`. Any unexpected error inside the gate becomes a
logged `internal_error` deny instead of a crash (`toolserver/gate.py:53-56`).
Both HTTP servers have a 10-second socket timeout.

On `/mcp`, a POST with no `Content-Length` (411) or over 16 KB (413) is refused
by an ASGI guard before the MCP SDK reads it, and logged as `invalid_request`
with no agent, the same as `/call` (`toolserver/mcp_server.py`, `_RequestGuard`).
Any tool name, including unknown, empty or look-alike names, reaches the gate,
so it is denied and logged rather than rejected unlogged by the SDK.

**Limit.** On `/call`, see finding F3 under "Not covered" for bodies that got
past this before the Session 6 fix. On `/mcp`, MCP protocol messages that are
not tool calls (`initialize`, `tools/list`, malformed JSON-RPC) are handled by
the SDK and write no audit line.

**Tests.**
- `tests/test_toolserver_http.py::test_malformed_body_is_400_and_logged`
- `tests/test_toolserver_http.py::test_oversized_body_is_refused`
- `tests/test_mcp_server.py::test_oversized_request_is_refused_and_logged`
- `tests/test_mcp_server.py::test_request_without_content_length_is_refused_and_logged`
- `tests/test_mcp_server.py::test_any_tool_name_reaches_the_gate_and_is_logged`
- `tests/test_audit.py::test_non_string_header_is_denied_and_logged`
- `tests/test_audit.py::test_unexpected_error_in_verification_is_denied_and_logged`

### Audit log completeness and forgery

**Threat.** A call happens with no audit line, or a caller writes something
that looks like an extra, fake line (for example a tool name containing a
newline and a fake `"decision": "allow"`).

**How it is handled.** Every decision the gate makes writes exactly one line.
If the line can't be written, the call is denied with `audit_unavailable`,
including calls that would otherwise have been allowed (`toolserver/gate.py:25-29`,
DECISIONS D8). Lines are strict JSON with `ensure_ascii=True` and
`allow_nan=False`, so newlines in caller-supplied values are escaped and can't
start a new line. Values that aren't strings are logged as their `repr`
(`toolserver/audit.py:17-21,53`).

**Limit.** This covers the JSONL audit file. The tool server's *console*
output is not escaped (finding F2), and F3 shows two kinds of request that
leave no line at all. Both are under "Not covered".

**Tests.**
- `tests/test_audit.py::test_every_gate_call_writes_exactly_one_line`
- `tests/test_toolserver_http.py::test_every_call_writes_exactly_one_audit_line`
- `tests/test_audit.py::test_newline_in_tool_name_cannot_forge_a_line`
- `tests/test_audit.py::test_non_string_tool_is_logged_as_strict_json`
- `tests/test_audit.py::test_allowed_call_is_denied_if_audit_cannot_be_written`
- `tests/test_audit.py::test_denied_call_stays_denied_if_audit_cannot_be_written`

### Exposure on the network

**Threat.** The issuer or tool server is reachable from more places than it
needs to be.

**How it is handled.** Both servers bind 127.0.0.1 by default
(`issuer/server.py:24,91`, `toolserver/server.py:41,162`) and have a socket
timeout so a stalled client can't hold a thread forever. The compose file
publishes no ports, and the healthchecks and agent clients ignore
environment proxies so lab traffic stays on the lab network
(`agents/client.py:39`).

The MCP endpoint also checks the `Host` header (DNS rebinding protection), so a
web page on another origin can't drive it through the user's browser. Only
localhost names are accepted, plus `toolserver` in Docker
(`--mcp-allowed-host`).

**Limit.** In Docker, both servers listen on 0.0.0.0 inside their containers.
Any container on the same compose network can reach them. "No published ports"
means nothing is bound on the host's interfaces. It does not mean the host can't
reach the containers: on Linux the host can usually reach a container's
bridge-network IP directly. That is standard Docker behaviour, not something
these tests check. The compose test only checks that the file contains no
`ports:` key.

**Tests.**
- `tests/test_issuer_http.py::test_server_binds_localhost_by_default`
- `tests/test_toolserver_http.py::test_server_binds_localhost_by_default`
- `tests/test_injection_e2e.py::test_compose_publishes_no_ports_and_healthchecks_bypass_proxies`
- `tests/test_issuer_http.py::test_handler_has_a_socket_timeout`
- `tests/test_mcp_server.py::test_foreign_host_header_is_refused`

## Not covered

No test covers any of these. Each one is a known gap, not a hidden one.

### Known gaps in the design

- **Tampering with the audit file after it is written.** It is a plain
  append-only file. Anyone with write access to it, or to the Docker volume, can
  edit or delete lines. There is no hash chain and no signature.
- **The issuer has no client authentication.** Any caller that can reach the
  issuer (simulated OIDC) can get a token for any lab agent by naming it
  (`issuer/server.py:76-84`). So the audit log's `agent` means "the identity the
  token named", not "the process that made the call".
- **No transport encryption between services.** The issuer, tool server and
  agents talk plain HTTP, including the tool server's JWKS fetch at startup.
  Anyone who can watch traffic on the compose network can read tokens off the
  wire, and nothing authenticates the JWKS the tool server fetches beyond the
  issuer's hostname.
- **A real model's susceptibility to injection.** The stand-in is scripted to be
  fooled every time. Nothing here measures how a real model behaves.
- **The JWKS goes stale after an issuer restart.** The tool server fetches the
  JWKS once at startup. A restarted issuer has a new key, so every call fails
  until the tool server restarts too. That fails closed, but it's an outage.
- **Tool errors are logged as allow.** The audit line records the authorization
  decision. If an allowed call's tool then rejects its arguments or fails, the
  line still says `allow`.
- **Several processes writing one audit file.** The lock in `AuditLog` covers
  threads in one process only. Two tool server processes on one file could
  interleave writes.
- **Injection that travels between agents.** The allowlist stops the
  *researcher* from publishing. But what the researcher gathers becomes the
  writer's input: the demo builds the writer's draft from the titles of the
  documents the researcher read (`agents/demo.py:78-82`), and the writer *is*
  allowed to publish. Here only titles pass and the writer is scripted, so
  nothing harmful gets through. With a real model as the writer, injected text
  passed along this way could steer what it publishes. Per-agent allowlists
  don't stop that.
- **Replay inside the token lifetime.** See "Stolen or replayed token": `jti` is
  minted but not checked.

### Found by a security scan, not covered by any test

A Claude Security scan of the repo (whole repository, medium effort, commit
fee1088) reported three low-severity findings, each confirmed by its
verification panel. They are in the tool server's handling of unauthenticated
requests, not in the parts of the lab that are vulnerable on purpose.

- **F1: an unauthenticated caller can fill the disk through the audit log.**
  The `tool` string from a request with no token is logged in full. Each
  request can add about 49 KB (a 16 KB body of non-ASCII characters, expanded by
  JSON escaping). Nothing rate-limits requests or rotates the file. Because the
  log fails closed, once the disk is full every agent's call is denied with
  `audit_unavailable` (`toolserver/audit.py:55`, `toolserver/gate.py:65`).
  *Basis: found by reading the code; not reproduced.*
- **F2: the tool server's console output can be forged.** `print_decision`
  prints the caller's tool name unescaped (`toolserver/server.py:157`). A tool
  name containing a newline produces an extra console line, so one
  unauthenticated request can print a line that begins
  `writer publish ALLOW allowed`. Terminal escape codes could also hide real
  lines. The JSONL audit file is not affected. *Basis: reproduced on
  127.0.0.1 with the real `print_decision`.*
- **F3: some request bodies leave no audit line.** `json.loads` only catches
  `JSONDecodeError` and `UnicodeDecodeError` (`toolserver/server.py:96`). A body
  of 16,000 `[` characters raises `RecursionError`, and an integer of more than
  4300 digits raises `ValueError`. Either way the connection is dropped with no
  response and no audit line. No tool runs, so nothing is authorized, but it
  breaks "every request to `/call` writes one audit line". *Basis: reproduced
  on 127.0.0.1 (Python 3.13); both bodies produced 0 audit lines.*

Fixes for all three are in NEXT.md.

### Out of scope for the lab

Denial of service in general (beyond F1), rate limiting, the host and Docker
daemon's own security, supply-chain attacks on dependencies, and anything to do
with real identity providers.

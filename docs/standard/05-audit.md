# 5. Audit

The log is how anyone finds out what an agent did, and how a rogue agent gets
noticed. Framework IDs are in [mapping.md](mapping.md#audit).

### AUD-1 Every tool-call decision writes one structured line

Status in the lab: **Partial**

**Requirement.** Every authorization decision, allow or deny, writes exactly one
structured line with time, agent, tool, decision and reason. Requests refused
before the decision (bad JSON, oversized, wrong `Host`) are logged too.

**Why.** A deny that isn't logged is an attack nobody sees.

**In the lab.** `toolserver/audit.py` writes one JSON line per decision. Every
`POST /call` writes one line, including malformed ones, and every MCP
`tools/call` writes one line whatever the tool name.
Tests: `tests/test_toolserver_http.py::test_every_call_writes_exactly_one_audit_line`,
`tests/test_audit.py::test_every_gate_call_writes_exactly_one_line`,
`tests/test_mcp_server.py::test_any_tool_name_reaches_the_gate_and_is_logged`.
Partial because MCP `initialize`, `tools/list` and requests the MCP SDK refuses
before a tool call (including a foreign `Host`) write no line (D18), and a tool
that rejects its arguments after an allow is still logged as `allow`.

**How to check.** Count requests at the front end and lines in the log over the
same window. They must match.

### AUD-2 If the log cannot be written the call is denied

Status in the lab: **Met**

**Requirement.** The service fails closed: if it can't write the audit line, it
denies the call.

**Why.** Otherwise an attacker who fills the disk or breaks the log path gets
unlogged access.

**In the lab.** DECISIONS D8 and D12. The deny reason is `audit_unavailable`.
Tests: `tests/test_audit.py::test_allowed_call_is_denied_if_audit_cannot_be_written`,
`tests/test_toolserver_http.py::test_invalid_request_is_denied_with_audit_unavailable_if_audit_fails`.

**How to check.** Make the log path read-only and make an allowed call. It must
be denied.

### AUD-3 The log records only verified identities

Status in the lab: **Met**

**Requirement.** The log names an agent only after its credential verifies. When
verification fails, the agent field is empty, not the name the caller claimed.

**Why.** An unverified name is whatever the attacker typed. Logging it as fact
frames another agent.

**In the lab.** `toolserver/gate.py` logs `agent: null` for any token that
doesn't verify (DECISIONS D8).
Tests: `tests/test_audit.py::test_forged_token_does_not_log_claimed_agent`,
`tests/test_audit.py::test_expired_token_is_denied_and_logged_with_no_agent`.

**How to check.** Send a forged token that names a real agent. The log line
must not name it.

**Limit.** Because the issuer has no client authentication (AID-4), the agent
field means "the identity the token named", not "the process that called".

### AUD-4 Log lines cannot be forged and the agents cannot change the log

Status in the lab: **Partial**

**Requirement.** Attacker-chosen strings can't break a line or add a fake one.
Agents can't write to, edit or delete the log. The log is tamper-evident, for
example with each line carrying a hash of the one before, and is rotated and
kept for a set period.

**Why.** A rogue agent's first move after acting is to hide it.

**In the lab.** Lines are strict JSON with newlines escaped. In Docker the
agents mount the log volume read-only (`docker-compose.yml`).
Tests: `tests/test_audit.py::test_newline_in_tool_name_cannot_forge_a_line`,
`tests/test_audit.py::test_non_string_tool_is_logged_as_strict_json`.
Partial because the file is plain append-only: no hash chain, no rotation, and
its lock only covers threads in one process (NEXT.md).

**How to check.** Make a call whose tool name holds a newline and a fake JSON
line, then count lines. Try to write the log from an agent container.

### AUD-5 Each log line can be traced to the credential that made the call

Status in the lab: **Gap**

**Requirement.** Each line records the credential's unique id (`jti`), so an
investigation can tie every call to one token and see every other call that
token made.

**Why.** When a token leaks, the first question is "what else did it do".

**In the lab.** Not met. Tokens carry a `jti` (`issuer/issuer.py`), but the log
doesn't record it (NEXT.md).

**How to check.** Pick one log line and find every other line made with the
same token.

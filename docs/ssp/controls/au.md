# AU: Audit and Accountability

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### AU-2 Event Logging

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: AUD-1
POA&M: P-05

**Implementation.** The event the lab logs is the authorization decision on a
tool call. Every `POST /call` writes one line, including malformed and
oversized requests, and every MCP `tools/call` writes one line whatever the
tool name (`toolserver/audit.py`). That event was chosen because it is where an
agent's attempt to act is allowed or refused.

**Evidence.** `tests/test_toolserver_http.py::test_every_call_writes_exactly_one_audit_line`,
`tests/test_audit.py::test_every_gate_call_writes_exactly_one_line`,
`tests/test_mcp_server.py::test_any_tool_name_reaches_the_gate_and_is_logged`.

**Gap.** MCP `initialize`, `tools/list` and requests the MCP SDK refuses before
a tool call are not logged. Tool errors after an allow are not logged. The
issuer keeps no log of who asked for which token (P-05).

### AU-3 Content of Audit Records

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: AUD-1; AUD-3; AUD-5
POA&M: P-05; P-07

**Implementation.** Each line is one JSON object with the time, the agent, the
tool, the decision and the reason. The agent field is filled only after the
token verifies. For a forged or expired token it is null, so the log never
records a name the caller merely claimed (DECISIONS D8). Caller-chosen values
are cut to 128 characters with a `...(+N chars)` marker (red team F1).

**Evidence.** `tests/test_audit.py::test_forged_token_does_not_log_claimed_agent`,
`tests/test_audit.py::test_expired_token_is_denied_and_logged_with_no_agent`,
`tests/test_scan_findings.py::test_f1_long_tool_name_is_capped_in_the_audit_line`.

**Gap.** Lines don't record the token's `jti`, so calls can't be traced to one
token (P-07). Because the issuer has no client authentication, "agent" means
the identity the token named, not the process that called (P-01). Tool errors
after an allow are missing (P-05).

### AU-5 Response to Audit Logging Process Failures

Implementation status: **Implemented**
Origination: System specific
Standard controls: AUD-2

**Implementation.** The tool server fails closed. If an audit line can't be
written or flushed, the call is denied with the reason `audit_unavailable`
(DECISIONS D8, D12). That includes malformed requests whose line fails.

**Evidence.** `tests/test_audit.py::test_allowed_call_is_denied_if_audit_cannot_be_written`,
`tests/test_toolserver_http.py::test_invalid_request_is_denied_with_audit_unavailable_if_audit_fails`.

**Limit.** A denial caused by a failed write leaves no line, by definition.
Noticing it needs a heartbeat or log-volume check outside the server (NEXT.md).

### AU-9 Protection of Audit Information

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: AUD-4
POA&M: P-06

**Implementation.** Lines are strict JSON with control characters escaped, so a
tool name holding a newline can't forge a second line. In Compose the agents
mount the audit volume read-only (`docker-compose.yml`), so a fooled agent
can't edit the record of what it did.

**Evidence.** `tests/test_audit.py::test_newline_in_tool_name_cannot_forge_a_line`,
`tests/test_audit.py::test_non_string_tool_is_logged_as_strict_json`.

**Gap.** No hash chain, no rotation or retention, a lock that covers only one
process, and on kind the log is on an emptyDir that ends with the pod (P-06).

### AU-12 Audit Record Generation

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: AUD-1
POA&M: P-05

**Implementation.** The tool server generates the records itself, inside the
same function that makes the decision (`toolserver/gate.py` calling
`toolserver/audit.py`). Both front ends reach that function, so neither can
skip the record. The issuer generates none.

**Evidence.** `tests/test_audit.py::test_every_gate_call_writes_exactly_one_line`,
`tests/test_injection_cases.py::test_case_is_tried_and_blocked_end_to_end`.

**Gap.** As AU-2: MCP plumbing, tool errors and the issuer are not covered
(P-05).

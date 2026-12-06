# 4. Interfaces

How the issuer and tool server are exposed: request limits, where they listen,
and how they talk. Framework IDs are in [mapping.md](mapping.md#interfaces).

### IFC-1 Every request has a size limit and every caller has a rate limit

Status in the lab: **Partial**

**Requirement.** Every request has a size cap, checked before the body is read.
Every caller identity has a rate limit and a budget for paid calls (models,
external APIs).

**Why.** A fooled agent can loop, and an attacker can flood. Both cost money and
can take the service down for every other agent.

**In the lab.** Size is capped. Both front ends refuse a body over 16 KB
(`MAX_BODY_BYTES` in `toolserver/server.py`), and MCP also refuses a POST with no
`Content-Length`. The agent loop stops at a step limit (`agents/graph.py`).
Tests: `tests/test_toolserver_http.py::test_oversized_body_is_refused`,
`tests/test_mcp_server.py::test_request_without_content_length_is_refused_and_logged`,
`tests/test_agents.py::test_graph_stops_at_max_steps`.
The gap: no rate limit. An unauthenticated caller can still fill the disk
through the audit log (scan finding F1 in NEXT.md).

**How to check.** Send a body one byte over the cap, and send calls faster than
the rate limit. Both must be refused and logged.

### IFC-2 Services listen only where they must and check the Host header

Status in the lab: **Met**

**Requirement.** Services bind to localhost or a private network by default and
publish no ports they don't need. HTTP services check the `Host` header so a
web page can't reach them through DNS rebinding.

**Why.** A tool server on a developer laptop is reachable from every web page
that laptop opens, unless it checks who it thinks it is talking to.

**In the lab.** The issuer and tool server bind 127.0.0.1 by default. Compose
publishes no ports. MCP serves only allowed `Host` values (DECISIONS D18).
Tests: `tests/test_toolserver_http.py::test_server_binds_localhost_by_default`,
`tests/test_issuer_http.py::test_server_binds_localhost_by_default`,
`tests/test_injection_e2e.py::test_compose_publishes_no_ports_and_healthchecks_bypass_proxies`,
`tests/test_mcp_server.py::test_foreign_host_header_is_refused`.

**How to check.** Scan the host for listening ports, and send a tool call with a
foreign `Host` header.

### IFC-3 Traffic between components is encrypted and authenticated

Status in the lab: **Gap**

**Requirement.** Agents, the issuer and the tool server talk over TLS, and the
tool server fetches signing keys over an authenticated channel.

**Why.** Tokens in plain HTTP can be read and replayed by anything on the
network path, and a spoofed key endpoint lets an attacker mint valid tokens.

**In the lab.** Not met. Services talk plain HTTP on the compose network, and
the tool server fetches the JWKS over plain HTTP at startup (README known
limits). The planned fix is Cilium on Kubernetes in Phase 2.

**How to check.** Capture traffic between components. No token should be
readable.

### IFC-4 Tools that run code run in a sandbox

Status in the lab: **Not applicable**

**Requirement.** A tool that runs code or shell commands runs it in an isolated
sandbox with no credentials, no network by default and a time limit, and the
sandbox is thrown away after each run.

**Why.** Generated code is attacker-influenced code.

**In the lab.** No tool runs code (`toolserver/tools.py`). This control applies
when one is added.

**How to check.** From inside the sandbox, try to read the agent's token, reach
the network and outlive the time limit.

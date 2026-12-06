# SC: System and Communications Protection

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### SC-5 Denial-of-service Protection

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: IFC-1
POA&M: P-04

**Implementation.** Both front ends refuse a body over 16 KB before reading it
(`MAX_BODY_BYTES` in `toolserver/server.py`), and MCP refuses a POST with no
`Content-Length`. Caller-chosen values in the audit log are capped at 128
characters (red team F1). The agent loop stops at a step limit
(`agents/graph.py`). On kind every container has CPU and memory limits (D28).

**Evidence.** `tests/test_toolserver_http.py::test_oversized_body_is_refused`,
`tests/test_mcp_server.py::test_request_without_content_length_is_refused_and_logged`,
`tests/test_agents.py::test_graph_stops_at_max_steps`.

**Gap.** No rate limit per caller, so a flood of small requests can still fill
the disk through the log (P-04).

### SC-7 Boundary Protection

Implementation status: **Implemented**
Origination: Hybrid (the container network and, on kind, the Cilium CNI enforce the rules the lab writes)
Standard controls: IFC-2
POA&M: P-17

**Implementation.** The boundary is drawn in [system.md](../system.md#boundary).
The issuer and tool server bind 127.0.0.1 by default. Compose publishes no
ports. On kind, default-deny NetworkPolicies allow only the flows listed in the
[ports table](../system.md#ports-protocols-and-services), and only DNS leaves
the namespace. MCP serves only allowed `Host` values, which blocks DNS
rebinding from a browser (D18).

**Evidence.** `tests/test_toolserver_http.py::test_server_binds_localhost_by_default`,
`tests/test_injection_e2e.py::test_compose_publishes_no_ports_and_healthchecks_bypass_proxies`,
`tests/test_mcp_server.py::test_foreign_host_header_is_refused`,
`tests/test_k8s_manifests.py::test_only_dns_leaves_the_namespace`.

**Limit.** On kind, NetworkPolicy tells pods apart by a label that anyone who
can create pods in the namespace can set (P-17).

### SC-8 Transmission Confidentiality and Integrity

Implementation status: **Planned**
Origination: System specific
Standard controls: IFC-3
POA&M: P-03

**Implementation.** Not implemented. All traffic between agents, issuer and
tool server is plain HTTP, including the tool server's fetch of the issuer's
public keys.

**Evidence.** `docker-compose.yml` and `deploy/kubernetes/researcher-job.yaml` use
`http://` URLs.

**Gap.** Encrypted and authenticated traffic between pods (P-03).

### SC-12 Cryptographic Key Establishment and Management

Implementation status: **Implemented**
Origination: System specific
Standard controls: AID-3; AID-5
POA&M: P-19

**Implementation.** The issuer makes one RSA 2048 key pair in memory at startup
(`issuer/keys.py`), gives it a `kid`, and publishes only the public half at
`/.well-known/jwks.json`. The key is never written to disk, the repo or a
Kubernetes Secret (D28). The tool server refuses a JWKS entry that carries
private material or is malformed. Rotation is a restart.

**Evidence.** `tests/test_tokens.py::test_jwks_has_no_private_key_material`,
`tests/test_tokens.py::test_private_jwk_in_jwks_is_refused`,
`tests/test_k8s_manifests.py::test_no_secrets_and_no_rbac`.

**Limit.** A restart rotates the key and breaks every call until the tool
server restarts too (P-19).

### SC-13 Cryptographic Protection

Implementation status: **Partially implemented**
Origination: Inherited (PyJWT and the `cryptography` package)
Standard controls: AID-3
POA&M: P-20

**Implementation.** Tokens are signed and checked with RS256 only. The
verifier pins the algorithm, which refuses `alg: none` and HS256 key confusion
(D1).

**Evidence.** `tests/test_tokens.py::test_alg_none_is_rejected`,
`tests/test_tokens.py::test_tampered_payload_is_rejected`.

**Gap.** Status is set below the standard's Met rating on purpose: the
cryptography does not come from a FIPS 140 validated module, which a federal
deployment would normally need (P-20).

### SC-23 Session Authenticity

Implementation status: **Implemented**
Origination: System specific
Standard controls: AID-2
POA&M: P-07

**Implementation.** The lab has no sessions in the web sense. MCP runs
stateless, so every request carries its own token and is checked on its own
(D18): there is no session id to steal. Each token names its audience and
expires in 300 seconds, checked against the tool server's own clock with no
leeway (D5).

**Evidence.** `tests/test_tokens.py::test_wrong_audience_is_rejected`,
`tests/test_tokens.py::test_expired_token_is_rejected`.

**Limit.** A token can be replayed inside its lifetime (P-07).

### SC-39 Process Isolation

Implementation status: **Implemented**
Origination: Inherited (Docker and Kubernetes run each component as its own process in its own container)
Standard controls: IFC-4

**Implementation.** The standard rates IFC-4 (sandbox for tools that run code)
Not applicable, because no tool runs code. SC-39 itself still applies: the
issuer, the tool server and the agents run in separate containers, and on kind
in separate pods with their own ServiceAccounts, as uid 10001, with a read-only
root filesystem, all capabilities dropped and the RuntimeDefault seccomp
profile (D28). The issuer's key is only ever in the issuer's memory.

**Evidence.** `tests/test_k8s_manifests.py::test_pod_is_locked_down`,
`tests/test_k8s_manifests.py::test_each_workload_has_its_own_service_account`,
`tests/test_k8s_manifests.py::test_namespace_enforces_restricted_pod_security`.

**Limit.** The two agents share one container and process (D11).

# AC: Access Control

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### AC-2 Account Management

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: GOV-6
POA&M: P-13

**Implementation.** The lab's accounts are its two agents, `researcher` and
`writer`. Each exists in two places: `issuer/agents.py`, which decides whose
tokens the issuer will mint and with which scopes, and
`toolserver/policies/lab.cedar`, which decides what each agent may call. No
person has an account: the lab has no login and no human user of the services.
Adding or removing an agent is a code change that the lab owner reviews and
merges. The issuer refuses to mint for a name it doesn't know.

**Evidence.** `tests/test_issuer_http.py::test_unknown_or_bad_agent_gets_400`,
`tests/test_policy.py::test_researcher_cannot_publish`.

**Gap.** There is no written retirement checklist and no test that retires an
agent end to end (P-13).

### AC-2(3) Disable Accounts

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: GOV-4
POA&M: P-11

**Implementation.** An agent is disabled by removing its `permit` rule from
`toolserver/policies/lab.cedar`, which denies all of its calls, and by removing
it from `issuer/agents.py`, which stops new tokens. Tokens already issued expire
within 300 seconds.

**Evidence.** `tests/test_cedar_policy.py::test_gate_denies_when_the_policy_permits_nothing`.

**Gap.** The policy is read at startup, so disabling one agent restarts the
tool server and interrupts the other. A live token can't be revoked (P-11).

### AC-3 Access Enforcement

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: TAC-1; TAC-3; TAC-5
POA&M: P-09

**Implementation.** Every tool call, on both front ends (MCP at `/mcp` and
`POST /call`), goes through one function, `authorize_call` in
`toolserver/gate.py`. It verifies the token, then asks a Cedar policy
(`toolserver/policies/lab.cedar`) whether that agent may call that tool with
that scope. Cedar is deny by default. The gate then checks the scope again in
Python, so a call needs both the allowlist entry and the scope (DECISIONS D7,
D19). The policy is validated against
`toolserver/policies/lab.cedarschema.json`.

**Evidence.** `tests/test_cedar_policy.py::test_empty_policy_denies_everything`,
`tests/test_audit.py::test_scope_alone_does_not_grant_a_tool`,
`tests/test_audit.py::test_allowlisted_tool_without_scope_is_denied_and_logged`,
`tests/test_cedar_policy.py::test_policy_validates_against_its_schema`.

**Gap.** Enforcement is implemented. Change control over the policy file is
not: `toolserver/policies/` is not in CODEOWNERS, and no ruleset on main makes
GitHub enforce code owner review yet (P-09).

### AC-3(2) Dual Authorization

Implementation status: **Planned**
Origination: System specific
Standard controls: TAC-7
POA&M: P-02

**Implementation.** Not implemented. The one high-impact action, `publish`,
runs as soon as the gate allows the writer's call. No person approves it, and
nothing checks where its content came from. Red team finding RT-01 showed the
writer publishing a poisoned title it was handed.

**Evidence.** `tests/test_red_team_findings.py::test_rt01_fixed_poisoned_title_never_reaches_the_writer`
shows the handoff fix that narrowed RT-01. It is not a second authorization.

**Gap.** A named person's approval before publish, written to the audit log
(P-02).

### AC-4 Information Flow Enforcement

Implementation status: **Partially implemented**
Origination: Hybrid (network flows inherited from the container network and, on kind, the Cilium CNI)
Standard controls: UCH-2
POA&M: P-02

**Implementation.** Two kinds of flow are controlled.

Between agents: the researcher hands the writer only doc ids that fully match
`[a-z0-9][a-z0-9_-]{0,63}`, deduplicated, never titles or text
(`agents/demo.py`, `handoff_ids`, DECISIONS D22). The tool server holds the same
pattern and refuses to start if a corpus file's id falls outside it (D23).

Between components on kind: default-deny NetworkPolicies in both directions,
then only agents to issuer:8001 and toolserver:8003, toolserver to issuer:8001,
and DNS to kube-dns for those two. The issuer has no egress
(`deploy/kubernetes/networkpolicies.yaml`, D28). In Compose the services share
one private network with no published ports.

**Evidence.** `tests/test_red_team_findings.py::test_rt01_handoff_drops_ids_outside_the_pattern`,
`tests/test_scan_findings.py::test_handoff_and_server_share_one_pattern`,
`tests/test_k8s_manifests.py::test_default_deny_covers_every_pod_both_ways`,
`tests/test_k8s_manifests.py::test_issuer_gets_no_egress_at_all`.

**Gap.** Up to 64 characters of a corpus file name still reach a published
post (P-02).

### AC-6 Least Privilege

Implementation status: **Implemented**
Origination: System specific
Standard controls: TAC-2; TAC-3; TAC-6

**Implementation.** Reading and writing are split across the two agents. The
researcher may call `search_docs` and `read_doc`; the writer may call only
`publish`. Each agent's token carries only its own scope (`issuer/agents.py`),
and MCP `tools/list` shows each agent only its own tools
(`toolserver/mcp_server.py`, D18). On kind, no workload gets RBAC or a
Kubernetes API token, because the lab never calls the API (D28).

**Evidence.** `tests/test_policy.py::test_researcher_cannot_publish`,
`tests/test_policy.py::test_writer_cannot_read`,
`tests/test_mcp_server.py::test_tool_list_shows_only_the_callers_tools`,
`tests/test_k8s_manifests.py::test_no_secrets_and_no_rbac`.

### AC-24 Access Control Decisions

Implementation status: **Implemented**
Origination: System specific
Standard controls: TAC-1

**Implementation.** Access decisions are made in one place, outside the model:
the tool server's gate (`toolserver/gate.py`), backed by the Cedar policy.
Neither agent nor its prompt can reach that decision. Unknown agents and tool
names are denied before Cedar is asked, so attacker-chosen names never become
policy input (D19). Every decision, allow or deny, writes one audit line with
its reason.

**Evidence.** `tests/test_audit.py::test_injected_publish_by_researcher_is_denied_and_logged`,
`tests/test_mcp_server.py::test_researcher_publish_is_denied_and_logged`,
`tests/test_cedar_policy.py::test_names_never_become_cedar_syntax`.

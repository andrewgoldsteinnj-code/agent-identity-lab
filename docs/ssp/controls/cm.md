# CM: Configuration Management

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### CM-3 Configuration Change Control

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: TAC-5; BLD-3
POA&M: P-09

**Implementation.** Every change is made on a feature branch and goes in through
a pull request that the lab owner reviews and merges by hand (CLAUDE.md). Every
new dependency or tool needs the owner's approval, recorded in DECISIONS.md with
the reason (for example D18, D19, D20). CODEOWNERS names the owner for
`.github/`, `tests/` and `THREAT_MODEL.md`. Push deny rules in
`.claude/settings.json` stop Claude Code pushing to main.

**Evidence.** `tests/test_repo_hygiene.py::test_codeowners_covers_workflows_tests_and_threat_model`,
`tests/test_repo_hygiene.py::test_every_requirement_is_in_the_lockfile_at_the_same_version`.

**Gap.** The access policy is not under CODEOWNERS, and GitHub does not enforce
CODEOWNERS until a ruleset on main requires it, which waits for the repo to go
public (D15, P-09).

### CM-7 Least Functionality

Implementation status: **Implemented**
Origination: System specific
Standard controls: TAC-6

**Implementation.** The tool server offers three tools, none of which runs code
(`toolserver/tools.py`). Each agent sees only its own tools. The issuer serves
three routes. On kind, the tool server's `/call` port (8002) has no Service and
no allowed client; it stays up only for the readiness probe, and the
containers run with all capabilities dropped (D28).

**Evidence.** `tests/test_mcp_server.py::test_tool_list_shows_only_the_callers_tools`,
`tests/test_issuer_http.py::test_unknown_path_gets_404`,
`tests/test_k8s_manifests.py::test_toolserver_call_port_is_not_exposed`.

### CM-8 System Component Inventory

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: BLD-4; GOV-1
POA&M: P-10; P-16

**Implementation.** The component inventory is in
[system.md](../system.md#components). Software is inventoried by
`requirements-lock.txt` (exact versions), and the shared pipeline writes a
CycloneDX SBOM as a build artifact (D26). The agent inventory is
`issuer/agents.py`: the issuer mints only for agents listed there.

**Evidence.** `tests/test_ssp.py::test_every_deployed_port_is_in_the_ports_table`,
`tests/test_repo_hygiene.py::test_every_requirement_is_in_the_lockfile_at_the_same_version`.

**Gap.** No intake record per agent (P-10). No AI bill of materials, because
no model is wired in yet (P-16).

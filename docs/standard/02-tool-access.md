# 2. Tool access

The model decides what to try. A separate gate decides what is allowed. This
page is the core of the standard. Framework IDs are in
[mapping.md](mapping.md#tool-access).

### TAC-1 Tool calls are authorized outside the model and denied by default

Status in the lab: **Met**

**Requirement.** Every tool call goes through one authorization check that runs
in the tool server, not in the agent or its prompt. A call that no rule allows
is denied.

**Why.** A model can be talked into anything. A check the model can't reach
still holds when it is.

**In the lab.** `toolserver/gate.py` (`authorize_call`) runs for every call on
both front ends, MCP and `POST /call`. The rules are a Cedar policy, which is
deny by default (`toolserver/policies/lab.cedar`, DECISIONS D19).
Tests: `tests/test_cedar_policy.py::test_empty_policy_denies_everything`,
`tests/test_audit.py::test_injected_publish_by_researcher_is_denied_and_logged`,
`tests/test_mcp_server.py::test_researcher_publish_is_denied_and_logged`.

**How to check.** Remove every rule from the policy. Every call must be denied.

### TAC-2 Each agent gets only the tools its task needs

Status in the lab: **Met**

**Requirement.** Each agent's allowlist names only the tools its task needs.
Reading and writing are split across agents where the task allows it.

**Why.** An agent that is fooled can only do what it is allowed to do.

**In the lab.** The researcher may `search_docs` and `read_doc`; the writer may
only `publish`.
Tests: `tests/test_policy.py::test_researcher_cannot_publish`,
`tests/test_policy.py::test_writer_cannot_read`.

**How to check.** For each agent, compare the allowlist with the task in its
intake record. Every tool needs a reason.

### TAC-3 A call needs both the allowlist entry and the token scope

Status in the lab: **Met**

**Requirement.** A call is allowed only when the agent is on the tool's
allowlist and its credential carries the scope the tool needs.

**Why.** Two independent checks mean a mistake in one (a wrong scope in a
token, a loose policy rule) doesn't open the tool on its own.

**In the lab.** DECISIONS D7. Cedar checks both together, and the gate checks
the scope again in Python.
Tests: `tests/test_audit.py::test_scope_alone_does_not_grant_a_tool`,
`tests/test_audit.py::test_allowlisted_tool_without_scope_is_denied_and_logged`,
`tests/test_cedar_policy.py::test_cedar_checks_allowlist_and_scope_together`.

**How to check.** Call an allowed tool with a token that lacks the scope, and
call a tool off the allowlist with a token that has the scope. Both must be
denied.

### TAC-4 Tool names match exactly and unknown names are denied

Status in the lab: **Met**

**Requirement.** Tool and agent names are matched exactly, with no case folding
or Unicode normalisation. A name that isn't registered is denied before it
reaches the policy engine.

**Why.** Look-alike names (`Publish`, `publish` with a zero-width space, a
Cyrillic letter) are a cheap way past a loose match.

**In the lab.** Attack cases 05 to 08 in `attacks/cases/` try a case variant, a
zero-width name, a homoglyph and an unknown tool. All are denied as
`unknown_tool`. Attacker-chosen names never reach Cedar (D19).
Tests: `tests/test_policy.py::test_tool_match_is_exact`,
`tests/test_cedar_policy.py::test_names_never_become_cedar_syntax`,
`tests/test_injection_cases.py::test_case_is_tried_and_blocked_end_to_end`.

**How to check.** Call `Publish`, `publish` plus U+200B, and a made-up tool.
All must be denied.

### TAC-5 Access rules live in one policy file that is validated and tested and owner-reviewed

Status in the lab: **Partial**

**Requirement.** Who may call what is written in one policy file. The file is
checked against a schema and covered by tests, and a change to it needs the
owner's review.

**Why.** Access rules scattered through code drift, and nobody can review what
they can't find.

**In the lab.** `toolserver/policies/lab.cedar` is the one place, and
`policy.AGENT_TOOLS` is derived from it. It is validated against
`toolserver/policies/lab.cedarschema.json`.
Test: `tests/test_cedar_policy.py::test_policy_validates_against_its_schema`.
The gap: `.github/CODEOWNERS` covers `.github/`, `tests/` and `THREAT_MODEL.md`,
but not `toolserver/policies/`. GitHub also only enforces CODEOWNERS once a
ruleset on main requires it (D15).

**How to check.** Change the policy on a branch. The change should need the
owner's approval before merge.

### TAC-6 Agents see only the tools they may call

Status in the lab: **Met**

**Requirement.** When an agent lists tools, it sees only its own.

**Why.** A tool list is a map for an attacker. Hiding tools an agent can't
use also keeps the model from planning around them.

**In the lab.** MCP `tools/list` is filtered by the caller's verified identity
(`toolserver/mcp_server.py`, D18).
Test: `tests/test_mcp_server.py::test_tool_list_shows_only_the_callers_tools`.

**How to check.** List tools with each agent's token and compare with its
allowlist.

### TAC-7 High-impact actions need a human approval or a provenance check

Status in the lab: **Gap**

**Requirement.** An action that is hard to undo or reaches outside the system
(publishing, sending, paying, deleting) waits for a person to approve it, or
for a check that its content came from a trusted source.

**Why.** The gate answers "may this agent call this tool". It can't answer
"should this content go out". When the right agent is fooled into a harmful
but allowed call, only a person or a provenance check stops it.

**In the lab.** Not met. The writer publishes with no approval step. Red team
finding RT-01 showed this: a poisoned title was published by an agent allowed
to publish. The fix narrowed the handoff (UCH-2) but left a small residual
(DECISIONS D22, NEXT.md).

**How to check.** Have the agent attempt a high-impact action. It must stop and
wait until a named person approves, and the approval must be in the log.

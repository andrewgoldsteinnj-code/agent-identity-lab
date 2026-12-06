# 8. Governance

Who decides an agent may exist, what it may touch, and how it is switched off.
The intake process these controls describe is walked through end to end in
[intake-walkthrough.md](intake-walkthrough.md). Framework IDs are in
[mapping.md](mapping.md#governance).

### GOV-1 Every agent use case goes through intake and into an inventory before it gets a credential

Status in the lab: **Partial**

**Requirement.** A new agent use case starts with an intake record: purpose,
owner, data it touches, tools it needs, who its output reaches. It goes into the
agent inventory, and the issuer refuses to mint credentials for an agent that
isn't there.

**Why.** Agents nobody registered can't be reviewed, monitored or switched off.

**In the lab.** The issuer only mints tokens for agents in `issuer/agents.py`,
which acts as the inventory.
Test: `tests/test_issuer_http.py::test_unknown_or_bad_agent_gets_400`.
Partial because there is no intake record per agent. SPEC.md describes both
agents, but not in the intake form's terms.

**How to check.** Compare the inventory with the issuer's agent list and with
the identities seen in the audit log over a month.

### GOV-2 Each agent has a named owner and a risk tier and a recorded approval

Status in the lab: **Partial**

**Requirement.** Each agent has one named owner who answers for it, a risk tier
from the intake rubric, and a recorded approval that lists its conditions and
the residual risks someone accepted.

**Why.** Approval without an owner turns into nobody's job.

**In the lab.** Andrew is the owner and approves every change (CLAUDE.md), and
design choices are recorded in DECISIONS.md. Partial because the agents have no
risk tier or approval record of their own.

**How to check.** For each agent in the inventory, find its owner, tier and
approval record. None may be blank.

**Risk tiers used by this standard.** Assign the highest tier any answer
reaches.

| Tier | When | Review needed |
|---|---|---|
| 1 Low | Reads only, internal or public data, output goes to the person who asked | Owner checklist against this standard |
| 2 Medium | Writes inside one system, or reads confidential data, or output reaches other staff | Security review of the design and the control checklist |
| 3 High | Acts outside the organization, moves money, changes access, reads regulated or client data, or acts without a person in the loop | Tier 2, plus threat model, red team before go-live, human approval on high-impact actions (TAC-7), and sign-off from the risk owner |

### GOV-3 A threat model exists before the build and changes with the system

Status in the lab: **Met**

**Requirement.** A threat model names assets, trust boundaries and threats
before the build starts. Each covered threat points to the code and the test
that handle it. It is updated when a tool, model, data source or front end is
added.

**Why.** Controls chosen without a threat model cover what was easy, not what
matters.

**In the lab.** `THREAT_MODEL.md` cites the code and tests for each threat,
and changes to it need the owner's review under `.github/CODEOWNERS`. The red
team plan (`reports/red-team-plan.md`) maps attacks to the OWASP lists.

**How to check.** Pick the newest tool. It should appear in the threat model.

### GOV-4 An agent can be cut off within minutes

Status in the lab: **Partial**

**Requirement.** The owner or the on-call responder can stop one agent's access
within 15 minutes without stopping the others, and the steps are written down.

**Why.** When an agent misbehaves, waiting for a deploy is too slow.

**In the lab.** Removing an agent's `permit` from `toolserver/policies/lab.cedar`
denies all its calls, and its tokens expire within 5 minutes.
Test: `tests/test_cedar_policy.py::test_gate_denies_when_the_policy_permits_nothing`.
Partial because the policy is read at startup (`toolserver/policy.py`), so the
tool server must restart, and there is no way to revoke one live token.

**How to check.** Time it: from the decision to cut off one agent until its
next call is denied.

### GOV-5 Agent incidents have a runbook and a practised response

Status in the lab: **Partial**

**Requirement.** There is a runbook for agent incidents (fooled agent, leaked
token, rogue agent) that names who decides, how to cut access (GOV-4), what to
preserve from the log, and who to tell. It is practised at least once a year.

**Why.** Agent incidents look new to responders. A first run in a tabletop is
cheaper than a first run for real.

**In the lab.** Partial. A separate repo, AI Incident Tabletop Pack, has an
agent incident runbook and scenarios, but they are not yet tied to this lab's
log format or cut-off steps.

**How to check.** Run one tabletop scenario against the lab and time each step.

### GOV-6 Retiring an agent removes its credentials and access and anything it created

Status in the lab: **Partial**

**Requirement.** Retiring an agent removes it from the inventory and the issuer,
removes its policy rules, and deletes or hands over anything it created
(scheduled jobs, API keys, files, webhooks). The log is kept for its retention
period.

**Why.** Leftover credentials and resources outlive the agent that made them,
and nobody watches them.

**In the lab.** Removing an agent means deleting it from `issuer/agents.py` and
its rule from `toolserver/policies/lab.cedar`. Lab agents create nothing that
outlives the tool server (the outbox is in memory). Partial because there is no
written retirement checklist and no test of the steps.

**How to check.** Retire an agent on a branch. Its token request and its calls
must both be denied, and the inventory must no longer list it.

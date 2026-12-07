# 6. Build and supply chain

What goes into the agent system, and how the pipeline that builds it is
locked down. Framework IDs are in
[mapping.md](mapping.md#build-and-supply-chain).

### BLD-1 Dependencies are locked and scanned and fixable high or critical findings block the merge

Status in the lab: **Met**

**Requirement.** Every dependency is pinned to an exact version in a lockfile,
and CI installs from it. A vulnerability scan runs on every change. A high or
critical finding with a fixed release blocks the merge; anything the scanner
can't read also blocks.

**Why.** Agent frameworks pull in large dependency trees, and a poisoned
package runs with the agent's credentials.

**In the lab.** `requirements-lock.txt`, scanned by OSV-Scanner in the shared
appsec-pipeline workflow, which holds the threshold and its tests since Dec 6
(DECISIONS D13, D14, D26). Dependabot watches pip, Actions and Docker.
Tests: `tests/test_repo_hygiene.py::test_every_requirement_is_in_the_lockfile_at_the_same_version`,
`tests/test_repo_hygiene.py::test_ci_installs_from_the_lockfile`,
`tests/test_repo_hygiene.py::test_ci_runs_the_shared_appsec_pipeline_on_the_lockfile`.

**How to check.** Add a package with a known high finding on a branch. CI must
fail.

### BLD-2 CI runs with least privilege and scans for secrets and code flaws

Status in the lab: **Met**

**Requirement.** CI uses a read-only token, pins every third-party action to a
commit SHA, and runs a secret scan and a static analysis scan on every change.

**Why.** A CI job with write access and a floating action tag is a supply chain
attack waiting for one compromised maintainer.

**In the lab.** `.github/workflows/ci.yml` calls the shared appsec-pipeline
workflow, pinned to a commit, which runs gitleaks, OSV-Scanner and Semgrep, with
a read-only token and SHA-pinned actions (DECISIONS D2, D13, D20, D26).
Tests: `tests/test_repo_hygiene.py::test_every_action_is_pinned_to_a_commit_sha`,
`tests/test_repo_hygiene.py::test_workflow_token_is_read_only`,
`tests/test_repo_hygiene.py::test_ci_runs_the_shared_appsec_pipeline_on_the_lockfile`.

**How to check.** Read the workflow permissions and action references. Every
`uses:` line must end in a 40-character SHA.

**Limit.** Semgrep's rule packs are fetched at run time and are not pinned
(D20). The shared AppSec workflow is a separate public repo, pinned by commit,
so a change there reaches this repo only when the pin is updated.

### BLD-3 Every new dependency or tool is approved by the owner and recorded

Status in the lab: **Met**

**Requirement.** Adding a package, scanner, model provider or MCP server needs
the owner's approval, recorded with the reason and the alternatives considered.

**Why.** Each new component is a new party the agent trusts. Someone should
decide that on purpose.

**In the lab.** CLAUDE.md requires it. The `mcp` package, `cedarpy` and Semgrep
were each approved and recorded (DECISIONS D18, D19, D20). SECURITY.md carries a
dependency checklist.

**How to check.** Every entry in `requirements.txt` that came after v0 should
have a DECISIONS entry.

### BLD-4 Models and agent configs are listed in an AI bill of materials

Status in the lab: **Not applicable**

**Requirement.** Each deployed agent has an AI bill of materials: model and
version, provider, system prompt version, tools and their MCP servers, data
sources and their owners.

**Why.** When a model or tool turns out to be compromised or wrong, you need to
know in minutes which agents use it.

**In the lab.** No real model is wired up (DECISIONS D10). The software bill of
materials is the lockfile. The agents' tools are listed in
`toolserver/policy.py`. This control applies when a model is added.

**How to check.** For one agent, produce its bill of materials and confirm every
entry against what is running.

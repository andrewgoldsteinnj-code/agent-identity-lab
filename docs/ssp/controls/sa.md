# SA: System and Services Acquisition

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### SA-11 Developer Testing and Evaluation

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: BLD-2; TST-1; TST-2; TST-4
POA&M: P-08; P-15; P-18

**Implementation.** The test suite runs before every pull request (a Stop hook
runs `pytest -q`). Security tests come from the threat model, and each
technical control in the standard cites a test that fails when the control is
removed; that was checked by breaking the server on purpose (D16). Prompt
injection cases run against the real services over both front ends. Static
analysis (Semgrep) and secret scanning (gitleaks) run in the shared pipeline.

**Evidence.** `tests/test_standard.py::test_cited_tests_exist`,
`tests/test_injection_cases.py::test_case_is_tried_and_blocked_end_to_end`,
`tests/test_repo_hygiene.py::test_ci_runs_the_shared_appsec_pipeline_on_the_lockfile`.

**Gap.** No real model has been tested (P-08). Semgrep's rule packs are not
pinned (P-15). CI runs on GitHub for every pull request. The shared scan workflow is pinned by hand (P-18).

### SA-15 Development Process, Standards, and Tools

Implementation status: **Implemented**
Origination: System specific
Standard controls: BLD-2
POA&M: P-15

**Implementation.** The development process is written in CLAUDE.md: feature
branch, draft pull request, tests pass before finishing, owner reviews and
merges, new tools need approval. The CI workflow uses a read-only token and
pins every action to a commit SHA. Development tools are pinned
(`requirements-dev.txt`). The lab is built with Claude Code, and every change
is reviewed by the owner.

**Evidence.** `tests/test_repo_hygiene.py::test_every_action_is_pinned_to_a_commit_sha`,
`tests/test_repo_hygiene.py::test_workflow_token_is_read_only`,
`tests/test_repo_hygiene.py::test_dev_requirements_are_pinned`.

**Limit.** The Semgrep rule packs are fetched at run time (P-15).

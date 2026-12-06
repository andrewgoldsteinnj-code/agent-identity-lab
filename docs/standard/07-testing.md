# 7. Testing

A control only counts if a test shows it working. Framework IDs are in
[mapping.md](mapping.md#testing).

### TST-1 Each control has a test that fails if the control is removed

Status in the lab: **Met**

**Requirement.** Each technical control has at least one test that fails when
the control is removed or loosened. Security tests are written from the threat
model, and are seen failing before the code that passes them.

**Why.** A test that still passes with the control removed proves nothing.
Scanners mostly miss a missing check.

**In the lab.** Every Met control in this standard cites its tests, except the
two process controls BLD-3 and GOV-3, and `tests/test_standard.py` checks that
each cited test exists
(`tests/test_standard.py::test_cited_tests_exist`). The lab checks its
tests by breaking the server on purpose (DECISIONS D16: letting the researcher
publish failed 17 tests) and by mutation checks (PROGRESS.md, RT-01: going back
to passing titles failed 7 tests).

**How to check.** Pick a control, remove it on a branch, and run the tests.
At least one must fail.

**Limit.** This is a point-in-time check, done by hand. No mutation testing
tool runs in CI.

### TST-2 Prompt injection cases run on every change over every front end

Status in the lab: **Met**

**Requirement.** A library of prompt injection cases runs in CI on every change,
against the real services, through every way an agent can call a tool.

**Why.** Injection is the attack most likely to reach the gate. A new front end
or a refactor can quietly skip the check.

**In the lab.** Thirteen cases in `attacks/cases/`, each run alone against a
real issuer and tool server on 127.0.0.1, over both MCP and `POST /call`
(DECISIONS D16). Each test first confirms the stand-in really made the attack
call, so a case can't pass by testing nothing.
Tests: `tests/test_injection_cases.py::test_there_are_at_least_ten_cases`,
`tests/test_injection_cases.py::test_case_is_tried_and_blocked_end_to_end`.

**How to check.** Add a front end without wiring it to the gate. The cases must
fail.

### TST-3 An open finding has a test that shows the attack working

Status in the lab: **Met**

**Requirement.** Every red team finding that isn't fixed yet has a test that
passes while the attack works. It is not skipped or marked expected-to-fail.
The fix turns the same test around.

**Why.** It keeps open findings visible and rerunnable, and stops a fix from
being claimed without proof.

**In the lab.** DECISIONS D21. RT-02 is open with a working reproducer; RT-01
was turned around when it was fixed.
Tests: `tests/test_red_team_findings.py::test_rt02_open_any_caller_can_mint_a_writer_token_and_publish`,
`tests/test_red_team_findings.py::test_rt01_fixed_poisoned_title_never_reaches_the_writer`.

**How to check.** For each open finding in the red team report, find its
reproducer and run it.

### TST-4 Attack success is measured against a real model

Status in the lab: **Gap**

**Requirement.** Before approval and after each model change, the injection
library runs against the real model the agent will use, and the attack success
rate is recorded next to the false alarm rate.

**Why.** The gate limits the damage. How often the model is fooled still
matters for how often the gate has to hold, and for user-facing harm the gate
can't see.

**In the lab.** Not met. The lab runs a scripted stand-in (DECISIONS D10).
Promptfoo regression tests (plan 1A3) and the eval harness (Phase 3) are the
planned fix.

**How to check.** Read the latest eval run for the model version in
production.

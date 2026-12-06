# IR: Incident Response

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### IR-4 Incident Handling

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: GOV-4; GOV-5
POA&M: P-11; P-12

**Implementation.** Detection: Sigma rules in `detections/` read the lab's
audit log and fire on samples made by running the lab's own attack cases (D27).
Containment: an agent is cut off by removing its Cedar rule, and its tokens
expire within 5 minutes. The record: the audit log names only verified agents,
so it can be used as evidence.

**Evidence.** `tests/test_detections.py`,
`tests/test_cedar_policy.py::test_gate_denies_when_the_policy_permits_nothing`.

**Gap.** Containment needs a tool server restart and can't revoke a live token
(P-11). The runbook is not tied to this lab and has not been exercised against
it (P-12).

### IR-8 Incident Response Plan

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: GOV-5
POA&M: P-12

**Implementation.** A separate repo, AI Incident Tabletop Pack, has an agent
incident runbook and scenarios (fooled agent, leaked token, rogue agent). The
lab owner is the only responder.

**Evidence.** `docs/standard/08-governance.md` (GOV-5).

**Gap.** The plan does not use this lab's log format or cut-off steps, and no
exercise has been run (P-12).

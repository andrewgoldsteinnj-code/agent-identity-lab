# CA: Assessment, Authorization, and Monitoring

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### CA-5 Plan of Action and Milestones

Implementation status: **Implemented**
Origination: System specific
Standard controls: TST-3

**Implementation.** [poam.md](../poam.md), built from `docs/ssp/poam.csv`, is
the plan of action. It has a row for every Partial or Gap control in the
standard, every open red team finding and every accepted risk in SECURITY.md.
Each row names its milestone as a measure ("done when"), not a date, because
the lab's plan runs on measures. Open red team findings also keep a test that
passes while the attack works, and the fix turns that test around (DECISIONS
D21). `tests/test_ssp.py` fails if a weakness in the standard has no row.

**Evidence.** `tests/test_red_team_findings.py::test_rt02_open_any_caller_can_mint_a_writer_token_and_publish`,
`tests/test_ssp.py::test_every_partial_or_gap_standard_control_has_a_poam_row`.

### CA-6 Authorization

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: GOV-2
POA&M: P-10

**Implementation.** Nobody has authorized this system to operate. It is a lab,
and this package is practice. What exists: the lab owner approves every change
and every new dependency, and records the reasons in DECISIONS.md. Residual
risks the owner accepted are marked "Risk accepted" in the POA&M with the
reason.

**Evidence.** DECISIONS.md (owner approvals, for example D18, D19, D20),
[poam.md](../poam.md).

**Gap.** No authorization decision document, and no per-agent approval record
(P-10).

### CA-8 Penetration Testing

Implementation status: **Implemented**
Origination: System specific
Standard controls: TST-2

**Implementation.** The lab is attacked on every change. Thirteen prompt
injection cases in `attacks/cases/` each run alone against a real issuer and
tool server on 127.0.0.1, over MCP and `POST /call`, and each test first checks
that the fooled agent really made the attack call (D16). A red team plan and
report (`reports/red-team-plan.md`, `reports/red-team-report.md`) map attacks
to the OWASP lists and record findings RT-01, RT-02 and F1 to F3.

**Evidence.** `tests/test_injection_cases.py::test_there_are_at_least_ten_cases`,
`tests/test_injection_cases.py::test_case_is_tried_and_blocked_end_to_end`.

**Limit.** The testing is done by the team that built the lab. Nobody
independent has tested it.

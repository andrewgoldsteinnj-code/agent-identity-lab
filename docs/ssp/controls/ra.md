# RA: Risk Assessment

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### RA-3 Risk Assessment

Implementation status: **Implemented**
Origination: System specific
Standard controls: GOV-3

**Implementation.** `THREAT_MODEL.md` names the assets, trust boundaries and
threats, and points each covered threat to the code and the test that handle
it. It was written before the build and changes with it, and changes to it need
the owner's review under CODEOWNERS. The red team plan
(`reports/red-team-plan.md`) maps attacks to the OWASP lists. Risk ratings in
the POA&M are judgments of the risk if the lab were deployed as it is.

**Evidence.** `tests/test_repo_hygiene.py::test_codeowners_covers_workflows_tests_and_threat_model`.

### RA-5 Vulnerability Monitoring and Scanning

Implementation status: **Partially implemented**
Origination: Hybrid (scanning runs in the shared appsec-pipeline workflow)
Standard controls: BLD-1
POA&M: P-14; P-18

**Implementation.** CI calls the shared appsec-pipeline workflow, pinned to a
commit, which runs gitleaks, OSV-Scanner on `requirements-lock.txt` and Semgrep
on every change (D26). High or critical findings with a fixed release block the
merge, and so does a report the gate can't read (D14). Dependabot watches pip,
Actions and Docker. Findings that don't block go on SECURITY.md's known-issues
list.

**Evidence.** `tests/test_repo_hygiene.py::test_ci_runs_the_shared_appsec_pipeline_on_the_lockfile`,
`tests/test_repo_hygiene.py::test_dependabot_watches_pip_and_actions`.

**Gap.** Status is set below the standard's Met rating on purpose: GitHub
Actions is blocked by billing, so the scans run locally for now (P-18, deferred by the owner).
Advisories in CI and test tooling are accepted (P-14).

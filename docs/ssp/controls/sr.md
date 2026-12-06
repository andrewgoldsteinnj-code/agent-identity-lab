# SR: Supply Chain Risk Management

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### SR-3 Supply Chain Controls and Processes

Implementation status: **Implemented**
Origination: System specific
Standard controls: BLD-1; BLD-3
POA&M: P-14; P-16

**Implementation.** Every new package or tool needs the owner's approval,
recorded with the reason and the alternatives (DECISIONS D18, D19, D20, and the
checklist in SECURITY.md). The lockfile pins every dependency, CI installs from
it, and OSV-Scanner checks it on every change. Dependabot proposes updates.
Tools that only test the lab (Semgrep, Promptfoo) are kept out of the lab's
install set and image.

**Evidence.** `tests/test_repo_hygiene.py::test_every_requirement_is_in_the_lockfile_at_the_same_version`,
`tests/test_repo_hygiene.py::test_ci_installs_from_the_lockfile`.

**Limit.** Accepted advisories in test tooling (P-14), and integrity rests on
version pins, not hashes or signatures (P-16).

### SR-4 Provenance

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: BLD-4
POA&M: P-16

**Implementation.** The standard rates BLD-4 (AI bill of materials) Not
applicable because no model is wired in. For software, provenance is the git
history, the lockfile and the CycloneDX SBOM the shared pipeline writes (D26).

**Evidence.** `tests/test_repo_hygiene.py::test_ci_runs_the_shared_appsec_pipeline_on_the_lockfile`.

**Gap.** No signed provenance for the image, and no AI bill of materials yet
(P-16).

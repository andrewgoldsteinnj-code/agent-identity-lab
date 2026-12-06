# SI: System and Information Integrity

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### SI-7 Software, Firmware, and Information Integrity

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: UCH-4
POA&M: P-16

**Implementation.** The standard maps SI-7 to UCH-4 (agent memory), which is
Not applicable because the agents keep no memory between runs. Software
integrity still applies here: dependencies are pinned to exact versions in
`requirements-lock.txt`, CI actions are pinned to commit SHAs, and the shared
pipeline runs its scanners as checksum-verified binaries or digest-pinned
images (D2, D26).

**Evidence.** `tests/test_repo_hygiene.py::test_every_action_is_pinned_to_a_commit_sha`,
`tests/test_repo_hygiene.py::test_ci_installs_from_the_lockfile`.

**Gap.** The base image is pinned by tag, installs don't check hashes, and the
image is not signed (P-16).

### SI-10 Information Input Validation

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: TAC-4; UCH-1; UCH-2
POA&M: P-02

**Implementation.** The tool server treats everything in a request as untrusted
until the token verifies. Tool and agent names must match a registered name
exactly; anything else is `unknown_tool` and never reaches Cedar (D19). Any
error while reading or parsing a `/call` body is a logged `invalid_request`
(D12). Document text is assumed to carry injections: the stand-in model obeys
them on purpose, and the gate is what stops the call (D10). Doc ids handed
between agents must match a strict pattern (D22, D23).

**Evidence.** `tests/test_policy.py::test_tool_match_is_exact`,
`tests/test_injection_cases.py::test_case_is_tried_and_blocked_end_to_end`,
`tests/test_red_team_findings.py::test_rt01_handoff_drops_ids_outside_the_pattern`.

**Gap.** Validation can't judge whether allowed content should be published
(P-02).

### SI-15 Information Output Filtering

Implementation status: **Implemented**
Origination: System specific
Standard controls: UCH-3

**Implementation.** The replay page (`docs/replay.html`, built by
`replay/build.py`) keeps log data in a JSON block with `<`, `>` and `&`
escaped, writes to the page only with `textContent`, and allows only its own
hashed script through a CSP (D17). The tool server's console line escapes
control characters and non-ASCII and caps the value (red team F2).

**Evidence.** `tests/test_replay.py::test_hostile_strings_cannot_break_out_of_the_data_block`,
`tests/test_replay.py::test_rendering_uses_text_only_dom_writes`,
`tests/test_scan_findings.py::test_f2_console_line_escapes_control_characters`.

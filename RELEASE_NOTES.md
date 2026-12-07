# Release notes

## v0.1 (tagged Dec 5, 2026; repo made public Dec 7)

The first release: one agent that can only use the tools it is allowed to, and
a page that shows when it was stopped. Tag `v0.1` is on main at f348f5c (the
merge of PR #20, which only changed these notes; the code is the same as the
PR #16 merge, 4f98844). The repo was private when v0.1 was first tagged. It was
republished on Dec 7 with its history cleaned of personal details, and the tag
was re-created on the same commit content. The explain-it test is still to do.

### What is in it

- **Simulated OIDC issuer.** Signs short-lived RS256 tokens with a key made at
  startup. It is a stand-in, not real OIDC (see README, Known limits).
- **Tool server with one gate, two doors.** Plain HTTP `POST /call` and MCP
  (streamable HTTP at `/mcp`) both go through the same `authorize_call`:
  token, then policy, then the tool. Every decision is written to an audit log
  that fails closed.
- **Policy as code.** Which agent may call which tool, and with which scope, is
  a Cedar policy (`toolserver/policies/lab.cedar`) run through cedarpy.
- **Two LangGraph agents** (researcher and writer) driven by a scripted stand-in
  model that falls for prompt injection on purpose, so the server has to stop
  it.
- **13 prompt-injection cases** in `attacks/cases/`, each run over both
  transports in CI. All stay blocked.
- **Replay page** (`docs/replay.html`), one static file built from the audit
  log, showing every allowed and denied call.
- **CI gates:** pytest, gitleaks over the full history, OSV-Scanner with a
  blocking threshold, and Semgrep with a blocking threshold. Actions are pinned
  to commit SHAs and the workflow token is read-only.

### Gate review

Measures from the plan's Phase 0 "Done when" list, checked on Dec 5 against
branch `claude/project-thread-g1ziuf` at commit 46f97c8 (PR #16).

| Measure | Status | Evidence |
|---|---|---|
| A test proves an agent cannot call a tool outside its scope | Met | `tests/test_audit.py::test_allowlisted_tool_without_scope_is_denied_and_logged`, `test_scope_alone_does_not_grant_a_tool`, `tests/test_cedar_policy.py::test_cedar_checks_allowlist_and_scope_together` |
| A test proves an expired token is refused | Met | `tests/test_tokens.py::test_expired_token_is_rejected`, `tests/test_audit.py::test_expired_token_is_denied_and_logged_with_no_agent` |
| At least 10 prompt-injection cases run in CI and all stay blocked | Met | 13 cases in `attacks/cases/`, run by `tests/test_injection_cases.py` over HTTP and MCP; CI `test` job green |
| Replay page shows at least one blocked attack end to end | Met | `docs/replay.html` has 11 denied calls (10 `tool_not_allowed`, 1 `insufficient_scope`); checked in headless Chromium (PROGRESS.md) |
| No secrets in the repo history | Met | CI `secret-scan` job runs gitleaks over the full history (`fetch-depth: 0`); green on 46f97c8 |
| CI green on main | Met | `test`, `secret-scan`, `dependency-scan`, `sast` all passed on main at 4f98844. |
| Security review of the new code: no open high or critical findings | Met, with a gap | Claude Code's built-in security review of the PR #16 diff found nothing at confidence 8 of 10 or above. The plan names the claude-security whole-repo scan; that scan could not run in this session (it needs a workflow feature that was off). Earlier tool server findings are low and listed in THREAT_MODEL.md. Semgrep: 0 findings. |
| Release notes, README known limits updated | Met | This file; README "Known limits" |
| Repo is public | Met on Dec 7 | The repo was made public on Dec 7 after a history clean-up and a search of every file and commit for personal details. The main branch ruleset (DECISIONS D15) is still to be turned on, now that rulesets are free on a public repo. |
| Andrew's explain-it test | Pending | Andrew walks through the release without AI in about 10 minutes. |

### Plan items not covered

The plan's CI list (0C1) also names CodeQL, Snyk and Trivy. None of them are in
v0.1:

- **CodeQL** needs a paid plan on a private repo. It is free now that the repo
  is public, so it is the next candidate (NEXT.md).
- **Snyk** needs an account and a token. The lab rule is to point nothing at
  real accounts, so it is left out. OSV-Scanner covers the same dependency
  check.
- **Trivy** (image scan) is not added. It would be a new tool, so it needs
  Andrew's OK first. It is in NEXT.md.

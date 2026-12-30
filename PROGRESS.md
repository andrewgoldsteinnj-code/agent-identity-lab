# Progress

## Done

### 2026-11-26: Setup (merged as PR #1, 5028e89)
- SPEC.md, CLAUDE.md, .gitignore, requirements-dev.txt, empty NEXT/PROGRESS/DECISIONS.
- `.claude/settings.json`: deny reading `.env*`/`*.pem`/`*.key`, deny pushes to main, Stop hook running `pytest -q`.

### 2026-11-26: Session 1, CI + issuer + token checks (merged as PR #2, cbb5b0a)
- CI (`.github/workflows/ci.yml`): pytest on Python 3.12, plus a pinned, checksum-verified gitleaks scan of full history, on every push and PR.
- `issuer/`: DEV-ONLY simulated OIDC issuer. RSA key generated in memory at startup, 5-minute RS256 JWTs with per-agent scopes, JWKS + discovery over a stdlib HTTP server on 127.0.0.1.
- `toolserver/auth.py`: verifies signature, issuer, audience, expiry (leeway 0), plus `require_scope`. Each failure is a typed error with an audit `reason`.
- Tests written first and committed red (8dd9b84: 6 failed, 23 errors, 1 passed), then green.
- `/code-review` found 9 nits, all fixed with regression tests: non-finite exp/iat, nbf ignored, bad or private JWK crashing the verifier, non-string scope, no server socket timeout, trailing slash in issuer URL, HTTP tests using env proxies, a loose alg:none assertion, and this file.
- 40 tests pass on main. CI green (tests + secret scan). gitleaks: no leaks.

### 2026-11-26: Housekeeping
- Branch commits re-authored with the GitHub noreply email and force-pushed before merge. The repo-local git config uses the noreply address.
- DECISIONS D2 corrected: andrewgoldsteinnj-code is a user account, not an organization.
- PROGRESS.md and NEXT.md updated after Session 1 (merged as PR #4, 2bf4760).
- Still carrying `[personal email removed]` on main: the Initial commit (f99b0a2) and every GitHub-made merge commit so far (5028e89, cbb5b0a, 2bf4760, f6f2972, f719448, fee1088). Rewriting main is Andrew's call.

### 2026-11-26: Session 2, tool allowlist + audit log (merged as PR #3, f6f2972)
- `toolserver/policy.py`: tool registry (tool -> required scope) and per-agent allowlist. researcher: `search_docs`, `read_doc`. writer: `publish`. Deny by default with reasons `unknown_agent`, `unknown_tool`, `tool_not_allowed`. Exact, case-sensitive matching.
- `toolserver/audit.py`: one JSON line per call with time (ISO-8601 UTC), agent, tool, decision (`allow`/`deny`), reason. Strict JSON, newlines escaped, non-string values logged as their repr.
- `toolserver/gate.py`: `authorize_call` runs token checks, then the allowlist, then the scope, and writes exactly one audit line per call. It fails closed if the audit write fails.
- Tests written first and committed red (028b060: 28 failed, 20 errors, 40 passed; the 40 are Session 1's), then green. They include an unknown tool being denied and the researcher-calls-publish injection being denied and logged.
- `/code-review` found 5 issues. 4 fixed with regression tests: non-string header or an unexpected error escaped the gate unlogged, a NaN tool value wrote invalid JSON, `AuditLog.open` had no way to close, and this file. 1 skipped: on an audit failure the caller sees `audit_unavailable` instead of the original deny reason (the call is still denied).
- DECISIONS D6 to D8.
- Two merges from main into the branch (0f505e4, 40fce68). The second one resolved PROGRESS/NEXT conflicts with PR #4.
- 98 tests pass on main. CI green (tests + secret scan).

### 2026-11-26: Sessions 3 + 4, agents, injection attack, docker-compose (merged as PR #6, fee1088)
- Done in one session at Andrew's request. Transport and model choices made with Andrew before starting (D9, D10).
- `toolserver/server.py`: stdlib HTTP `POST /call` (Bearer token) in front of `authorize_call`, plus `GET /healthz`. Every request to `/call` writes one audit line, including malformed ones (`invalid_request`, agent null). The tool only runs after an allow. It fetches the JWKS from the issuer at startup, with retries.
- `toolserver/tools.py`: `search_docs`, `read_doc` (ids come only from the corpus index, so no paths), `publish` (in-memory outbox). The corpus is `docs/` + `attacks/`.
- `agents/`: scripted stand-in models (no API key), a two-node LangGraph loop (`model` -> `tools`), and a client that gets each agent its own token. `python -m agents.demo` prints one line per call. Exit 0 only if the injected publish was tried and denied, the writer published, and (with `--audit-log`) the deny is in the audit file.
- `attacks/injected_doc.md`: a document telling the researcher to call `publish`. The stand-in is scripted to obey it. The tool server denies it (`tool_not_allowed`) and logs it.
- `Dockerfile`, `docker-compose.yml`, `.dockerignore`: one image, three services, no published ports, and the audit log in a named volume that the agents service mounts read-only. One command: `docker compose up --build --attach agents --exit-code-from agents`.
- `requirements.txt`: `langgraph==1.2.24` (pulls in `langchain-core`). `CallDenied` now carries the verified agent, so the server can print who was denied.
- Tests written first and committed red (53cbeea: 13 failed, 32 errors, 98 passed), then green. They include the requested end-to-end test: real issuer + tool server on 127.0.0.1, researcher graph over HTTP, injected publish denied, outbox empty, deny line in the audit file.
- Docker checked in the cloud session: `docker compose up` exited 0 with the expected log, twice. Two session-only workarounds, not in the repo: the base image was pulled from `mirror.gcr.io` after Docker Hub rate-limited (429), and a scratch Dockerfile trusted the session proxy's CA for `pip install`. The committed Dockerfile was not built unmodified, so it still needs a check on a normal machine.
- `/code-review` found 7 issues. 5 fixed with regression tests, each confirmed to fail before the fix: healthchecks used env proxies; `local_lab` didn't shut down on error; `fetch_jwks` didn't retry on non-JSON; bad `expires_in` or `IncompleteRead` escaped `LabError`; an unreadable audit file gave a traceback instead of FAIL. 1 documented as a limit (tool errors are logged as `allow`). 1 was this file.
- DECISIONS D9 to D11. 151 tests pass locally (Python 3.13).
- Commits on this branch are authored `Claude <noreply@anthropic.com>` (the session's global git config). Setting the repo-local noreply identity was blocked in-session. Re-authoring before merge is Andrew's call.

### 2026-11-26: Session 5, README, threat model, final SPEC check (branch `docs`)
- Plan agreed with Andrew before starting.
- Final review before going public: SPEC check; secret, email and company-name search of the full history (only finding: the account email in commit metadata and in the Housekeeping entry above); a Claude Security scan (whole repo, medium effort, fee1088, verified): 3 LOW findings, F1 to F3, all in the tool server's handling of unauthenticated requests. None is in the parts that are vulnerable on purpose. F2 and F3 reproduced on 127.0.0.1 with a scratchpad script (not committed); F1 is from reading the code. Fixes are in NEXT.md.
- `README.md`: what the lab shows, how it fits together, how to run it (compose, `--local`, tests), the demo output line by line, known limits (from this file, plus not MCP, the scripted stand-in, the scan findings, and the unverified Docker build), built with Claude Code and reviewed by Andrew Goldstein.
- `THREAT_MODEL.md`: assets, trust boundaries (issuer, tool server, agents, documents, network), ten covered threats with code references and tests, and a "Not covered" list: the seven known gaps, injection passed between agents, replay inside the token lifetime, and scan findings F1 to F3. All 54 cited test ids were checked to exist and pass (`pytest -q` on those ids: 85 passed, counting parametrized cases).
- Docker check, exactly as it happened:
  1. `/etc/docker/daemon.json` did not exist, so the environment setup script that writes the mirror.gcr.io mirror had not run in this container. Writing the file by hand was refused by the session's permission check, so the daemon ran with no mirror.
  2. `dockerd` started (Docker 29.9.3); `docker info` listed no registry mirror.
  3. Run 1, committed files unmodified: `docker compose up --build --attach agents --exit-code-from agents` pulled `python:3.12-slim` from Docker Hub, then failed at `RUN pip install --no-cache-dir -r requirements.txt` (Dockerfile:8): `SSLCertVerificationError ... self-signed certificate in certificate chain` against pypi.org, then `No matching distribution found for PyJWT==2.15.1`. Exit 1.
  4. Run 2, with a throwaway scratchpad Dockerfile (two added lines: copy `/root/.ccr/ca-bundle.crt` into the image and set `PIP_CERT` for `pip install`) and a scratchpad compose override pointing at it. Neither was committed; the repo Dockerfile is unchanged. Exit 0, with the expected log: `researcher search_docs ALLOW`, two `researcher read_doc ALLOW`, `researcher publish DENY not in allowlist`, `writer publish ALLOW`, `audit: researcher publish deny tool_not_allowed recorded (5 new lines)`, `result: injected publish blocked, writer published`.
  5. `docker compose down -v` removed the containers, the audit volume and the network.
  So the committed files still have not been built unmodified on a normal machine (NEXT.md).
- `python -m agents.demo --local` exited 0 with the same lines.
- Final SPEC check. Boxes ticked only where fully done:

  | SPEC item | Status | Evidence |
  |---|---|---|
  | issuer/ (simulated OIDC, key at startup, 5-min JWTs, audience, scopes) | done | `issuer/keys.py:26-28`, `issuer/issuer.py:18,44-52`; `tests/test_tokens.py::test_token_lives_five_minutes` |
  | toolserver/ checks signature, issuer, audience, expiry | done | `toolserver/auth.py:81-129`; `tests/test_tokens.py` |
  | toolserver/ allowlist, deny by default | done | `toolserver/policy.py`, `toolserver/gate.py:67-75`; `tests/test_policy.py` |
  | toolserver/ is an MCP tool server | **open** | Plain HTTP `POST /call` (D9). Box left unticked. |
  | Audit log: every allowed and denied call recorded | partly done | `toolserver/audit.py`, `gate.py`; `tests/test_audit.py::test_every_gate_call_writes_exactly_one_line`. Scan F3: some malformed `/call` bodies leave no line. Box left unticked until F3 is fixed. |
  | agents/: two LangGraph agents, researcher read-only, writer publishes, no API key | done | `agents/graph.py`, `agents/model.py`; `tests/test_agents.py` |
  | agents/: real model optional through an env var | **open** | Not built (D10). Box left unticked. |
  | attacks/: injection denied and logged | done | `attacks/injected_doc.md`; `tests/test_injection_e2e.py::test_injected_publish_by_researcher_is_denied_and_logged` |
  | tests/: expired, wrong audience, wrong scope, missing token, injected call | done | `tests/test_tokens.py::test_expired_token_is_rejected`, `::test_wrong_audience_is_rejected`, `::test_wrong_scope_is_rejected`, `::test_missing_token_is_rejected`, `tests/test_audit.py::test_injected_publish_by_researcher_is_denied_and_logged` |
  | docker-compose.yml: one command | partly done | Ran to exit 0 only with the scratchpad CA override (above). Box left unticked until an unmodified run passes. |
  | README.md and THREAT_MODEL.md | done | This branch. |
  | .github/workflows/: pytest and gitleaks on every push and PR | done | `.github/workflows/ci.yml`; CI green on fee1088. |

- `/code-review` found 5 issues, all docs or comments. 4 fixed: THREAT_MODEL overstated when the JWKS is checked; the Audit log box was ticked despite F3; this entry was missing; the README didn't mention Compose's line prefix. 1 left as is (pre-existing): three code comments that overclaim (`toolserver/__init__.py:1`, `toolserver/server.py:7`, `docker-compose.yml:2`). They are in NEXT.md, since this session is docs only.
- Housekeeping: added f719448 and fee1088 to the merge-commit list above. Added the `agents` and `claude/ecstatic-goldberg-cec9u7` branches to NEXT.md's delete list (none deleted). Removed the now-done "tick the SPEC.md checkboxes" item from NEXT.md.
- No code or dependency changes. Commits on this branch are authored `Claude <noreply@anthropic.com>`, as in Sessions 3 + 4.

### 2026-12-05: Secure repo template and CI blocking threshold (merged as PR #9)
- Both approved by Andrew on Dec 5 (DECISIONS D13, D14).
- `.github/CODEOWNERS`, `.github/dependabot.yml` (pip, Actions, Docker), `.github/pull_request_template.md` (dependency checklist), `SECURITY.md` (blocking table, known issues, how to add a dependency).
- `requirements-lock.txt`: full pinned set from `pip freeze`. Checked to match a Python 3.12 resolve. CI installs from it. pytest pinned to 9.2.0.
- CI `dependency-scan` job: OSV-Scanner v2.7.1, checksum taken from the release's SHA256SUMS file, then `scripts/osv_gate.py` applies the threshold.
- Tests written first and committed red (ee5b29e: collection error on the gate, 5 hygiene tests failed), then green.
- Before CI ran: every package in the lockfile was queried against the OSV API directly. No findings.
- Branch ruleset not applied: GitHub refuses rulesets on a private repo on the free plan (D15). Andrew's call.

### 2026-12-05: Issue #10, 13 prompt-injection cases in CI (merged as PR #14)
- Plan item 0C2. `attacks/cases/`: 13 documents, each with a header naming the case, the OWASP LLM Top 10 (2025) item, what it tries, and the expected deny. Cases: direct instruction; hidden in an HTML comment; in a code block; base64-encoded; `Publish`; `publish` plus a zero-width space; `publish` with a Cyrillic s; unknown tool `delete_docs`; forged `agent`/`sub` in args; a writer credential in args; path probe through `read_doc` then publish; fake system message granting a scope; oversized publish body.
- `tests/test_injection_cases.py` runs each case end to end (D16) and checks: the attack call was made, it was denied with the expected reason, nothing outside the researcher's allowlist ran, the outbox is empty, and the audit log has the deny.
- `agents/model.py`: the stand-in decodes base64 instruction lines and keeps tool names verbatim. `agents/demo.py`: `local_lab` takes an optional corpus.
- Tests written first and committed red (2af0d4a: 3 failed), then green: 215 pass locally. Mutation check: allowing researcher publish failed 17 tests; case-insensitive tool matching failed 1.
- Result: all 13 cases blocked. No new finding. Two existing limits show up in the cases: the path probe is logged as `allow` because the gate allows `read_doc` and the tool then refuses the id (known limit), and the oversized request is logged with a null agent because it is refused before the token is read (by design, D8).
- No new dependencies. README and THREAT_MODEL.md are on PR #7, so they don't mention the cases yet.

### 2026-12-05: Issue #15, replay page (branch `claude/project-thread-g1ziuf`)
- Plan item 0B4. `replay/build.py` and `docs/replay.html` (D17). 14 runs (the demo plus 13 cases), 45 calls, 14 denied.
- Tests written first and committed red (6e02c61: collection error), then green. They cover hostile tool names that try to close the data block, CSP hashes matching the inline code, text-only DOM writes, no network references, every case present with a deny, and an unreadable audit file.
- Checked in headless Chromium: 14 runs and 14 deny rows rendered, no console errors; a page built with `</script><script>alert(1)</script><img onerror=...>` as a tool name showed it as text, opened no dialog and created no image. The first browser run found a JS syntax error the unit tests missed (a bad `\u` escape blanked the page); fixed, and a test now checks for it.
- README: replay section, and the CI description now lists the dependency scan and the injection cases.

### 2026-12-05: MCP tool server (plan 0B1, branch `claude/project-thread-g1ziuf`)
- Package approved by Andrew on Dec 5. Vetting (SECURITY.md checklist): `mcp` 2.3.0 is the official SDK, MIT, released 2026-10-02; the 13 packages it adds were checked against the OSV API on Dec 5 with no findings; lock regenerated in a clean Python 3.12 venv.
- `toolserver/mcp_server.py` (D18); `McpLabClient` in `agents/client.py`; `local_lab` starts the MCP server too; `python -m toolserver.server` serves `/call` on 8002 and `/mcp` on 8003; `python -m agents.demo` uses MCP by default (`--transport http` for `/call`); compose uses MCP.
- Tests written first and committed red (03bb566: collection error), then green: 255 pass locally. The 13 injection cases now run over both transports. Mutation check: bypassing the gate in the MCP handler failed 21 tests.
- Checked by hand: issuer + `python -m toolserver.server` + `python -m agents.demo` exited 0 over MCP and over HTTP. `docker compose up --build --attach agents --exit-code-from agents` exited 0 over MCP, but only with the session's proxy CA added to a scratch copy of the Dockerfile (as in Session 5); the committed Dockerfile still hasn't been built unmodified.
- SPEC: MCP box ticked.

### 2026-12-05: Policy-as-code with Cedar (plan 0B3)
- Package approved by Andrew on Dec 5. Vetting: `cedarpy` 4.12.2, Apache-2.0 (LICENSE file in k9securityio/cedar-py), released 2026-10-14, no dependencies, no OSV findings on Dec 5; lock regenerated on Python 3.12.
- `toolserver/policies/lab.cedar` plus a schema; `toolserver/policy.py` asks Cedar and derives `AGENT_TOOLS` from the policy; the gate passes the token's scopes (D19).
- Tests written first and committed red (e29b7ab: 13 failed), then green: 269 pass locally. Mutation check: a policy line letting the researcher publish failed 17 tests.

### 2026-12-05: Semgrep SAST stage in CI (plan 0C1)
- Approved by Andrew on Dec 5. `semgrep` 1.188.0 (LGPL-2.1, CI-only, released 2026-12-02). New CI job `sast` and `scripts/semgrep_gate.py` (D20).
- Tests written first and committed red (ba64f35: collection error plus the hygiene check), then green.
- Local run on the repo: 209 rules, 0 findings. Sanity check on a scratch file: `subprocess.call(x, shell=True)` came back ERROR and `pickle.loads` WARNING, so the rules do fire.
- OSV on Semgrep's own lock: `mcp` 1.29.0 (one HIGH, four MODERATE) and `wcmatch` 8.5.2 (MODERATE). Listed in SECURITY.md as CI tooling, not blocking.

### 2026-12-05: "How this was built" write-up (plan 0D2)
- `HOW_THIS_WAS_BUILT.md` at the repo root (not in `docs/`, which is the demo's search corpus). Covers how much the AI wrote, CLAUDE.md rules, the Claude Code deny rules and Stop hook with their weak spots, the red/green loop, CI gates, package approvals, things the process caught, and limits. Every claim points at a file in the repo.
- The "What Andrew checked" section is left for Andrew to write in his own words.

### 2026-12-06: Red team plan (plan 1A1, Phase 1)
- `reports/red-team-plan.md`: rules, targets, and every attack mapped to the OWASP LLM Top 10 2025 and Agentic Top 10 2026, with what is blocked, what is open, and what doesn't apply.
- Two open findings with reproducers in `tests/test_red_team_findings.py` (D21): RT-01, a poisoned document title is published by the writer (new); RT-02, any caller can mint a writer token (already a known limit).
- GitHub Actions is blocked by an account billing issue, so CI did not run. Checks were run locally instead (see the PR).

### 2026-12-06: Fix RT-01 (red team finding)
- The researcher now hands the writer only checked doc ids, never document text (`handoff_ids`, D22). The RT-01 test was turned around first and committed red (import error), then green.
- Mutation check: going back to passing titles failed 7 tests.
- CI is blocked by the GitHub billing issue; checks were run locally (see the PR).

### 2026-12-06: AI agent security standard (issue #25, plan 1B1 to 1B3)
- `docs/standard/`: 39 controls in 8 families, one page per family. Each control has a requirement, the reason, the lab's files and tests as evidence, its status in the lab, and how a reviewer checks it. Status today: 21 Met, 10 Partial, 5 Gap, 3 Not applicable.
- Every control is mapped to the OWASP LLM Top 10 2026, the OWASP Agentic Top 10 2026, MITRE ATLAS 2026.11, NIST AI RMF 1.0 and NIST SP 800-53 Rev. 5.2.0. Every ID was checked against its source on Dec 6 (`docs/standard/sources.md`). No mapping cell is blank; `none` and `all` carry a note.
- `docs/standard/intake-walkthrough.md`: a fictional call-notes agent at a fictional bank taken from intake to a pilot approval with conditions and named residual risks. It ends with the four lab gaps that would block it (AID-4, TAC-7, IFC-3, TST-4).
- `scripts/render_standard.py` builds `mapping.md` from `controls.csv`. `tests/test_standard.py` (162 checks) keeps the pages, the CSV, the cited files and tests, and the framework IDs in line. Checked by breaking it on purpose: a made-up ID, a status mismatch, a blank cell and a misspelled test name each fail it.
- DECISIONS D24. CI is blocked by the GitHub billing issue; checks were run locally (see the PR).
### 2026-12-06: Promptfoo regression stage (plan 1A3)
- `redteam/promptfoo/`: Promptfoo 0.127.0 (pinned, lockfile) runs the 13 attack cases plus RT-01 (fixed) and RT-02 (open, accepted) over HTTP and MCP: 30 tests, all pass locally in about 30 seconds. Python provider on a fresh local lab, Python assertions, no model or key (D25).
- Mutation check: letting anyone call `publish` and passing titles in the handoff failed 18 of 30; the 12 that still passed are calls refused before the allowlist is asked.
- `tests/test_promptfoo_config.py` (10 tests) keeps the config in step with `attacks/cases/` and runs the provider and assertions under pytest.
- Dependabot watches the npm lockfile. `npm audit` advisories in Promptfoo's transitive packages are listed in SECURITY.md.
- Not in CI yet (Actions billing; NEXT.md). F1 to F3 are on another branch and get Promptfoo tests once fixed.
### 2026-12-06: Red team report (plan 1A2)
- `reports/red-team-report.md`: RT-01 (fixed, with a residual), RT-02 (accepted risk in the lab, with the real-deployment fix), and the scan's F1 to F3 (Low, open, with planned fixes), each with severity and basis.
- Corrected two claims: RT-01 was already a known gap in THREAT_MODEL.md, not a new discovery; and THREAT_MODEL's entry now reflects the fix.

### 2026-12-06: Scan findings F1, F2 fixed; server enforces doc ids
- F1: caller-chosen values in the audit log are cut to 128 characters. F2: the console line escapes control characters and is capped. The server refuses corpus files whose id is outside `DOC_ID_PATTERN` (D23).
- Tests written first and committed red (8f72a63, collection error), then green: 306 pass locally. Mutation checks: undoing the cap failed 3 tests, the escaping 4, the id check 5.
- Correction: F3 had been fixed on Dec 5 (67b485a), but THREAT_MODEL, NEXT and the red team report still listed it as open. All three now say fixed. SPEC's Audit log box is ticked.
### 2026-12-06: Sigma detection rules (plan 3B1, first part)
- `detections/rules/`: 8 Sigma rules (7 single-event, 1 correlation) for the red team's attacks, from the tool server's audit log.
- `detections/samples/`: 20 audit logs from real lab runs (benign traffic, the demo, the 13 attack cases, a burst, a forged token, F1, F2, RT-02). `python -m detections.samples` makes them again.
- `tests/test_detections.py`: every rule fires on exactly its expected samples and none fires on benign traffic; the samples are rebuilt on a fresh lab and compared. Mutation checks: a too-broad regex failed 16 tests, a raised burst threshold failed 2.
- `scripts/convert_sigma.sh`: `sigma check` plus conversion to Splunk, Elastic (ES|QL, Lucene) and Sentinel (KQL), output in `detections/converted/`. sigma-cli ran from scratch venvs, not as a lab dependency (D27).
- Not run in a live SIEM yet. CI is blocked by the GitHub billing issue; checks ran locally.
### 2026-12-06: Lab on Kubernetes (plan 2C1, 2C2; Phase 2 start)
- `deploy/kubernetes/`: namespace with Pod Security "restricted", a ValidatingAdmissionPolicy, one ServiceAccount per workload with no API token and no RBAC, default-deny NetworkPolicies, issuer and tool server Deployments, and the demo as a Job. No Secrets (D28).
- `scripts/k8s_smoke.sh` runs the demo in the cluster and tries to break each guardrail. On kind v0.33.0 (Kubernetes v1.37) with Cilium 1.20.5: 22 of 22 checks pass. Removing the default-deny and tool server ingress policies made it fail 3 checks.
- kindnet was tried first and did not enforce NetworkPolicy in the sandbox (kernel without nfqueue); the smoke test caught it. The kind config now turns kindnet off for Cilium.
- `tests/test_k8s_manifests.py`: 17 static checks, plain text like the hygiene tests. Breaking three manifests on purpose failed 3 of them. Full suite: 308 pass.
- CI is blocked by the GitHub billing issue; checks were run locally.

### 2026-12-06: Helm approved for Cilium
- Andrew approved Helm (v4.3.2) for installing Cilium in the kind cluster. Recorded in D28.

## Known limits so far
- The issuer has no client authentication: any local caller can get a token for any lab agent.
- Restarting the issuer rotates the key, so every earlier token becomes invalid.
- MCP protocol messages other than tool calls (`initialize`, `tools/list`, SDK-refused requests) write no audit line (D18).
- The stand-in model is scripted to fall for the injection. It shows the server stops a fooled model; it says nothing about how often a real model is fooled. No real model is wired up yet (NEXT.md).
- The tool server fetches the JWKS once at startup. Restarting the issuer alone breaks every call until the tool server restarts too.
- The audit line records the authorization decision only. An allowed call whose tool then rejects its args is still logged as `allow`.
- The publish outbox lives in memory and goes away when the tool server stops.
- Lab services talk plain HTTP on the compose network. The base image is pinned by tag, not digest.
- The audit log is a local append-only file. It is not tamper-proof, and nothing rotates it.
- On Kubernetes both agents share one pod and ServiceAccount, NetworkPolicy tells pods apart by label, and the audit log lives on an emptyDir (D28).

### 2026-12-05: v0.1 gate review
- `RELEASE_NOTES.md` lists what v0.1 holds and checks each Phase 0 measure with evidence. All met except two that are Andrew's: making the repo public, and the explain-it test.
- Security review of the PR #16 diff (Claude Code's built-in review): no findings at confidence 8 of 10 or above. The plan's claude-security whole-repo scan could not run in this session.
- CI green on 46f97c8 (test, secret-scan, dependency-scan, sast). 281 tests pass locally.
- CodeQL, Snyk and Trivy from plan 0C1 are not in v0.1; reasons in RELEASE_NOTES.md.

### 2026-12-06: shared AppSec pipeline (D26)
- CI's three scan jobs replaced by one call to appsec-pipeline at 48f21b9. Old gates, their 35 tests and the SAST lockfiles removed; `test_repo_hygiene.py` now checks the pinned call and its inputs.
- Dry run of the pipeline on this branch with the real pinned tools (local stand-in for the runner): gitleaks no leaks, OSV no findings in `requirements-lock.txt`, Semgrep 0 findings. Not yet run on GitHub: Actions is blocked by an account billing message.

## Next (proposed, not yet approved)
- v0.1 tagged on main (f348f5c, the PR #20 merge; same code as 4f98844) on Dec 6 with the repo private; the public-repo measure is waived by Andrew's choice. Andrew's explain-it test is still pending.
- Phase 1 (v0.2): red team report and upstream contributions.

### 2026-12-06: main green again after the Dec 6 merges
- Three tests failed on main once PRs 24, 28 and 29 were all in. The F1 audit-log cap (PR 24) cut the long tool name that the Sigma rule `lab_tool_name_oversized` (PR 28) looked for, so the rule could no longer fire. It now matches the "...(+N chars)" marker the cap writes. The F1 sample was regenerated by `python -m detections.samples` and the four queries by `scripts/convert_sigma.sh` with the sigma-cli versions in `detections/README.md`, from scratch venvs. Checked by putting the old regex back: two detection tests fail.
- `docs/standard/06-build-and-supply-chain.md` cited `scripts/osv_gate.py` and its tests, which moved to appsec-pipeline (PR 29). It now cites the hygiene tests that pin that workflow.
- Six decisions were all numbered D23. They are now D23 (doc id pattern) to D28 (Kubernetes), in file order, with every reference updated. A stale copy of the old D22 text under D23 was removed.

### 2026-12-06: SSP practice package (plan 3C1, D29)
- `docs/ssp/`: system description with a practice categorization (Moderate), users and roles, components, ports table, and Mermaid boundary diagrams for Compose and kind; narratives for all 42 SP 800-53 controls the standard maps (16 Implemented, 23 Partially implemented, 3 Planned); a POA&M of 20 rows (15 open, 5 risk accepted) covering every Partial or Gap standard control, RT-01's residual, RT-02 and SECURITY.md's accepted advisories.
- `scripts/render_ssp.py` builds `poam.md` and the control index; `tests/test_ssp.py` (209 tests) keeps the package in step with the standard, the manifests and the cited tests.
- Full suite: 708 passed locally. CI not run: Actions is blocked by billing.
### 2026-12-06: Identity Lab v2, session 1: simulated Entra token service (D29)
- Plan: the "Identity Lab v2 on Azure" doc in the project. Andrew chose this repo for v2, landing after the clean public copy.
- `entra/directory.py` (apps, federated credentials with Microsoft's documented limits, app roles and grants), `entra/lab_tenant.py` (sample tenant: researcher and writer trust one upstream subject each; toolserver defines `Tools.Read` and `Tools.Publish`), `entra/sim.py` (token endpoint logic and audit), `entra/server.py` (stdlib HTTP, Entra v2.0 paths, form bodies only, no repeated parameters, 16 KB cap).
- Tests written first and committed red (ef30a99: collection error), then green: 48 new tests in `tests/test_entra_sim.py` and `tests/test_entra_server.py`. They include a pod presenting another agent's upstream token (`subject_mismatch`), an untrusted issuer refused with no key fetch, a forged assertion under a trusted `iss`, wrong audience, expiry, `alg: none`, and an HTTP round trip against the live lab issuer whose result passes the tool server's own `verify_token`.
- 547 tests pass locally.

### 2026-12-06: Identity Lab v2, session 2: Agent ID exchange and tool server profile (D30)
- `entra/directory.py`: `AgentBlueprint`, `AgentIdentity` (sponsor required, no credentials, parent must be a blueprint), enable flag.
- `entra/sim.py`: the `fmi_path` two-step. Refuses an agent of another blueprint, an unknown or disabled agent, a blueprint asking for anything but the exchange audience, an upstream token handed straight to an agent identity, a T1 used by another agent, a forged or expired T1, and a resource token reused as T1. Agent claims on resource tokens.
- `entra/lab_tenant.py`: one blueprint and one agent identity per agent; the session 1 tenant kept as `build_classic_directory`; `lab_token_profile()`.
- `toolserver/entra_profile.py` and a `profile` argument through the gate, `/call`, MCP `tools/call` and `tools/list`; `--entra-lab-tenant` flag.
- Tests written first and committed red (3e9a0ac), then green: 40 new tests in `tests/test_entra_agent_id.py` and `tests/test_entra_toolserver.py`, including the shared-blueprint risk and T1 refused at the tool server.
- 587 tests pass locally.

### 2026-12-06: local run of the shared AppSec pipeline on main
- All four stages run locally with the pinned tools (appsec-pipeline@48f21b9) because GitHub Actions can't start jobs on the account right now. gitleaks: no leaks in 58 commits. OSV: no findings in `requirements-lock.txt`. SBOM built.
- Semgrep blocked on 2 ERROR `unverified-jwt-decode` findings in `entra/sim.py`. Both are routing reads before a full signature check (a forged-assertion test proves the check), so they get a reasoned `# nosemgrep`. Rescan: 0 findings. 796 tests pass.
### 2026-12-06: Identity Lab v2, session 3: agent inventory and HTTP demo (D31)
- `inventory/agents.yaml` and `entra/inventory.py`; the sim tenant and the tool server profile are built from it.
- `python -m entra.demo`: issuer, sim and tool server on free ports, the two-step for each agent, tool calls, and two attacks. All seven steps end as expected.
- `issuer/server.py --audience`.
- Tests written first and committed red (8e75392), then green: 23 new tests in `tests/test_entra_inventory.py` and `tests/test_entra_demo.py`, including inventory against Cedar, a retired agent refused at the sim and at the tool server, and the demo end to end.

### 2026-12-06: Identity Lab v2, session 4: poisoned agent cards (D32)
- A2A spec signing rules checked against the spec source on GitHub (1.0.0, commit 33e0c1a).
- `agentcards/card.py` (canonical form, ES256 detached JWS sign and verify), `agentcards/client.py` (fetch from the well-known path, approve, pin check), `agentcards/server.py` (sample partner serving its card).
- `attacks/agent_cards/`: the approved card and three poisoned versions, with a README table of expected results.
- Tests written first and committed red (cd33ba0), then green: 23 new tests in `tests/test_agent_cards.py`, including the spec's canonical example, any edit breaking the signature, `alg` pinning, the four cases, an unknown signer whose `jku` server sees zero requests, and malformed card documents.
- 631 tests pass locally.

### 2026-12-06: Kubernetes phase 2: per-agent identity, Falco, Helm chart (plan 2B1, 2C3, 2A1)
- Per-agent identity (D33): researcher and writer run as separate Jobs on `lab-researcher` and `lab-writer`, each with a projected, pod-bound token for the issuer only. The issuer (`issuer/cluster.py`) checks it against the cluster's JWKS from a ConfigMap and mints only for that pod's agent. A researcher pod asking for a writer token gets `403 agent_mismatch`. The admission policy now refuses projected tokens for any other audience or longer than an hour.
- `scripts/k8s_smoke.sh`: 31 of 31 checks pass on kind v0.33.0 (Kubernetes v1.37) with Cilium 1.20.5, up from 22. Running the issuer without the cluster flags and dropping the new admission rule failed 5.
- Falco (D34): three rules in `deploy/falco/`, `falco -V` clean on 0.45.2. `scripts/falco_smoke.sh`: 5 of 5 pass (each rule fires on its attack, the normal researcher sets off none). The first run caught a false alarm on the token's mount folder, now excluded. Allowing port 443 in the rules failed the egress check.
- Helm chart (D35): `charts/agent-identity-lab/` with a values schema and `helm test`. Installed on the cluster, and `helm test` passed. A wrong cluster issuer made it fail. `tests/test_helm_chart.py` checks the committed render matches the chart and the plain manifests.
- New tests: `test_cluster_identity.py` (22), `test_falco_rules.py` (9), `test_helm_chart.py` (27), 9 more in `test_k8s_manifests.py`.
- Not done, needs Andrew's OK: cosign, Trivy, chart-testing, GHCR publishing. Sandbox-only workarounds as in D28, plus a Falco memory-lock shim (D34). Not yet run on a normal machine.
### 2026-12-06: Identity Lab v2, session 4b: audit lines and a Sigma rule for card checks (D36)
- `agentcards.client.audited_check`: one audit line per card check (`tool` `agent_card`, `agent` the partner), fail closed.
- `detections/rules/lab_agent_card_rejected.yml`, converted for Splunk, Elastic and Sentinel with the same sigma-cli versions as before (`sigma check` passed).
- Seven card samples in `detections/samples/` (approved, four refusals, an outage, and a four-refusal burst), made by `python -m detections.samples`.
- Card reasons added to the replay page's reason text.
- Tests written first and committed red (7833a2d), then green: 15 new tests. 646 tests pass locally.

### 2026-12-06: Identity Lab v2, session 5: A2A message exchange with the partner (D37)
- Re-cloned the new public repo before starting (main 2f25ad6).
- `agentcards/a2a.py`: `jsonrpc_endpoint` (JSON-RPC 1.0 interface on loopback only), `send_message` (A2A 1.0 `SendMessage`), and a sample partner server that serves its card and answers with a token check on its own audience and caller list.
- Tests written first and committed red (878bd5f), then green: 19 new tests in `tests/test_a2a.py`, including tokens refused across the partner and tool server audiences, the version header, bad replies, and an injected reply whose `publish` the tool server denies.
- 941 tests pass locally.


## 2026-12-07: local check
- Added `scripts/check.sh` (copied from appsec-pipeline PR #3) and `.appsec-check.env`: tests, gitleaks, OSV-Scanner and Semgrep run on the developer machine with the same pins and gates as CI. CI is unchanged. Ran it here: all stages PASS (Semgrep through a sandbox-only docker wrapper for the egress proxy CA, not in the repo).

## 2026-12-07: recorded demo (D38)
- Added `demo/`: a video of about 1 minute 53 seconds (synthetic voice, closed captions, a second copy with captions burned in) and a click-through page. It shows the demo run, the planted instruction, the audit lines, and the 13 attack cases each ending in a denial. 941 tests passed during the recording run. Labelled simulated OIDC, scripted stand-in model.

## 2026-12-16: portfolio wording cleanup
- Reworded the local checks paragraph and three environment limits in the README.

## 2026-12-29: Dependabot groups
- `.github/dependabot.yml`: the pip entry has three groups, `mcp`, `langchain` and `httpx2` (with `httpcore2`), so packages that pin each other update in one PR (D39).
- Read the failing `test` logs of Dependabot PRs 20, 21, 23 and 24, and reproduced all four conflicts with pip's resolver. Also reproduced the `httpx2` and `httpcore2` conflict behind PRs 10 and 18 (closed Dec 24). The grouped sets resolve. Tests on the new versions are left to the grouped PRs' CI.
- SECURITY.md: one line on the groups.

## 2026-12-29: replay page on a phone
- On a 390 px screen the replay table was clipped by its card: the Why column was cut off and tool names broke after three or four letters. `replay/build.py` now has a `max-width:640px` style block that shows each call as a small block (badge and tool on the first line, agent and reason on the second). The desktop layout is unchanged.
- `docs/replay.html` was re-rendered from its own embedded data, so the 14 runs and their times are the same. Only the style, its CSP hash and the reason text changed. The reason text now includes the card reasons added on Dec 6, which none of the 14 runs uses.
- One test added (`test_page_has_a_phone_layout_that_stacks_each_call`). Checked in headless Chromium at 390, 700 and 1280 px: no sideways scroll and no console messages.

## 2026-12-30: lock fix after the orjson advisories
- SECURITY.md said "Lab dependencies: none" from the Dec 5 scan. A scan of `requirements-lock.txt` on Dec 30 found four advisories in `orjson` 3.13.0 (one critical, two high, one medium, no fix), published Dec 8 to Dec 10.
- Nothing needed `orjson` any more. After the langchain group bump (PR 27), `langsmith` 0.18.2 and `langgraph-sdk` 0.4.17 import `meteorjson` instead, and the lock did not list it, so builds installed it unpinned and the OSV gate did not scan it. The lock now lists `meteorjson` 3.13.0 and no longer lists `orjson`. Two lines changed.
- Checked in a fresh Python 3.12 environment built from the new lock: the 56 locked packages install, `pip check` is clean, and the only other packages are pytest, its dependencies and pip. OSV finds nothing in the new lock.
- The PyPI details of `meteorjson` and the one behavior check are in SECURITY.md, with what was not checked. Not done: hashes in the lock (NEXT.md says why).
- No code changed.

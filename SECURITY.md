# Security

This is a lab. Parts of it (`attacks/`, the scripted stand-in model) are vulnerable on purpose and run only in Docker on localhost.

## Reporting a problem
Please don't open a public issue for a vulnerability in the lab's own code. Once the repo is public, use GitHub's "Report a vulnerability" button on the Security tab, which opens a private advisory.

## What CI blocks (DECISIONS D14, D26)
The scans run from the shared [appsec-pipeline](https://github.com/andrewgoldsteinnj-code/appsec-pipeline) workflow, pinned to a commit.

| Finding | What happens |
|---|---|
| A secret in any commit (gitleaks, full history) | Blocks the merge |
| A dependency finding rated high or critical that has a fixed release (OSV-Scanner) | Blocks the merge |
| A dependency finding with no known severity that has a fixed release | Blocks the merge (fail closed) |
| A medium or low finding, or any finding with no fix yet | Doesn't block. It goes in the list below and gets a GitHub issue. |
| A Semgrep finding rated ERROR, HIGH or CRITICAL in the lab's code, or a Semgrep scan that fails | Blocks the merge (D20, D26) |
| A Semgrep WARNING, INFO, MEDIUM or LOW finding | Doesn't block. Real ones go in the list below; false positives get a `# nosemgrep: <rule>` comment with the reason. |

A finding found later is normal: fix it, add a regression test where a test can show it, and note it here.

## Known issues
Medium and low findings, and findings with no fix yet. Each line: package and version, ids, severity, status.

- Semgrep false positives (2026-12-06, local run of the shared pipeline): `unverified-jwt-decode` at the two `jwt.decode(..., verify_signature=False)` calls in `entra/sim.py`. Each reads only `iss` (and `sub`) to choose which keys to verify with, and the signature is verified before any claim is used; `tests/test_entra_sim.py::test_forged_assertion_with_trusted_iss_fails_signature` covers it. Marked with `# nosemgrep` and a reason.
- Lab dependencies: OSV checked every package in `requirements-lock.txt` on 2026-12-30 with no results. It had none on 2026-12-05 either. In between, four advisories were published for `orjson` 3.13.0, which the lock listed until 2026-12-30 (next entry).
- `orjson` 3.13.0, removed from the lock on 2026-12-30: PYSEC-2026-4406 (GHSA-x24x-6cph-g679) critical, a heap overflow in `orjson.dumps()` when it closes nested arrays. PYSEC-2026-4403 (GHSA-8w9h-qcf8-jg86) high, `orjson.loads()` can reuse the wrong key after a hash collision. PYSEC-2026-4404 (GHSA-gxwc-9pfr-x84p) high, a heap overflow in `orjson.dumps()` on a list of strings followed by numbers. PYSEC-2026-4405 (GHSA-xx49-6mph-j9xm) medium, a use-after-free in `orjson.loads()` on a released memoryview. None has a fixed release. The lab did not use it. Since the langchain group bump (PR 27, 2026-12-29), `langsmith` and `langgraph-sdk` import `meteorjson` instead, nothing else required `orjson`, and importing `agents.demo` in an environment built from the old lock loaded `meteorjson` and not `orjson`. A full run of the lab's tests called neither `dumps()` nor `loads()` in either library. Status: closed for the lab by removing the package.
- `meteorjson` 3.13.0, added to the lock on 2026-12-30: `langsmith` and `langgraph-sdk` require `meteorjson>=3.13.0`, and the lab loads it through them. It was not in the lock before, so CI and the Dockerfile installed the newest version at build time, unpinned, and the OSV gate never scanned it. Dependabot's bump of those two packages (PR 27) changed their lines in the lock but not the packages they bring in. PyPI lists `meteorjson` as owned by the organization `trailofbits`, with `github.com/trailofbits/meteorjson` as its source, one release (2026-12-09) and no vulnerabilities. Its package description calls it a temporary fork of orjson with a maintenance window that ends on 2027-05-31. OSV lists no advisories for it, which does not show it is fixed. One check on 2026-12-30 found that `loads()` of a released memoryview raises an error in `meteorjson` and returns a result in `orjson` 3.13.0. The other three advisories were not tested, and the code was not read. Status: accepted. Recheck at each Dependabot bump of it and before 2027-05-31.
- Semgrep: no findings on 2026-12-05 (`p/python`, `p/security-audit`, 209 rules run over the tracked files).
- CI tooling only, not part of the lab or its image: `semgrep` 1.188.0 pins `mcp==1.29.0`, which has five advisories (GHSA-qx49-fqc8-xw99 HIGH, about the SDK's OAuth client; GHSA-5h93-6whr-6q8j, GHSA-84m7-p3x7-pcfv, GHSA-rwrf-2pqf-9j8j, GHSA-w4fh-qvv9-3v23 MODERATE), and `wcmatch` 8.5.2 (GHSA-53pm-wgxf-c6qf MODERATE). The scan job uses neither Semgrep's MCP client nor its server, the lab's own `mcp` is 2.3.0 (past the fixes), and the OSV gate scans only `requirements-lock.txt`. Status: accepted for CI use; recheck when Dependabot bumps Semgrep.
- Promptfoo stage only (`redteam/promptfoo/`, a local test tool, not part of the lab or its image): `npm audit` on 2026-12-06 for promptfoo 0.127.0 reports 6 entries (3 critical, 3 high) that come from two advisories in transitive packages: `cross-spawn` (command and argument injection, Windows only; reached through `@opencode-ai/sdk`) and `ws` (memory exhaustion from pong replies; reached through `engine.io-client` and `socket.io-client`). npm also lists promptfoo itself, because it depends on them. npm's only offered fix is a downgrade to promptfoo 0.121.8, so none is applied. The stage runs on Linux or macOS against 127.0.0.1 only, and installs with `--ignore-scripts`. Status: accepted for local test use; recheck when Dependabot bumps Promptfoo.
- CI tooling: Semgrep now runs from its official image pinned by digest (D26), so its Python dependencies are no longer installed from this repo. The `mcp==1.29.0` and `wcmatch` 8.5.2 advisories listed here before were for that install and no longer apply.

Lab design limits (not scanner findings) are listed in README.md and THREAT_MODEL.md.

## Adding a dependency
Ask Andrew first (CLAUDE.md). Then, for each new package:
1. It exists on PyPI under this exact name (no typosquat) and links to its source repo.
2. It is maintained: a release or commit in the last 12 months.
3. Its license is OSI-approved and fine for an MIT repo.
4. It is pinned in `requirements.txt`, and `requirements-lock.txt` is regenerated (steps at the top of that file).
5. The OSV-Scanner job (`appsec / dependency-scan`) passes.

The pull request template has the same checklist.

## Repo settings
- Actions are pinned to full commit SHAs, and every workflow's token is read-only. `tests/test_repo_hygiene.py` checks both.
- Dependabot opens update PRs for pip, Actions and the Docker base image. Packages that pin each other (`mcp` with `mcp-types`, `httpx2` with `httpcore2`, and the langchain and langgraph family) are grouped so they update in one PR (DECISIONS D39).
- CODEOWNERS covers `.github/`, `tests/` and `THREAT_MODEL.md`.
- Branch ruleset on `main`: see DECISIONS D15.

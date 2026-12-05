# Security

This is a lab. Parts of it (`attacks/`, the scripted stand-in model) are vulnerable on purpose and run only in Docker on localhost.

## Reporting a problem
Please don't open a public issue for a vulnerability in the lab's own code. Once the repo is public, use GitHub's "Report a vulnerability" button on the Security tab, which opens a private advisory.

## What CI blocks (DECISIONS D14)
| Finding | What happens |
|---|---|
| A secret in any commit (gitleaks, full history) | Blocks the merge |
| A dependency finding rated high or critical that has a fixed release (OSV-Scanner) | Blocks the merge |
| A dependency finding with no known severity that has a fixed release | Blocks the merge (fail closed) |
| A medium or low finding, or any finding with no fix yet | Doesn't block. It goes in the list below and gets a GitHub issue. |

A finding found later is normal: fix it, add a regression test where a test can show it, and note it here.

## Known issues
Medium and low findings, and findings with no fix yet. Each line: package and version, ids, severity, status.

- None. OSV checked every package in `requirements-lock.txt` on 2026-12-05 with no results.

Lab design limits (not scanner findings) are listed in README.md and THREAT_MODEL.md.

## Adding a dependency
Ask Andrew first (CLAUDE.md). Then, for each new package:
1. It exists on PyPI under this exact name (no typosquat) and links to its source repo.
2. It is maintained: a release or commit in the last 12 months.
3. Its license is OSI-approved and fine for an MIT repo.
4. It is pinned in `requirements.txt`, and `requirements-lock.txt` is regenerated (steps at the top of that file).
5. The OSV-Scanner job passes.

The pull request template has the same checklist.

## Repo settings
- Actions are pinned to full commit SHAs, and every workflow's token is read-only. `tests/test_repo_hygiene.py` checks both.
- Dependabot opens update PRs for pip, Actions and the Docker base image.
- CODEOWNERS covers `.github/`, `tests/` and `THREAT_MODEL.md`.
- Branch ruleset on `main`: see DECISIONS D15.

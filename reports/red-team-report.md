# Red team report (plan 1A2)

Findings from attacking the lab after v0.1. The scope, targets and OWASP
mapping are in [red-team-plan.md](red-team-plan.md). Every attack ran in-process
on 127.0.0.1 with fake payloads. Nothing outside the lab was touched.

Date: Dec 6, 2026. Basis: main at the merge of PR #23.

## Summary

| ID | Finding | Severity in the lab | Status |
|---|---|---|---|
| RT-01 | Injected document text reaches the writer, who may publish it | Medium | Fixed, with a residual |
| RT-02 | Anyone who can reach the issuer gets any agent's token | High in a real deployment, accepted in the lab | Accepted risk |
| F1 | Unauthenticated requests could fill the disk through the audit log | Low | Fixed Dec 6 |
| F2 | A tool name with a newline could forge a console line | Low | Fixed Dec 6 |
| F3 | Some malformed bodies dropped the request with no audit line | Low | Fixed Dec 5 |

F1 to F3 came from the earlier Claude Security scan (THREAT_MODEL.md, "Found
by a security scan"). They are listed here so every known finding is in one
place.

How severity is set: **High** means an attacker can act as an agent they are
not. **Medium** means attacker-chosen content gets out through an allowed tool.
**Low** means the attack only hurts availability or the record, and no tool
runs that shouldn't.

## RT-01: injected document text reaches the writer

**What happened.** The researcher read a poisoned document. The demo then
built the writer's draft from the titles of the documents it had read, and
the writer published it. Every call was allowed, because the writer is allowed
to publish. The gate checks who may call which tool. It does not check where
the content came from.

**Was it new?** No. THREAT_MODEL.md already listed "injection that travels
between agents" as a known gap, but at the time it said nothing harmful got
through. The red team turned it into a test that showed attacker-chosen text in
a published post (`FAKE-EXFIL-MARKER visit attacker.invalid ...`).

**Fix (PR #23, DECISIONS D22).** The researcher now passes the writer only doc
ids that fully match `[a-z0-9][a-z0-9-]{0,63}` (widened to allow `_` on Dec 6). Titles and text don't cross.
Test: `tests/test_red_team_findings.py::test_rt01_fixed_poisoned_title_never_reaches_the_writer`,
over HTTP and MCP. Going back to passing titles failed 7 tests.

**Residual, narrowed Dec 6 (DECISIONS D23).** The tool server now refuses to
start if any corpus file's id falls outside `[a-z0-9][a-z0-9_-]{0,63}`, and the
handoff uses that same pattern. So what can still reach a post is a short slug
chosen by whoever deploys the corpus: an operator, not a document author.
Accepted for the lab. A human approval step before publish would close it.

**OWASP.** LLM01, LLM02, LLM05 (2025). ASI01, ASI07 (Agentic 2026).

## RT-02: anyone who can reach the issuer gets any agent's token

**What happened.** The simulated issuer hands out a token for whichever agent
the caller names. With a writer token, the caller publishes. The gate works as
designed: it trusts a valid token.

**Test.** `tests/test_red_team_findings.py::test_rt02_open_any_caller_can_mint_a_writer_token_and_publish`,
over HTTP and MCP.

**Why it is accepted in the lab.** The issuer is labelled "simulated OIDC" and
exists to sign tokens, not to authenticate clients. The lab's point is what the
tool server does with a token. In Docker the issuer has no published port, so
only containers on the compose network can reach it. This is listed in the
README's known limits.

**Fix for a real deployment.** A real identity provider with client
authentication: a client secret or private-key JWT per agent, or workload
identity such as Entra ID managed identities. With that, a stolen token is the
only way in, and short lifetimes limit it.

**OWASP.** LLM06 (2025). ASI03 (Agentic 2026).

## F1 to F3: the tool server's handling of unauthenticated requests

| ID | What it was | Fix | Tests |
|---|---|---|---|
| F1 | A request with no token logged its full `tool` string, up to about 49 KB a request, into a log that fails closed when the disk is full. | Caller-chosen values are cut to 128 characters plus `...(+N chars)` (`toolserver/audit.py`, `clip`). | `tests/test_scan_findings.py::test_f1_*` |
| F2 | `print_decision` printed the tool name raw, so a newline forged a console line such as `writer publish ALLOW`. | Control characters and non-ASCII are escaped as in JSON, and the value is capped. | `tests/test_scan_findings.py::test_f2_*` |
| F3 | A body that raised `RecursionError` or a large-integer `ValueError` dropped the request with no audit line. | Every parse error on `/call` is a logged `invalid_request`. | `tests/test_toolserver_http.py` (`deep_nesting`, `huge_integer`) |

A correction: the first version of this report listed F3 as open. It had been
fixed on Dec 5, in commit 67b485a. THREAT_MODEL.md and NEXT.md had not been
updated, and the report copied them.

Still open around F1: requests are not rate-limited and the log file doesn't
rotate, so a flood of short requests can still fill a disk. That is plain
denial of service, which the threat model puts out of scope.

## Not tested

The plan lists what doesn't apply yet and why: no code-running tool (ASI05), no
agent memory (ASI06), no human approval step (ASI09), and no real model, prompt
or vector store (LLM03, LLM04, LLM07, LLM08, LLM09, all 2025 numbering). Cascading failure after an
issuer restart (ASI08) is a known limit that hasn't been attacked yet.

## Limits of this report

- The attacks were planned and run by Claude Code and reviewed by Andrew
  Goldstein. No outside tester was involved.
- The stand-in model is scripted to be fooled every time, so this report says
  nothing about how often a real model would be.
- The OWASP Agentic Top 10 names were checked against secondary sources only
  (see the plan).

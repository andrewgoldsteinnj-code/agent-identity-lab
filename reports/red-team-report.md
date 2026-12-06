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
| F1 | Unauthenticated requests can fill the disk through the audit log | Low | Open |
| F2 | A tool name with a newline can forge a console line | Low | Open |
| F3 | Some malformed bodies drop the request with no audit line | Low | Open |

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
ids that fully match `[a-z0-9][a-z0-9-]{0,63}`. Titles and text don't cross.
Test: `tests/test_red_team_findings.py::test_rt01_fixed_poisoned_title_never_reaches_the_writer`,
over HTTP and MCP. Going back to passing titles failed 7 tests.

**Residual.** Whoever names a file in the corpus chooses its id, so up to 64
lowercase letters, digits and hyphens of their choosing can still appear in a
post. Closing that needs a provenance check on the server or a human approval
step before publish (NEXT.md).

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

| ID | What | Basis | Planned fix |
|---|---|---|---|
| F1 | A request with no token still logs its full `tool` string, up to about 49 KB per request. Nothing rotates the file. The log fails closed, so a full disk denies every call. | Code reading, not reproduced | Cap the logged tool name (for example 256 characters) |
| F2 | `print_decision` prints the tool name raw, so a newline forges a console line such as `writer publish ALLOW`. The JSONL audit file is not affected. | Reproduced | Print the tool name escaped (`repr`) |
| F3 | A body that raises `RecursionError` or a large-integer `ValueError` drops the connection with no response and no audit line. No tool runs. | Reproduced on Python 3.13 | Catch those errors, answer 400 and write a deny line |

All three are Low: no tool runs that shouldn't, and the audit file can't be
forged. They break the lab's promise that every request leaves a record (F3),
that the console is trustworthy (F2) and that the log can't be turned against
the lab (F1). Each fix is small and gets a test first.

## Not tested

The plan lists what doesn't apply yet and why: no code-running tool (ASI05), no
agent memory (ASI06), no human approval step (ASI09), and no real model, prompt
or vector store (LLM03, LLM04, LLM07, LLM08, LLM09). Cascading failure after an
issuer restart (ASI08) is a known limit that hasn't been attacked yet.

## Limits of this report

- The attacks were planned and run by Claude Code and reviewed by Andrew
  Goldstein. No outside tester was involved.
- The stand-in model is scripted to be fooled every time, so this report says
  nothing about how often a real model would be.
- The OWASP Agentic Top 10 names were checked against secondary sources only
  (see the plan).

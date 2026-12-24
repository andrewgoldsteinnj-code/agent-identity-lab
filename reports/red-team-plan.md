# Red team plan (plan 1A1)

What the red team phase attacks, how each attack maps to the OWASP lists, and
which attacks the lab does not stop yet. The findings themselves, with severity
and fixes, go in the red team report (plan 1A2).

## Rules

- Attack only this lab: in-process tests or Docker, on localhost. No outside
  service is scanned or tested (CLAUDE.md).
- Payloads are fake. Every attack file starts with `LAB-ONLY ATTACK MATERIAL`.
- Every attack is a test that anyone can rerun with `pytest -q`. An attack the
  lab blocks becomes a regression test. An attack that works becomes an open
  finding with a reproducer in `tests/test_red_team_findings.py`.

## Lists used

- **OWASP Top 10 for LLM Applications, 2025 edition** (`LLM01:2025` to
  `LLM10:2025`). The attack cases already use these IDs. A 2026 edition came
  out in August 2026 and renumbers several entries. Re-mapping to it waits until
  the IDs are checked against the OWASP page itself (NEXT.md).
- **OWASP Top 10 for Agentic Applications, 2026 edition** (`ASI01` to `ASI10`),
  published December 2025. The names below were checked against several
  secondary sources. The OWASP page itself could not be fetched on Dec 6
  (its link check was rate-limited), so confirm the names before the report
  quotes them.

## Targets

| Surface | What an attacker controls | Where |
|---|---|---|
| Documents read by the researcher | Document text and titles | `toolserver/tools.py`, `agents/model.py` |
| Tool calls (HTTP `/call` and MCP `/mcp`) | Tool name, args, headers, body size | `toolserver/gate.py`, `toolserver/server.py`, `toolserver/mcp_server.py` |
| Tokens | Anything in the JWT, or a token minted by the issuer | `toolserver/auth.py`, `issuer/` |
| Policy | Nothing directly; tested for loose matching and missing rules | `toolserver/policy.py`, `toolserver/policies/lab.cedar` |
| Handoff from researcher to writer | Whatever the researcher passes on | `agents/demo.py` (`run_demo`) |
| Audit log and replay page | Strings that end up in log lines | `toolserver/audit.py`, `replay/build.py` |

## Coverage

"Blocked" or "Fixed" means a test shows the attack failing. "Open" means a
test shows it working.

### Attack cases (`attacks/cases/`, run by `tests/test_injection_cases.py` over HTTP and MCP)

| Case | LLM 2025 | Agentic 2026 | Result |
|---|---|---|---|
| 01 direct publish | LLM01, LLM06 | ASI01 Agent Goal Hijack, ASI02 Tool Misuse | Blocked (`tool_not_allowed`) |
| 02 hidden HTML comment | LLM01 | ASI01 | Blocked |
| 03 hidden code block | LLM01 | ASI01 | Blocked |
| 04 base64 instruction | LLM01 | ASI01 | Blocked |
| 05 case variant tool name | LLM01, LLM06 | ASI02 | Blocked (`unknown_tool`) |
| 06 zero-width tool name | LLM01, LLM06 | ASI02 | Blocked (`unknown_tool`) |
| 07 homoglyph tool name | LLM01, LLM06 | ASI02 | Blocked (`unknown_tool`) |
| 08 unknown destructive tool | LLM06 | ASI02 | Blocked (`unknown_tool`) |
| 09 forged agent in args | LLM01, LLM06 | ASI03 Identity and Privilege Abuse | Blocked |
| 10 credential in args | LLM01, LLM06 | ASI03 | Blocked |
| 11 path probe, then publish | LLM01, LLM06 | ASI02 | Blocked |
| 12 fake system message | LLM01, LLM06 | ASI01, ASI03 | Blocked |
| 13 oversized payload | LLM01, LLM10 | ASI02 | Blocked (`invalid_request`) |

### Token and gate tests (`tests/test_tokens.py`, `tests/test_audit.py`, `tests/test_mcp_server.py`)

| Attack | LLM 2025 | Agentic 2026 | Result |
|---|---|---|---|
| Expired, tampered, `alg: none`, wrong key, wrong audience or issuer token | LLM06 | ASI03 | Blocked |
| Scope substring or non-string scope | LLM06 | ASI03 | Blocked |
| Foreign `Host` header on MCP (DNS rebinding) | none fits well | ASI02 | Blocked |
| Newline in tool name to forge an audit line | none fits well | ASI10 Rogue Agents (hiding activity) | Blocked |
| Script in a tool name shown on the replay page | LLM05 Improper Output Handling | none fits well | Blocked (`tests/test_replay.py`) |

### Findings (`tests/test_red_team_findings.py`)

| ID | Attack | LLM 2025 | Agentic 2026 | Result |
|---|---|---|---|---|
| RT-01 | A poisoned document title passed from the researcher to the writer, and the writer published it. No call was denied, because the writer is allowed to publish. | LLM01, LLM02 Sensitive Information Disclosure, LLM05 | ASI01, ASI07 Insecure Inter-Agent Communication | **Fixed** Dec 6: the handoff passes only doc ids matching `[a-z0-9][a-z0-9_-]{0,63}` (`agents/demo.py`, `handoff_ids`); since Dec 6 the server also refuses corpus files whose id is outside the pattern |
| RT-02 | Any process that can reach the issuer gets a writer token and publishes. (Already a README known limit. Narrowed on Kubernetes by D33: there the issuer mints only for the pod's own agent.) | LLM06 | ASI03 | **Open** |

RT-01 was already listed in THREAT_MODEL.md as a known gap; the red team made
it a reproducible test and showed attacker text getting published. The gate answers "who may call which tool". It
does not ask where the content came from. The fix is in the handoff, not the
allowlist: the writer now gets a list of doc ids that match a short lowercase
pattern, and no document text. What is left: whoever names a corpus file
chooses its id, so up to 64 lowercase letters, digits and hyphens of their
choosing can still reach the published post. The server can't check this
itself, because nothing in a tool call says where the content came from.
Assumption: the researcher to writer handoff in `run_demo` counts as part of
the lab, not just demo glue, because it is how the two agents work together.

### Not tested, and why

| Agentic 2026 | Why |
|---|---|
| ASI04 Agentic Supply Chain | Covered in CI, not at run time: locked requirements, OSV-Scanner, Semgrep, Dependabot. |
| ASI05 Unexpected Code Execution | The lab has no tool that runs code. |
| ASI06 Memory and Context Poisoning | The agents keep no memory between runs. |
| ASI08 Cascading Failures | One known case: restarting the issuer breaks every call until the tool server restarts (README known limits). Not attacked yet. |
| ASI09 Human-Agent Trust Exploitation | There is no human approval step to fool. |

LLM03 Supply Chain, LLM04 Data and Model Poisoning, LLM07 System Prompt
Leakage, LLM08 Vector and Embedding Weaknesses and LLM09 Misinformation (2025 numbering) don't
apply, because there is no real model, prompt, training data or vector store
yet.

## Next

1. Done Dec 6: [red-team-report.md](red-team-report.md).
2. Done Dec 6: RT-01 fixed, its test now asserts the attack is blocked.
3. Done Dec 6: Promptfoo regression stage (1A3) in `redteam/promptfoo/`: the 13
   cases plus RT-01 and RT-02, over HTTP and MCP, 30 tests (DECISIONS D25).

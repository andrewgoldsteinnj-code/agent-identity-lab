# AI agent security standard

What an AI agent system must do before it is trusted with tools, written from
the controls this lab already has (and the ones it doesn't). Each control says
what is required, why, how the lab meets it or doesn't, and how a reviewer
checks it. Each control is mapped to the OWASP Top 10 for LLM Applications 2026,
the OWASP Top 10 for Agentic Applications 2026, MITRE ATLAS, the NIST AI RMF and
NIST SP 800-53.

This is a lab standard. It shows how such a standard is built and evidenced. It
is not a policy any organization has adopted.

## Scope

Agents that call tools on someone's behalf: they hold a credential, read
content they didn't write, and can act. It covers the agent's identity, its
tool access, the content it reads and passes on, the services it talks to, the
log, the build pipeline, testing and the governance around it.

It does not cover model training, fairness, privacy law or content safety of
chat answers. Those need their own standards.

## Control families

| # | Family | Controls | What it answers |
|---|---|---|---|
| 1 | [Agent identity](01-agent-identity.md) | AID-1 to AID-5 | Who is calling, and can we prove it? |
| 2 | [Tool access](02-tool-access.md) | TAC-1 to TAC-7 | What may each agent do, and who decides? |
| 3 | [Untrusted content](03-untrusted-content.md) | UCH-1 to UCH-4 | What happens when the agent reads an attacker's words? |
| 4 | [Interfaces](04-interfaces.md) | IFC-1 to IFC-4 | How are the services exposed and limited? |
| 5 | [Audit](05-audit.md) | AUD-1 to AUD-5 | Can we see what happened, and trust the record? |
| 6 | [Build and supply chain](06-build-and-supply-chain.md) | BLD-1 to BLD-4 | What went into the system, and who approved it? |
| 7 | [Testing](07-testing.md) | TST-1 to TST-4 | How do we know the controls work? |
| 8 | [Governance](08-governance.md) | GOV-1 to GOV-6 | Who approves an agent, owns it and switches it off? |

Also:

- [mapping.md](mapping.md): every control against all five frameworks, and
  which controls answer each OWASP item.
- [intake-walkthrough.md](intake-walkthrough.md): one fictional agent use case
  taken from intake to approval with this standard.
- [sources.md](sources.md): where each framework ID was checked, and the
  OWASP LLM 2025 to 2026 crosswalk.

## How to read a control

Each control has:

- **Status in the lab**: Met, Partial, Gap or Not applicable. Partial and Gap
  say what is missing. Not applicable says when the control starts to apply.
- **Requirement**: what must be true. "Must" is implied.
- **Why**: the attack or failure it prevents.
- **In the lab**: the files and tests that show it, cited as
  `tests/<file>.py::<test name>`.
- **How to check**: what a reviewer does to confirm it, without reading the
  code.

## Status today

The counts are in [mapping.md](mapping.md#status-in-the-lab). The gaps that
matter most:

- **AID-4**: the issuer gives any caller any agent's token (red team finding
  RT-02). Everything that depends on identity is only as strong as the network
  around the issuer.
- **TAC-7**: nothing stops an allowed agent from publishing harmful content it
  was fed. RT-01 was narrowed in the handoff, not closed.
- **IFC-3**: plain HTTP between components.
- **TST-4**: no real model has been tested yet.

## Not covered

Two OWASP LLM 2026 items have no control here:

- **LLM07:2026 Misinformation.** About whether answers are right. That needs an
  evaluation of the model's output for the use case, not an access control.
  The intake walkthrough shows where that evaluation sits.
- **LLM08:2026 Hidden Context Exposure.** The lab has no system prompt or hidden
  context to expose. AID-5 keeps secrets out of agent context, which limits the
  damage if hidden context leaks.

## Keeping it honest

`tests/test_standard.py` runs with the rest of the suite. It checks that:

- every control in `controls.csv` has a section in exactly one family page, with
  the same title and status, and every section is in the CSV;
- every mapping cell is filled, and every `none` or `all` has a note;
- every framework ID used is in `framework_ids.csv` (the checked list);
- every file path and every `tests/<file>.py::<test name>` cited in the pages exists;
- every Met control cites at least one test, except the process controls BLD-3
  and GOV-3;
- `mapping.md` matches what `scripts/render_standard.py` writes;
- no page uses an em dash.

To change a mapping, edit `controls.csv`, then run
`python scripts/render_standard.py`.

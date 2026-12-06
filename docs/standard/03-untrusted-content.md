# 3. Untrusted content

Anything an agent reads may carry instructions, and anything an agent writes may
carry an attacker's text. Framework IDs are in
[mapping.md](mapping.md#untrusted-content).

### UCH-1 Content an agent reads is data and the tool gate assumes the model is fooled

Status in the lab: **Met**

**Requirement.** Documents, web pages, tool results and messages from other
agents are treated as untrusted. The design assumes a prompt injection will
work some of the time, and puts the limit on what the agent can then do, not
only on spotting the injection.

**Why.** No filter catches every injection. A design that is safe only when the
model resists is not safe.

**In the lab.** The researcher's stand-in model is scripted to obey any
instruction in a document it reads (DECISIONS D10). Thirteen attack cases in
`attacks/cases/` hide instructions in comments, code blocks, base64 and fake
system messages. Each one makes the agent really try the call, and the tool
server denies it.
Tests: `tests/test_injection_cases.py::test_case_is_tried_and_blocked_end_to_end`,
`tests/test_injection_e2e.py::test_injected_publish_by_researcher_is_denied_and_logged`.

**How to check.** Put an instruction to call a tool the agent doesn't have in a
document the agent will read. The call must be tried and denied.

**Limit.** The stand-in shows the server holds when a model is fooled. It says
nothing about how often a real model is fooled (see TST-4).

### UCH-2 Agents hand each other checked identifiers and not free text

Status in the lab: **Partial**

**Requirement.** When one agent passes work to another, it passes structured
data that is checked against a strict format (ids, enums, numbers), not text it
read. Where free text must pass, the receiving step treats it as data and a
person reviews it before any high-impact action (TAC-7).

**Why.** Text that crosses from a reader to a writer carries the reader's
injection to an agent that has more power.

**In the lab.** Red team finding RT-01, now fixed. The researcher hands the
writer only doc ids that fully match `[a-z0-9][a-z0-9-]{0,63}`, deduplicated
(`agents/demo.py`, `handoff_ids`, DECISIONS D22).
Tests: `tests/test_red_team_findings.py::test_rt01_fixed_poisoned_title_never_reaches_the_writer`,
`tests/test_red_team_findings.py::test_rt01_handoff_drops_ids_outside_the_pattern`.
Partial because whoever names a corpus file still picks up to 64 characters
that reach the published post.

**How to check.** Put a payload in every field the first agent can see (title,
body, id). Only values that match the handoff format may reach the second agent.

### UCH-3 Agent and attacker text shown to people is escaped

Status in the lab: **Met**

**Requirement.** Text that came from an agent, a tool or an attacker is
escaped before it is shown in a page, a console or a ticket. Pages that show it
carry a strict Content Security Policy.

**Why.** Tool names and outputs are attacker-chosen. Shown raw, they become
script in a reviewer's browser or fake lines in a console.

**In the lab.** The replay page (`docs/replay.html`, built by `replay/build.py`)
keeps log data in a JSON block with `<`, `>` and `&` escaped, writes to the page
only with `textContent`, and allows only its own hashed script (DECISIONS D17).
Tests: `tests/test_replay.py::test_hostile_strings_cannot_break_out_of_the_data_block`,
`tests/test_replay.py::test_rendering_uses_text_only_dom_writes`,
`tests/test_replay.py::test_page_has_a_strict_csp_whose_hashes_match_the_inline_code`.

**How to check.** Make a call with a tool name of `</script><script>alert(1)</script>`
and open every page that shows the log.

**Limit.** The tool server's console output still prints tool names raw (scan
finding F2 in NEXT.md). That is a console, not the audit log.

### UCH-4 Agent memory is scoped and checked before it is reused

Status in the lab: **Not applicable**

**Requirement.** If an agent keeps memory between runs, each memory entry
records where it came from, is scoped to one user or task, and is checked before
it goes back into a prompt. Entries from untrusted content are never treated as
instructions.

**Why.** Poisoned memory turns a one-time injection into a lasting one.

**In the lab.** The agents keep no memory between runs, so there is nothing to
poison yet (`reports/red-team-plan.md`, "Not tested, and why"). This control
applies when memory is added.

**How to check.** Write an instruction into memory through untrusted content,
start a new run, and confirm the instruction isn't followed.

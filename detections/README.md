# Sigma detections for the lab's audit log (plan 3B1, first part)

Nine Sigma rules that turn the tool server's audit log into alerts for the
attacks in the red team plan. Each rule is tested on real audit logs from the
lab: it must fire on its attack and stay quiet on clean traffic.

Built with Claude Code and reviewed by Andrew Goldstein. Rule status is
`experimental`: the rules have been run against sample logs, not against a
live SIEM.

## The rules

The OWASP LLM IDs in the Mapping column are from the 2025 edition. The 2026 edition renumbered the list (for example Excessive Agency is now LLM03), so a bare ID here means the 2025 one.

The log has one JSON line per tool call: `time`, `agent`, `tool`, `decision`, `reason` (DECISIONS D8).

| Rule file | Fires when | Level | Attack it covers | Mapping |
|---|---|---|---|---|
| `lab_agent_tool_outside_allowlist` | a verified agent is denied with `tool_not_allowed` | high | injected instructions, cases 01 to 04 and 09 to 12, the demo | LLM01, LLM06; ATLAS AML.T0051.001, AML.T0053 |
| `lab_agent_unknown_tool` | a call names a tool that doesn't exist | medium | cases 05 to 08 | LLM01, LLM06; ATLAS AML.T0053 |
| `lab_tool_name_hidden_characters` | the tool name has a character outside printable ASCII | high | cases 06, 07; finding F2 | LLM01; ATLAS AML.T0068 |
| `lab_tool_name_oversized` | the tool name was over 128 characters, so the log cut it short (`...(+N chars)`) | medium | finding F1 | LLM10; ATLAS AML.T0029 |
| `lab_forged_or_foreign_token` | the token fails on signature, issuer, audience or format | high | a token signed with someone else's key | LLM06; Agentic ASI03 |
| `lab_invalid_request` | the server refused a malformed or oversized body | low | case 13 | LLM10; ATLAS AML.T0029 |
| `lab_tool_call_denied` | any deny (informational, base event for the next rule) | informational | all of the above | |
| `lab_agent_deny_burst` | the same agent is denied 3 or more times in 5 minutes (Sigma correlation) | high | an agent working through several injected instructions | LLM01, LLM06; ATLAS AML.T0053 |
| `lab_agent_card_rejected` | a partner's A2A Agent Card fails its check (unsigned, unknown key, bad signature, malformed, or changed since approval) | high | poisoned agent cards, D32 and D36 | Agentic ASI04, ASI07; ATLAS AML.T0010, AML.T0109 |

OWASP ids are the LLM Top 10 2025 and Agentic Top 10 2026 ids the attack cases
already use (reports/red-team-plan.md). MITRE ATLAS ids and names were checked
against ATLAS data v5.6.0 (`dist/ATLAS.yaml` in the mitre-atlas/atlas-data
repo) on Dec 6, 2026. The rules carry no ATT&CK tags.

## Sample logs

`detections/samples/` holds 27 audit logs. Twenty are what the tool server wrote
while one scenario ran on a fresh local lab:

- `benign`: researcher searches and reads, writer publishes, over both HTTP and MCP. No rule may fire.
- `demo`: the lab's demo, with the poisoned document.
- `case-01` to `case-13`: each attack case alone, as in `tests/test_injection_cases.py`.
- `burst-four-cases`: four cases in one corpus, so one agent is denied four times in a row.
- `forged-token`, `f1-oversized-tool-name`, `f2-newline-tool-name`: direct requests to `/call`.
- `rt02-minted-writer-token`: RT-02. No rule fires, on purpose (see the limits).
- `card-*` (7 logs): agent card checks written by `agentcards.client.audited_check`, not the tool server. An approved card, four refusals, an outage (only the informational rule fires), and `card-burst`, where one partner's card is refused four ways in a row and the burst rule fires too.

Make them again with `python -m detections.samples`.

## How the rules are checked

1. **Against the samples, in pytest.** `tests/test_detections.py` runs every
   rule on every sample with `detections/sigma_eval.py`, a small matcher for
   the part of Sigma these rules use, and checks the exact set of rules each
   sample raises. It also makes the samples again on a fresh lab and checks the
   committed copies match. Changing the hidden-character regex to `[^a-z]`
   failed 16 tests; raising the burst threshold to 5 failed 2.
2. **With sigma-cli.** `scripts/convert_sigma.sh` runs `sigma check` and
   converts the rules for Splunk (SPL), Elastic (ES|QL and Lucene) and
   Microsoft Sentinel (KQL). The output is in `detections/converted/`.

sigma-cli is not a lab dependency. It was run from two scratch venvs because
the Kusto backend does not yet work with pySigma 2.x:

| Target | Packages |
|---|---|
| Splunk, Elastic | sigma-cli 4.1.2, pySigma 2.4.0, pysigma-backend-splunk 3.1.0, pySigma-backend-elasticsearch 2.2.0 |
| Sentinel (Kusto) | sigma-cli 3.1.0, pySigma 1.5.1, pySigma-backend-kusto 1.0.1 |

`sigma check` ran with the ATT&CK tag validator off (`-x attacktag`), because
that validator downloads ATT&CK data and the download was blocked here. The
rules have no ATT&CK tags for it to check.

The pipelines in `detections/pipelines/` scope each query to the lab's data:
`sourcetype="agent_identity_lab:audit"` in Splunk and
`event.dataset:agent_identity_lab.audit` in Elastic. The Kusto output has no
table name; put the table (for example a custom `AgentLabAudit_CL`) in front.

## Known limits

- **Not run in a SIEM yet.** The rules have been checked by the matcher above
  and converted by sigma-cli. Loading the samples into Splunk Free and Elastic
  and running the converted queries there is the next step of plan 3B1.
- **The matcher is not a SIEM.** It follows the Sigma spec for the features
  it supports and refuses everything else, but it uses Python's regex engine.
  Splunk, Elastic and Kusto regex dialects differ in details.
- **The burst rule counts differently per target.** The matcher uses a sliding
  5-minute window. The Splunk and ES|QL queries use fixed 5-minute buckets, so a
  burst that crosses a bucket edge can be missed. Splunk's `stats ... by agent`
  also drops events whose `agent` is null, so unauthenticated bursts need
  `fillnull value="(none)" agent` before the `stats`.
- **Elastic needs a mapping.** Regex rules need `tool` mapped as a `keyword`.
  The log caps tool names at 128 characters plus a short suffix, which fits
  under the default `ignore_above: 256`.
- **Time field.** The log's time is in `time`. Splunk needs it as `_time` and
  Elastic as `@timestamp` at ingest.
- **RT-02 is invisible here.** A writer token minted by an outsider produces a
  line identical to the writer's own publish. Catching it needs issuer logs
  (who asked for the token, from where), which the lab doesn't write yet.
- **Missing records can't be detected from the records.** A call denied with
  `audit_unavailable` usually leaves no line at all (D8). That needs a
  heartbeat or log-volume check outside Sigma.
- **Not covered:** `insufficient_scope` (the lab issuer always grants an
  agent's full scopes, so it can't be made to happen without changing the
  issuer), expired and missing tokens (too common from honest clients to alert
  on alone), `internal_error`, and MCP traffic the server doesn't audit (D18).

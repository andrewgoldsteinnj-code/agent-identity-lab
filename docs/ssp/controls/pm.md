# PM: Program Management

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### PM-5 System Inventory

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: GOV-1
POA&M: P-10

**Implementation.** At the program level, the inventory of AI agents is
`issuer/agents.py`. An agent that isn't listed there can't get a token, so it
can't call a tool. The lab is one system, described in
[system.md](../system.md).

**Evidence.** `tests/test_issuer_http.py::test_unknown_or_bad_agent_gets_400`.

**Gap.** No intake record per agent, so the inventory says who exists but not
why or with what risk tier (P-10).

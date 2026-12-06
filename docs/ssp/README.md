# SSP-style security package (practice)

**This is a practice package, not an ATO.** Nobody has authorized the Agent
Identity Lab to operate, and no assessor has reviewed this package. It shows how
a system security plan, control narratives and a POA&M are written and kept
true for a small AI agent system, using the lab as the system.

## Contents

| Part | What it holds |
|---|---|
| [system.md](system.md) | Identification, purpose, a practice categorization, users and roles, components, boundary diagrams for Docker Compose and kind, ports and protocols, data flow |
| [controls/](controls/README.md) | One narrative for each of the 42 NIST SP 800-53 controls the lab's security standard maps to, grouped by 800-53 family, with a status index |
| [poam.md](poam.md) | The plan of action and milestones, built from [poam.csv](poam.csv) |

## Scope

The narratives cover every SP 800-53 control named in the `nist_800_53` column
of `docs/standard/controls.csv`: 42 controls and enhancements in 13 families.
That is where the lab has something to say. It is not a baseline. The practice
categorization in [system.md](system.md) comes out Moderate, and the Moderate
baseline in SP 800-53B has many more controls, including whole families this
package doesn't touch (for example AT, CP, MA, MP, PE and PS). For a lab with
one owner, no staff, no facility and no personal data, most of those would be
inherited from the host or written as not applicable.

800-53 references are Rev. 5, at control level, using the titles checked in
`docs/standard/framework_ids.csv` (see `docs/standard/sources.md`). No
organization-defined parameters are assigned and no control statement parts
are answered one by one.

## How it relates to the standard

The lab's AI agent security standard (`docs/standard/`) holds 39 controls, each
mapped to 800-53. This package turns that mapping around: for each 800-53
control it says how the lab meets it, citing the standard's controls and the
same code and tests, rather than repeating the standard's text.

Status comes from the standard, with room for judgment in one direction:

- A narrative may say **Implemented** only if every standard control it cites
  is Met or Not applicable.
- If any cited standard control is Partial or Gap, the narrative says
  **Partially implemented** or **Planned**, and points to a POA&M row.
- A narrative may rate itself lower than the standard would. RA-5 (CI blocked
  by billing) and SC-13 (no FIPS 140 validated module) do, and say why.
- **Not applicable** only if every cited standard control is Not applicable.
  None are: SC-39, SI-7 and SR-4 map only to standard controls that are Not
  applicable, but the 800-53 control itself still applies, and the narrative
  says how.

## How to read a narrative

Each narrative has:

- **Implementation status**: Implemented, Partially implemented, Planned or Not
  applicable.
- **Origination**: System specific (the lab does it), Inherited (the platform
  does it) or Hybrid (both). Inherited and Hybrid name what is inherited.
- **Standard controls**: the controls in `docs/standard/` that map to this
  800-53 control.
- **POA&M**: the rows that track what is missing, if any.
- **Implementation**, **Evidence** (tests cited as `tests/<file>.py::<test>`),
  and **Gap** or **Limit**.

## Keeping it honest

`tests/test_ssp.py` runs with the rest of the suite. It fails when:

- an 800-53 control in the standard's mapping has no narrative, or a narrative
  names a control the mapping doesn't;
- a narrative's title differs from the checked title, or its standard controls
  differ from the mapping;
- a narrative's status breaks the rules above;
- a POA&M row and a narrative don't point at each other;
- a Partial or Gap control in the standard, or an open or accepted red team
  finding, has no POA&M row;
- a cited file or test doesn't exist;
- a container port in `deploy/kubernetes/` is missing from the ports table;
- `poam.md` or `controls/README.md` differs from what `scripts/render_ssp.py`
  writes;
- any page uses an em dash, or lacks the "not an ATO" label.

To change the POA&M, edit `poam.csv`. To change a narrative, edit its family
page. Then run `python scripts/render_ssp.py`.

## Known limits

- Practice only: no authorizing official, no independent assessment, no
  continuous monitoring plan.
- Covers 42 mapped controls, not a full baseline. No organization-defined
  parameters, no control parts.
- The categorization is a judgment for this package, not a formal FIPS 199
  exercise with SP 800-60 information types.
- Diagrams are Mermaid, drawn by hand from the manifests. The ports table is
  checked against the manifests; the arrows are not.
- POA&M milestones have no dates, by the lab's choice to plan by measures.
  A real POA&M would carry scheduled completion dates.
- No STIG or CIS benchmark results for the cluster are attached yet (plan 3C2).
- Built with Claude Code and reviewed by Andrew Goldstein.

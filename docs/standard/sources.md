# Sources and how the IDs were checked

Every framework ID in [controls.csv](controls.csv) is listed in
[framework_ids.csv](framework_ids.csv) with its title as the source gives it.
`tests/test_standard.py` fails if the mapping uses an ID that isn't in that
list. The list itself was made on 2026-12-06 by reading the sources below. No ID
was typed from memory.

| Framework | Version used | Source read | Checked at |
|---|---|---|---|
| OWASP Top 10 for LLM Applications | 2026 (`LLM01:2026` to `LLM10:2026`) | The OWASP GenAI project page `genai.owasp.org/top-10-for-llm-applications-2026/` | ID and title of all ten items |
| OWASP Top 10 for Agentic Applications | 2026 (`ASI01` to `ASI10`), published 2025-12-09 | The OWASP GenAI project page `genai.owasp.org/top-10-for-agentic-applications-2026/` and the resource page for the release | ID and title of all ten items |
| MITRE ATLAS | Data release 2026.11 (modified 2026-11-27) | The file dist/v6/ATLAS-2026.11.yaml in the mitre-atlas/atlas-data GitHub repo, which its README calls the authoritative source | ID and name of each technique and mitigation used. Sub-technique titles are written as parent name, colon, sub-technique name. |
| NIST AI RMF | AI RMF 1.0 (NIST AI 100-1, January 2023) | The PDF from `nvlpubs.nist.gov` | Full subcategory text of each subcategory used. MAP 1.1 is shortened, and says so. |
| NIST SP 800-53 | Rev. 5.2.0 | The OSCAL catalog JSON in the `usnistgov/oscal-content` GitHub repo | Control and enhancement titles. Enhancements are written `AC-3(2)`. |

## How to read a mapping

A mapping says the control helps with that item. It does not say the control
fully meets it. In particular:

- **OWASP and ATLAS techniques** name the threat a control answers.
- **ATLAS mitigations** (`AML.M...`) name the ATLAS mitigation the control is an
  instance of.
- **NIST AI RMF** subcategories are outcomes for an organization. A single
  technical control is evidence toward one, not the whole of it.
- **NIST SP 800-53** mappings are at control level. Control enhancements are
  named only where one fits clearly (`AC-2(3)`, `AC-3(2)`). No baseline
  (low, moderate, high) was applied, and no control statement parts were
  mapped.

## OWASP LLM 2025 to 2026

The lab's attack cases and red team plan use the 2025 IDs (DECISIONS D21). The
2026 edition renumbers several items and adds one. This standard maps to 2026.
The table below lines the two up by name, using the titles on each edition's
OWASP page.

| 2025 | 2026 |
|---|---|
| LLM01:2025 Prompt Injection | LLM01:2026 Prompt Injection |
| LLM02:2025 Sensitive Information Disclosure | LLM02:2026 Sensitive Information Disclosure |
| LLM03:2025 Supply Chain | LLM04:2026 Supply Chain |
| LLM04:2025 Data and Model Poisoning | LLM05:2026 Data and Model Poisoning |
| LLM05:2025 Improper Output Handling | LLM10:2026 Improper Output Handling |
| LLM06:2025 Excessive Agency | LLM03:2026 Excessive Agency |
| LLM07:2025 System Prompt Leakage | No item with this name. LLM08:2026 Hidden Context Exposure is the nearest by name; its scope was not compared in detail. |
| LLM08:2025 Vector and Embedding Weaknesses | LLM09:2026 Vector and Embedding Weaknesses |
| LLM09:2025 Misinformation | LLM07:2026 Misinformation |
| LLM10:2025 Unbounded Consumption | LLM06:2026 Unbounded Consumption |

Matching by name is a shortcut. Where an item's scope changed between
editions, this table won't show it.

## Agentic names

The red team plan quotes the Agentic items by shortened names (for example
"ASI02 Tool Misuse", "ASI04 Agentic Supply Chain") checked against secondary
sources. The official titles are now confirmed and are in
[framework_ids.csv](framework_ids.csv). Two are longer than the plan's:
ASI02 Tool Misuse and Exploitation, and ASI04 Agentic Supply Chain
Vulnerabilities.

## Not used

- **ISO/IEC 42001.** Paywalled, so control numbers can't be checked here.
- **MITRE ATT&CK.** ATLAS techniques that reuse ATT&CK IDs are cited by their
  ATLAS ID only.
- **NIST AI 600-1** (the Generative AI profile). Not mapped in this version.

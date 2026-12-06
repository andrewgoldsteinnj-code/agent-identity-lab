# PL: Planning

Practice package, not an ATO. How to read a narrative is in
[the package README](../README.md#how-to-read-a-narrative).

### PL-2 System Security and Privacy Plans

Implementation status: **Partially implemented**
Origination: System specific
Standard controls: GOV-2
POA&M: P-10

**Implementation.** This package is the system security plan: the system
description, boundary and ports in [system.md](../system.md), the control
narratives in this folder, and the [POA&M](../poam.md). It is kept with the
code it describes, and `tests/test_ssp.py` fails when it drifts from the
standard, the manifests or the files it cites. The threat model
(`THREAT_MODEL.md`) and the security standard (`docs/standard/`) carry the
detail the narratives point to.

**Evidence.** `tests/test_ssp.py::test_every_mapped_800_53_control_has_one_narrative`.

**Gap.** It covers the 42 controls the standard maps to, not a full baseline,
and it has no privacy content because the lab holds no personal data. No
agent has its own approval record (P-10).

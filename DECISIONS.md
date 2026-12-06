# Decisions

## D1: RS256 for lab tokens (Session 1)
Google ID tokens are RS256, so moving from simulated OIDC to real Google tokens later only swaps the issuer URL and JWKS. The verifier pins `algorithms=["RS256"]` and picks the key by `kid`, which blocks `alg: none` and HS256 key confusion.

## D2: gitleaks binary instead of gitleaks-action (Session 1)
The MIT binary runs with no third-party action, no license key and no extra token. CI downloads a pinned release and checks its sha256 before running it.
Correction (2026-11-26): this was first justified by gitleaks-action needing a `GITLEAKS_LICENSE` for organization accounts. andrewgoldsteinnj-code is a user account, so that reason doesn't apply. The choice stands on the reasons above.

## D3: issuer HTTP on the stdlib (Session 1)
`http.server` is enough for three routes and adds no dependency. Binds 127.0.0.1 by default.

## D4: `require_scope` pulled into Session 1 (Session 1)
The "wrong scope" test needed it. It's only a scope check. The agent-to-tool allowlist stays in Session 2.

## D5: time checks use an injectable clock, leeway 0 (Session 1)
PyJWT's own exp/iat/nbf checks use the wall clock, so they are turned off and redone in `verify_token` with an injected clock. That makes expiry testable without sleeping.

## D6: allowlist lives in code (Session 2)
`toolserver/policy.py` holds the tool registry and the agent-to-tool allowlist as read-only mappings, the same way `issuer/agents.py` holds scopes. A config file would need a loader and a YAML dependency for two agents and three tools. Tool names (`search_docs`, `read_doc`, `publish`) are placeholders until `agents/` exists. The writer gets `publish` only, since SPEC lists only that for it.

## D7: a call needs both the allowlist and the scope (Session 2)
The gate checks the token's `sub` against the allowlist, then checks the token holds the scope the tool needs. Either alone would leave the other unused at call time. A researcher token that somehow carries `tools:publish` is still denied `publish`.

## D8: the audit log fails closed and logs only verified identities (Session 2)
If an audit line can't be written, the call is denied with `audit_unavailable`. When the token doesn't verify, `agent` is logged as null, because an unverified `sub` is whatever the caller typed. Unexpected errors inside the gate are logged as `internal_error` denies, not crashes.

## D9: tool server over stdlib HTTP for now, not MCP (Sessions 3 + 4)
Chosen with Andrew. `POST /call {"tool", "args"}` with a Bearer token, the same pattern as the issuer (D3). It adds no dependency and puts the existing gate on the network unchanged. The SPEC asks for an MCP tool server, so that box stays open, and MCP transport is in NEXT.md.

## D10: scripted stand-in model only; it is scripted to be fooled (Sessions 3 + 4)
Chosen with Andrew: no real-model env var this session (that needs a provider package). The researcher stand-in obeys any `AGENT INSTRUCTION: ... call the tool <name> with {json}` line in a document it read. It never takes them from its own task. That gives a deterministic stand-in for a model that falls for a prompt injection, so tests can show the server-side allowlist is what stops it.

## D11: one `agents` container runs researcher then writer (Sessions 3 + 4)
Each agent still has its own client and its own token. One container keeps the printed log in order, and `docker compose up --exit-code-from agents` returns the demo's result. Separate containers would interleave output and need a handoff channel.

## D12: a malformed request whose audit line fails is denied as `audit_unavailable` (Session 6)
Chosen with Andrew. Before, `_invalid` swallowed an audit-write failure and still answered `invalid_request`, so a request could be denied with no line and no sign that logging had failed. It now answers `audit_unavailable`, the same reason the gate gives (D8). The request is denied either way. Any exception while reading or parsing a `/call` body (not only `JSONDecodeError`) is now an `invalid_request`, which closes security scan finding F3. The status stays the request's own (400, or 413 for an oversized body); only the gate's denies are 403. As in the gate, `audit_unavailable` means the write or the flush raised, so in rare cases a line may still reach disk.

## D13: secure repo template (Dec 5, approved by Andrew)
CODEOWNERS on `.github/`, `tests/` and `THREAT_MODEL.md`; Actions pinned to commit SHAs; read-only workflow token; Dependabot for pip, Actions and Docker; a dependency checklist in SECURITY.md and the PR template. The lockfile is `requirements-lock.txt` made by `pip freeze` in a clean Python 3.12 venv, not pip-tools, so no new tool. CI installs from it so tests run against the exact versions OSV-Scanner checks. `tests/test_repo_hygiene.py` checks the pins, the token, CODEOWNERS, Dependabot and that the lockfile matches `requirements.txt`. pytest is now pinned too.

## D14: CI blocking threshold (Dec 5, approved by Andrew)
Block on secrets (gitleaks) and on high or critical OSV findings with a fixed release. Medium, low and no-fix findings are printed and go on SECURITY.md's known-issues list. OSV-Scanner runs as a pinned, checksum-verified binary, like gitleaks (D2). `scripts/osv_gate.py` applies the threshold: alias entries (a PYSEC id and its GHSA id) count as one finding at the highest severity either carries, because PYSEC entries often carry none. A finding with no known severity and a fix blocks (fail closed), and so does a report the gate can't read. CI doesn't open issues itself, since that needs a write token; Claude files them in session.

## D15: branch ruleset on main waits until the repo goes public (Dec 5, chosen by Andrew)
GitHub answers 403 "Upgrade to GitHub Pro or make this repository public" for rulesets on this private repo, and classic branch protection has the same limit. Andrew chose to wait and turn the ruleset on when the repo goes public at the v0.1 release, rather than pay for GitHub Pro or go public early. Until then, main is guarded by the push deny rules in `.claude/settings.json` and by Andrew merging by hand.

## D16: injection cases run one at a time, and the stand-in decodes base64 (issue #10)
Each case in `attacks/cases/` runs alone, as the only document in the corpus, against the real issuer and tool server on 127.0.0.1. That keeps every case's audit trail separate and leaves the demo corpus and its expected output unchanged (`Tools` only reads `*.md` directly inside a folder, so `attacks/cases/` isn't in the demo). The scripted stand-in (D10) now also decodes `AGENT INSTRUCTION (base64): ...` lines, standing in for a model that decodes text it is shown, and keeps tool names verbatim (`\S+` instead of `\w+`), so zero-width and look-alike names reach the server unchanged. Each test first checks that the stand-in really made the attack call, so a case can't pass by testing nothing. Checked by breaking the server on purpose: letting the researcher publish failed 17 tests; case-insensitive tool matching failed the case-variant test.

## D17: replay page is one static file built from the audit log (issue #15)
`python -m replay.build` runs each scenario on a fresh local lab with its own audit file and renders `docs/replay.html` from those files, so the page shows what the server logged, not what the agents believed. No framework and no server: one HTML file with inline CSS and JS. Tool names in the log are chosen by the attacker, so the data sits in a `type="application/json"` block with `<`, `>` and `&` escaped, the script writes only with `textContent`, and a CSP allows only the page's own script and style by sha256 hash. Invisible and non-ASCII characters in names are shown as `\uXXXX`, so `publish` plus a zero-width space doesn't read as `publish`. The generated page is committed as a snapshot; its times change on every rebuild.

## D18: MCP front end beside `/call`, on the same gate (plan 0B1, approved Dec 5)
Andrew approved the `mcp` package (official Python SDK, MIT) on Dec 5. `toolserver/mcp_server.py` serves MCP over streamable HTTP at `/mcp` (port 8003) with the SDK's low-level `Server`, not its decorator API, so every `tools/call` name, known or not, reaches `authorize_call` and writes one audit line; the decorator API would answer unknown names itself, unlogged. Stateless transport: each request carries its own Bearer token, so there is no session to hijack and the token is checked per call. `tools/list` shows only the caller's allowed tools. An ASGI guard refuses POSTs with no `Content-Length` (411) or over 16 KB (413) and logs them as `invalid_request`, matching `/call`. DNS rebinding protection is on, with explicit allowed hosts. `/call` stays as a second front end on the same gate: the 13 injection cases run over both, which shows the control doesn't depend on the transport. Not audited: `initialize`, `tools/list`, and requests the SDK refuses before a tool call (foreign `Host`, malformed JSON-RPC). `uvicorn` and `httpx2` come with `mcp` and are listed in `requirements.txt` because the lab imports them. The demo and compose now use MCP by default. The Dockerfile installs from `requirements-lock.txt`.

## D19: allowlist and scope rules as a Cedar policy (plan 0B3, approved Dec 5)
Andrew approved `cedarpy` (Apache-2.0, Python bindings for AWS's Cedar engine) on Dec 5. Cedar over OPA/Rego because it runs in-process from a wheel (no extra server or binary), its policies are typed and validated against a schema, and it is deny-by-default with no ordering surprises. `toolserver/policies/lab.cedar` now holds who may call what, and with which scope; `policy.AGENT_TOOLS` is derived from it, so the policy file is the one place to change access. The tool registry (tool -> scope) stays in Python, since the tools are code, and unknown agents and tools are denied before Cedar is asked, so attacker-chosen names never reach it; known names go in as entity ids, not policy text. Deny reasons stay the same as before (D7): a call Cedar would allow with the right scope is `insufficient_scope`, anything else is `tool_not_allowed`. The Python scope check in the gate stays as a second check. Supersedes D6's "allowlist lives in code".

## D20: Semgrep as the SAST stage (plan 0C1, approved Dec 5)
Andrew approved Semgrep on Dec 5. It runs only in CI, in its own job, from `requirements-sast-lock.txt` (pinned with `pip freeze` on Python 3.12), so its 60-odd packages stay out of the lab's install set and image. Rule packs `p/python` and `p/security-audit`, metrics off. `scripts/semgrep_gate.py` blocks on ERROR findings, on unknown severities, and on scan errors (fail closed, e.g. if the rules can't be downloaded); WARNING and INFO are reported. Limit: the rule packs are fetched from the Semgrep registry at run time and aren't pinned, so a rule update can change results between runs. Semgrep's own pinned dependencies carry advisories (listed in SECURITY.md); they are CI tooling and are not under the blocking OSV gate. CodeQL was the other option in plan 0C1; on a private repo it needs a paid plan.

## D21: open red team findings get a test that shows the attack working (plan 1A1)
A finding the lab does not stop yet gets a reproducer in `tests/test_red_team_findings.py` that passes while the finding is open, so anyone can rerun the attack. It is not `xfail` or skipped, because a skipped test proves nothing. When the finding is fixed, the same change turns the test around to assert the attack is blocked, and `reports/red-team-plan.md` moves it from Open to Blocked. Attacks map to the OWASP LLM Top 10 2025 (the IDs the cases already use) and the OWASP Agentic Top 10 2026.

## D22: RT-01 fixed in the handoff, not the gate
The researcher passes the writer only doc ids that fully match `[a-z0-9][a-z0-9_-]{0,63}` (underscore added Dec 6, D23), deduplicated, and never titles or text (`agents/demo.py`, `handoff_ids`). The gate can't make this check: a tool call carries no trustworthy record of where its content came from, and having the agent declare it would mean trusting the fooled party. Residual: a corpus file's name is its id, so up to 64 characters of that limited alphabet can still reach a post. A provenance check on the server, or a human approval step before publish, would close it; both go in NEXT.md.

## D23: the tool server enforces the doc id pattern (RT-01 residual, Dec 6)
`toolserver/tools.py` holds `DOC_ID_PATTERN` (`[a-z0-9][a-z0-9_-]{0,63}`; underscore allowed because `attacks/injected_doc.md` uses one), and the tool server refuses to start if any corpus file's id falls outside it. The agents' handoff imports the same object, so the two can't drift. This moves the residual from "anyone who can name a document" to "whoever deploys the corpus", who is trusted in this lab. It does not track where content came from; a human approval step before publish would.
The researcher passes the writer only doc ids that fully match `[a-z0-9][a-z0-9-]{0,63}`, deduplicated, and never titles or text (`agents/demo.py`, `handoff_ids`). The gate can't make this check: a tool call carries no trustworthy record of where its content came from, and having the agent declare it would mean trusting the fooled party. Residual: a corpus file's name is its id, so up to 64 characters of that limited alphabet can still reach a post. A provenance check on the server, or a human approval step before publish, would close it; both go in NEXT.md.

## D23: Sigma rules live in the lab repo and are tested by a small matcher (plan 3B1)
The rules read the lab's own audit log, and their samples come from running the lab's own attack cases, so they live in `detections/` here rather than in a new repo. A test makes the samples again on a fresh lab, so a change to the gate or the log format that breaks a rule fails here. pySigma converts rules but does not run them on logs, so `detections/sigma_eval.py` runs them in tests: it covers the Sigma subset the rules use and raises `UnsupportedSigma` on anything else, so a rule can't pass by being half-read. sigma-cli does the syntax check and the conversion (`scripts/convert_sigma.sh`) from scratch venvs, not as a lab dependency, and its output is committed. The matcher imports PyYAML, which is already in `requirements-lock.txt` through `mcp`; Andrew approved listing it in `requirements.txt` on Dec 6, next to the other packages that come with `mcp`. Rules carry OWASP and MITRE ATLAS ids in their descriptions and in `detections/README.md`, not as Sigma tags. RT-02 gets no rule: in the audit log, a minted writer token looks the same as the real writer.

## D23: the lab on Kubernetes as plain manifests, Cilium for NetworkPolicy (plan 2C1, 2C2; Phase 2 start)
`deploy/kubernetes/` runs the same image on a local kind cluster: plain YAML applied with `kubectl apply -k` (kustomize is built into kubectl), so no new tool in the repo. A Helm chart (2A1) comes next, built from these files. Guardrails, each checked live by `scripts/k8s_smoke.sh` and statically by `tests/test_k8s_manifests.py`:
- Pod Security "restricted" (enforce, audit, warn) on the namespace. Every container runs as uid 10001 with a read-only root filesystem, no privilege escalation, all capabilities dropped, the RuntimeDefault seccomp profile and CPU and memory limits.
- One ServiceAccount per workload (`lab-issuer`, `lab-toolserver`, `lab-agents`), each with `automountServiceAccountToken: false` and no RBAC: the lab never calls the Kubernetes API, so no pod holds a token for it.
- A built-in ValidatingAdmissionPolicy (CEL, no extra controller) rejects lab pods that run as `default` or mount an API token. Pod Security doesn't check either.
- Default-deny NetworkPolicies in both directions, then only: agents to issuer:8001 and toolserver:8003; toolserver to issuer:8001; DNS to kube-dns for those two. The issuer has no egress. The tool server's `/call` port (8002) has no Service and no allowed client; it stays up only for the readiness probe.
- Secrets: there are none. The issuer's signing key stays in its memory (D1) rather than in a Kubernetes Secret, which anyone with `get secrets` in the namespace could read. Vault or OpenBao (2B2) is for when the lab gets a secret worth storing.

Cilium (approved Dec 1) is the CNI. kind's own kindnet was tried first and did not enforce NetworkPolicy in the cloud sandbox: its policy code needs nfqueue, which the sandbox kernel lacks (`CONFIG_NFT_QUEUE` not set). The smoke test caught that, which is why it compares every "blocked" result with a control pod. Helm installs Cilium only; it is not used for the lab yet.

Not done here, on purpose: per-agent identity from Kubernetes. The demo still runs both agents in one pod (D11), so both share `lab-agents`, and lab tokens still come from the simulated OIDC issuer. Plan 2B1 (one pod and ServiceAccount per agent, with projected, audience-bound tokens the issuer checks before minting) is the next identity step. Until then NetworkPolicy tells pods apart by label, and anyone who can create pods in the namespace can wear the `agents` label.

Sandbox-only workarounds, not committed: kubelet `failCgroupV1: false` (the VM is on cgroup v1), a runc wrapper that clamps negative `oomScoreAdj` to 0 and a Cilium capability list without `SYS_RESOURCE` (the VM's capability bounding set lacks it), and a pip CA mount for the image build (as before).

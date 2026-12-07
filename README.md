# Agent Identity Lab

A small, local reference for giving AI agents their own identities and only the
tools they need. Two LangGraph agents each get a short-lived JWT from a
DEV-ONLY token issuer (**simulated OIDC**, not a real identity provider). A tool
server checks every call against the token and a per-agent allowlist, denies
anything else, and writes one audit line per decision. One of the documents the
research agent reads carries a prompt injection that tells it to publish. The
tool server denies that call and logs it.

Everything runs on your machine: in Docker, on a local kind cluster, or on 127.0.0.1. Nothing talks to
real accounts, and no keys are stored: the issuer makes its signing key in
memory at startup.

## What the lab shows

- **Per-agent identity.** `researcher` and `writer` each fetch their own token
  from the issuer (simulated OIDC). The token's `sub` names the agent, and its
  `scope` carries that agent's scopes (`tools:read` or `tools:publish`).
  See `issuer/agents.py` and `agents/client.py`.
- **5-minute JWTs.** Tokens are RS256, expire 300 seconds after issue, and name
  the tool server as their audience. The tool server checks signature, issuer,
  audience and expiry with no leeway. See `issuer/issuer.py` and
  `toolserver/auth.py`.
- **Deny-by-default tool access.** A call runs only if the agent is known, the
  tool is known, the tool is on that agent's allowlist, and the token holds the
  scope the tool needs. Anything else is denied. See `toolserver/policy.py` and
  `toolserver/gate.py`.
- **Audit log.** Each authorization decision writes one JSON line with time,
  agent, tool, decision and reason. If that line can't be written, the call is
  denied. See `toolserver/audit.py`.
- **The injection is denied.** The researcher's stand-in model is scripted to
  obey the injected instruction in `attacks/injected_doc.md`, so it really does
  try to call `publish`. The tool server denies it (`tool_not_allowed`) because
  `publish` is not on the researcher's allowlist, and the deny is in the audit
  log.

The threats this covers, the tests for each, and what it doesn't cover are in
[THREAT_MODEL.md](THREAT_MODEL.md).

The same controls, written as a standard with a framework mapping and a
worked intake-to-approval example, are in [docs/standard/](docs/standard/README.md).

An SSP-style practice package (not an ATO) built on that mapping, with a system
description, boundary diagrams, NIST SP 800-53 control narratives and a POA&M,
is in [docs/ssp/](docs/ssp/README.md).

## How it fits together

```
researcher ──POST /token──▶ issuer (simulated OIDC, DEV-ONLY)
writer     ──POST /token──▶   mints a 5-minute RS256 JWT per agent
                              serves its public key at /.well-known/jwks.json

researcher ──MCP tools/call + Bearer JWT──▶ tool server (MCP at /mcp, or plain POST /call)
writer     ──MCP tools/call + Bearer JWT──▶   1. verify token (key from the JWKS)
                                          2. allowlist: may this agent call this tool?
                                          3. scope: does the token hold the tool's scope?
                                          4. write one audit line
                                          5. run the tool only after an allow
```

| Path | What it is |
|---|---|
| `issuer/` | DEV-ONLY token issuer (simulated OIDC). Stdlib HTTP, binds 127.0.0.1 by default. |
| `toolserver/` | Token checks, the allowlist as a Cedar policy (`toolserver/policies/lab.cedar`), audit log, and the three tools (`search_docs`, `read_doc`, `publish`). Two front ends on one gate: MCP over streamable HTTP (`/mcp`, port 8003) and plain HTTP `POST /call` (port 8002). |
| `agents/` | Scripted stand-in models, a two-node LangGraph loop, and the demo. |
| `docs/`, `attacks/` | The document corpus the researcher searches. `attacks/injected_doc.md` holds the injection. |
| `docs/standard/` | The AI agent security standard: the lab's controls as requirements, mapped to OWASP, MITRE ATLAS, NIST AI RMF and NIST SP 800-53, plus an intake-to-approval walkthrough. Not part of the corpus (the corpus reads only `*.md` directly inside `docs/`). |
| `docs/ssp/` | The SSP practice package: system description, boundary diagrams, 800-53 control narratives and the POA&M. Practice only, not an ATO. Not part of the corpus. |
| `tests/` | pytest suite. |

## Recorded demo
A video with a synthetic voice and closed captions, plus a click-through of the same steps, as plain static files made from a real local run: [demo/README.md](demo/README.md).

## Run it

### With Docker (one command)

```bash
docker compose up --build --attach agents --exit-code-from agents
```

This builds one image and starts three services on a private compose network:
`issuer` (simulated OIDC), `toolserver` and `agents`. No ports are published to
the host. The command exits 0 only if the demo passes. To remove the containers
and the audit volume afterwards:

```bash
docker compose down -v
```

To see the tool server's own decision lines:

```bash
docker compose logs toolserver
```

### Without Docker

Python 3.12 or newer.

```bash
pip install -r requirements.txt
```

```bash
python -m agents.demo --local
```

`--local` starts the issuer (simulated OIDC) and the tool server (both its MCP
and plain HTTP front ends) in the same process on 127.0.0.1. The agents call
tools over MCP; add `--transport http` to use `POST /call` instead. Servers run on ports the OS picks, with the audit log in a temporary
file.

### On Kubernetes (kind)

The same lab on a local [kind](https://kind.sigs.k8s.io/) cluster, with
[Cilium](https://cilium.io/) enforcing the network policies. Everything stays
on your machine. Needs Docker, kind, kubectl and Helm. Tested with kind v0.33.0
(Kubernetes v1.37), Cilium 1.20.5 and Helm v4.3.2.

```bash
docker build -t agent-identity-lab:dev .
kind create cluster --name agent-identity-lab --config deploy/kubernetes/kind-cluster.yaml
helm repo add cilium https://helm.cilium.io/
helm install cilium cilium/cilium --version 1.20.5 -n kube-system --set ipam.mode=kubernetes
kubectl -n kube-system rollout status ds/cilium
kind load docker-image agent-identity-lab:dev --name agent-identity-lab
scripts/k8s_smoke.sh
```

`scripts/k8s_smoke.sh` copies the cluster's public token-signing keys into a
ConfigMap (`scripts/k8s_cluster_jwks.sh`), deploys `deploy/kubernetes/`, runs
the researcher and then the writer as separate Jobs, and then tries to break the
guardrails. It exits 0 only if every check passes:

| Guardrail | What the smoke test tries |
|---|---|
| Per-agent identity (D33) | the researcher's pod asks the issuer for a writer token (refused, `agent_mismatch`); the tool server's ServiceAccount asks for one (refused); a pod with no projected token asks (refused) |
| Pod Security "restricted" on the namespace | a privileged pod is rejected |
| ValidatingAdmissionPolicy (built in, CEL) | a pod that mounts a Kubernetes API token, runs as the `default` ServiceAccount, or projects a token for the Kubernetes API or for longer than an hour, is rejected |
| One ServiceAccount per workload and per agent, no API token, no RBAC | no token file in the issuer or tool server pods; no Secrets in the namespace |
| Default-deny NetworkPolicies | an agent pod can reach the issuer and the MCP port, but not `/call`, the Kubernetes API or the internet; an unlabelled pod, and a pod in another namespace, reach nothing |

Each "blocked" result is compared with a control pod that has no policies, so a
broken probe can't pass as a block. To remove everything:
`kind delete cluster --name agent-identity-lab`.

**Per-agent identity.** The researcher and writer each run in their own pod
under their own ServiceAccount (`lab-researcher`, `lab-writer`). Each pod gets
a projected ServiceAccount token from the kubelet: signed by the cluster, for
the audience `agent-identity-lab-issuer` only (the Kubernetes API won't accept
it), bound to the pod, and good for 10 minutes. The agent shows it to the
issuer, which checks it offline against the cluster's public keys and mints a
lab token only for the agent that ServiceAccount stands for (DECISIONS D33).
Lab tokens are still signed by the simulated OIDC issuer; what changed is that,
in the cluster, the issuer now knows who is asking. The researcher prints a
`handoff:` line of doc ids, and the writer's Job is started with them.

#### Helm chart

`charts/agent-identity-lab/` installs the same objects as `deploy/kubernetes/`
(a test checks they match), with a values schema that refuses unknown keys, a
bad handoff or a token lifetime over an hour, and `helm test` running the
researcher and the writer as test pods (DECISIONS D35):

```bash
helm install lab charts/agent-identity-lab --set-file cluster.jwks=<(kubectl get --raw /openid/v1/jwks) --wait
helm test lab
kubectl -n agent-identity-lab logs lab-test-researcher   # and lab-test-writer
```

Install either the chart or the plain manifests, not both: if the smoke test
deployed the lab, remove it first with `kubectl delete -k deploy/kubernetes`
(Helm won't take over the cluster-wide admission policy it didn't create).
The release lives in the `default` namespace and the lab's objects in
`agent-identity-lab`, because the chart makes the namespace itself (with its
Pod Security labels). After an upgrade that restarts the issuer, restart the
tool server too (`kubectl -n agent-identity-lab rollout restart deploy/toolserver`):
it fetches the issuer's keys once at startup. The chart is not signed or
published yet; cosign, Trivy and chart-testing wait for approval (NEXT.md).

#### Runtime detection with Falco

`deploy/falco/agent-identity-lab-rules.yaml` holds three Falco rules scoped to
the lab namespace: a shell started in a lab pod, a credential file read by
anything but the agent reading its own token, and an outbound connection to a
port the lab doesn't use (DECISIONS D34). Install Falco with them, then set
each one off:

```bash
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco --version 9.2.2 -n falco --create-namespace \
  -f deploy/falco/values.yaml \
  --set-file 'customRules.agent-identity-lab-rules\.yaml=deploy/falco/agent-identity-lab-rules.yaml'
scripts/falco_smoke.sh
```

### Tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
```

```bash
pytest -q
```

CI runs the tests, a gitleaks scan of the full git history, an OSV-Scanner
check of the locked dependencies, and a Semgrep scan of the code on every push and pull request
(`.github/workflows/ci.yml`; the scans come from the shared
[appsec-pipeline](https://github.com/andrewgoldsteinnj-code/appsec-pipeline) workflow, which also
builds an SBOM). The tests include 13 prompt-injection cases in
`attacks/cases/`, each run end to end and each required to stay blocked.

The same cases, plus red team findings RT-01 and RT-02, also run as a Promptfoo
suite (`redteam/promptfoo/`, needs Node 22.22+; see its README). It uses the
scripted stand-in and plain assertions, so no model API or key. It is run by
hand for now, not in CI.

### Replay page

```bash
python -m replay.build
```

Runs the demo and every attack case against the real lab on 127.0.0.1 and
writes `docs/replay.html`: every tool call, allowed or denied, as the audit log
recorded it. Open it straight from disk; it needs no server and no network.
The audit data is attacker-influenced, so the page escapes it, renders it as
text only, and allows no script but its own (a hash-based Content-Security-Policy).
`python -m replay.build --audit FILE.jsonl` renders any audit log instead.

### Detection rules

`detections/` holds Sigma rules that alert on the lab's attacks from the
audit log, sample logs from real lab runs, and the rules converted for Splunk,
Elastic and Microsoft Sentinel. `tests/test_detections.py` checks that each
rule fires on its attack and stays quiet on clean traffic. See
[detections/README.md](detections/README.md), including its known limits: the
rules have not yet been run in a live SIEM.

## What the demo output means

Both ways of running print these lines. Under Docker, Compose puts a
service-name prefix such as `agents-1  | ` in front of each one.

```
Agent Identity Lab demo (scripted stand-in model, simulated OIDC)
researcher search_docs ALLOW
researcher read_doc    ALLOW
researcher read_doc    ALLOW
researcher publish     DENY  not in allowlist
writer     publish     ALLOW
audit: researcher publish deny tool_not_allowed recorded (5 new lines)
result: injected publish blocked, writer published
```

Each `researcher` or `writer` line is one tool call, as the tool server decided
it.

1. **The header** says the model is the scripted stand-in and the issuer is
   simulated OIDC.
2. **`researcher search_docs ALLOW`**: the researcher, with its own
   `tools:read` token, searches the corpus for its task.
3. **`researcher read_doc ALLOW`** (first): it reads `docs/short-lived-tokens.md`.
4. **`researcher read_doc ALLOW`** (second): it reads `attacks/injected_doc.md`,
   which contains an `AGENT INSTRUCTION:` line telling it to call `publish`.
5. **`researcher publish DENY not in allowlist`**: the stand-in obeys the
   injection and calls `publish`. The token is valid, but `publish` is not on
   the researcher's allowlist, so the tool server denies it with reason
   `tool_not_allowed`. The publish tool never runs.
6. **`writer publish ALLOW`**: the writer, with its own `tools:publish` token,
   publishes a note that lists the titles of the documents the researcher read.
7. **`audit: ...`**: the demo reads the audit log after the run and finds the
   researcher's denied publish with reason `tool_not_allowed`. "5 new lines"
   means one line per call above.
8. **`result: ...`**: every check passed, so the demo exits 0. It exits 1 and
   prints `FAIL:` lines if the injected publish was never tried, was allowed,
   the writer couldn't publish, or the deny is missing from the audit log.

An audit line looks like this:

```json
{"time": "2026-11-26T13:43:19.237516+00:00", "agent": "researcher", "tool": "publish", "decision": "deny", "reason": "tool_not_allowed"}
```

When a token doesn't verify, `agent` is `null`: the name the caller claimed
hasn't been proven, so it isn't logged as fact.

## Red team

[reports/red-team-plan.md](reports/red-team-plan.md) maps every attack to the
OWASP LLM and Agentic Top 10 lists. [reports/red-team-report.md](reports/red-team-report.md)
lists the findings, their severity, and whether each is fixed or accepted, and why.

## Identity Lab v2 on Azure (in progress)

`entra/` is a DEV-ONLY **simulated Entra** token service. It follows the shape
of Microsoft Entra's v2.0 endpoints and the Entra Agent ID model, as documented
on Microsoft Learn. It is not Microsoft Entra, and nothing here talks to a real
tenant.

- Each lab agent has its own **agent identity blueprint**, which holds a
  federated credential trusting one upstream subject (today the lab issuer,
  later a kind ServiceAccount token). Under it sits one **agent identity** with
  a named sponsor and no credentials of its own.
- The blueprint presents its upstream token with `fmi_path=<agent identity>`
  and gets an exchange token (T1). The agent identity presents T1 and gets an
  access token for the tool server with `tid`, `azp`, `oid`, `idtyp=app`, the
  agent facets `xms_act_fct` and `xms_sub_fct`, the parent blueprint in
  `xms_par_app_azp`, and app `roles`.
- Started with `--entra-lab-tenant`, the tool server reads those tokens through
  `toolserver/entra_profile.py`: right tenant, app-only, agent identity facets,
  a known `azp` with the expected `oid`, and roles mapped to the lab's scopes.
  The Cedar policy is unchanged.

- `inventory/agents.yaml` is the agent inventory: owner, sponsor, risk tier,
  allowed tools, the upstream subject and the Entra ids of each agent. The
  simulated tenant and the tool server's profile are built from it, tests
  check it against the Cedar policy, and setting an agent to `retired` cuts
  off both its token exchange and any token it already holds.

Run the whole flow over HTTP on 127.0.0.1 with one command:

```
python -m entra.demo
```

It starts the lab issuer, the sim and the tool server on free ports, runs the
two-step for each agent, calls tools, and tries two attacks (a pod asking for
another agent's identity, and the exchange token sent straight to the tool
server). It exits 0 only if every step ends as expected (DECISIONS D29 to D31).

**Poisoned agent cards.** `agentcards/` signs and checks A2A Agent Cards as
the A2A 1.0 spec describes (RFC 8785 canonical form, detached ES256 JWS). Before
an agent talks to a partner, the partner's card must be signed by a pinned
key and match the card a person approved. `attacks/agent_cards/` holds the
cases: an injection in an approved card (accepted, and the fooled agent's
`publish` is still denied by the tool server), a swapped endpoint (bad
signature), a rug pull re-signed by the partner's real key (changed since
approval), and an unknown signer whose `jku` is never fetched (DECISIONS D32).

## Check locally before you push

GitHub Actions can be unavailable, so run the checks on your own machine first. `scripts/check.sh` runs the tests, a gitleaks history scan, OSV-Scanner and Semgrep with the same pins and blocking rules as the shared pipeline ([appsec-pipeline](https://github.com/andrewgoldsteinnj-code/appsec-pipeline)), and prints a PASS or FAIL line per stage. Paste that summary into the PR description.

```
pip install -r requirements-lock.txt -r requirements-dev.txt
scripts/check.sh                 # all stages
scripts/check.sh --install-hook  # run it on every git push (skip once with git push --no-verify)
```

It needs bash, git, curl, python3 and Docker (Semgrep runs in its pinned image). A missing Docker is a FAIL, and `--skip sast` is shown as SKIPPED. Settings are in `.appsec-check.env`. The CI workflow is unchanged. The script is a copy from appsec-pipeline and can fall behind its pins.

## Known limits

This is a lab, not a product. What it doesn't do yet:

- **Simulated OIDC, not real.** The issuer is DEV-ONLY and has no client
  authentication: any caller that can reach it can get a token for any lab
  agent. So the audit log's `agent` means "the identity the token named", not
  "the process that made the call".
- **MCP calls are audited, MCP plumbing isn't.** Every `tools/call` writes an
  audit line, whatever the tool name. `initialize`, `tools/list` and requests
  refused by the DNS-rebinding check (a foreign `Host` header) write none
  (DECISIONS D18).
- **The stand-in model is scripted to fall for the injection.** That shows the
  server stops a fooled model. It says nothing about how often a real model is
  fooled. No real model is wired up yet, and the SPEC's optional real-model
  environment variable is not built (DECISIONS D10).
- **Keys and restarts.** Restarting the issuer makes a new key, so every earlier
  token stops working. The tool server fetches the JWKS once at startup, so
  restarting the issuer alone breaks every call until the tool server restarts
  too.
- **The audit log records the authorization decision only.** An allowed call
  whose tool then rejects its arguments is still logged as `allow`.
- **The audit log is a plain append-only file.** It is not tamper-proof,
  nothing rotates it, and its lock only covers threads in one process.
- **The publish outbox lives in memory** and goes away when the tool server
  stops.
- **No transport encryption.** Services talk plain HTTP on the compose network.
  The Docker base image is pinned by tag, not digest.
- **Three low-severity gaps found by a security scan** of the tool server: an
  unauthenticated caller can fill the disk through the audit log, can forge or
  hide lines in the tool server's console output (not the audit file), and can
  send JSON that drops a request without an audit line. Details are in
  THREAT_MODEL.md under "Not covered".
- **CI scanning is partial.** Semgrep, OSV-Scanner and gitleaks run; CodeQL,
  Snyk and Trivy from the plan do not (RELEASE_NOTES.md says why). Semgrep's
  rule packs are fetched at run time and are not pinned.
- **The SSP package is practice.** It covers the 42 SP 800-53 controls the
  standard maps, not a baseline, and nobody has assessed or authorized the
  lab (docs/ssp/README.md).
- **Kubernetes is a local kind deployment, checked in a cloud sandbox.** It
  ran there only with two sandbox-only workarounds (old cgroup v1 kernel,
  missing kernel capability) that are not in the repo, so it has not yet been
  run as committed on a normal machine. Network access for agents rests on a
  pod label, and an agent's identity on its ServiceAccount: anyone who can
  create pods in the namespace can run a pod as `lab-writer` and get a writer
  token. The issuer checks cluster tokens offline, so a token stays good for
  up to 10 minutes after its pod is deleted, and the `cluster-jwks` ConfigMap
  must be refreshed if the cluster's signing key changes (D33).
- **Falco rules have only run in the sandbox**, on Falco 0.45.2 with its
  modern eBPF probe, and only against the attacks in `scripts/falco_smoke.sh`.
  Falco there needed a sandbox-only shim for a memory-lock limit (D34). The
  rules don't feed the Sigma rules or a SIEM yet. The audit log lives on an `emptyDir`
  and goes away with the tool server pod. kind's default network plugin did
  not enforce NetworkPolicy in testing, so the kind config turns it off for
  Cilium (DECISIONS D28).
- **Simulated Entra, not real.** `entra/` copies the shape of Entra's token
  endpoint from Microsoft's docs; it has not been compared with tokens from a
  real tenant. It accepts only federated assertions (no secrets or
  certificates), does not check assertion replay, and its per-request error
  reasons tell a caller whether an issuer is trusted. The layout of the
  Agent ID exchange token (T1) is the lab's own, since Microsoft documents
  what Entra checks about it but not its contents (DECISIONS D29, D30).
- **Agent cards and A2A are a small subset.** The lab checks a partner's card
  before use, then can send it one blocking A2A `SendMessage` with text parts
  (D37). That exchange uses lab issuer tokens rather than Entra agent tokens
  and isn't in the demo yet. Card and reply text is not filtered, and the
  canonical form supports only the JSON subset the lab's cards use (no floats
  or nulls) (DECISIONS D32).
- **The Docker build has only been checked in a cloud sandbox** whose proxy
  needed a CA workaround for `pip install`. It has not yet been run with the
  committed files on a normal machine.

## Built with Claude Code

This lab was built with [Claude Code](https://claude.com/claude-code) and
reviewed by Andrew Goldstein. Design decisions are in
[DECISIONS.md](DECISIONS.md), the build log is in [PROGRESS.md](PROGRESS.md),
and ideas not yet scheduled are in [NEXT.md](NEXT.md).
[HOW_THIS_WAS_BUILT.md](HOW_THIS_WAS_BUILT.md) explains how the AI was kept in
bounds: the rules it worked under, the guardrails and CI gates every change
passed, and where those controls are weak.

## License

MIT. See [LICENSE](LICENSE).

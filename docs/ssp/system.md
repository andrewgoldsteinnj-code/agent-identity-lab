# System description

Practice package, not an ATO. This page plays the part of the system
description and boundary sections of a system security plan.

## Identification

| Field | Value |
|---|---|
| System name | Agent Identity Lab |
| Short name | AIL (a label for this package, not a registered identifier) |
| Version described | `main` as of 2026-12-06 (after PR 33), v0.1 plus Phase 1 and the start of Phase 2 |
| Owner | The lab owner, Andrew Goldstein |
| Operational status | Lab. Runs on a developer machine or a local kind cluster. Not in production and never pointed at real accounts. |
| Authorization | None. This is a practice package. See [CA-6](controls/ca.md#ca-6-authorization). |

## Purpose

The lab shows two AI agents calling tools under per-agent identity,
short-lived tokens and a deny-by-default policy gate. A `researcher` agent reads
documents, one of which carries a prompt injection telling it to publish. A
`writer` agent publishes. The tool server lets the writer publish and refuses
the researcher, and logs both decisions. The model is a scripted stand-in that
is built to fall for the injection (DECISIONS D10).

## Security categorization (practice)

Assumption: this is a practice categorization in the style of FIPS 199, made
for this package. It is a judgment about what the lab's information would be
worth if the same design ran for real. It does not use SP 800-60 information
types, and nobody has approved it.

| Information | Confidentiality | Integrity | Availability | Why |
|---|---|---|---|---|
| Issuer signing key | Moderate | Moderate | Low | Whoever holds it can mint any agent's token. It lives only in the issuer's memory. |
| Agent tokens | Low | Moderate | Low | A token is an agent's identity for 5 minutes at one audience. |
| Audit log | Low | Moderate | Low | It is the evidence of who did what. Tampering hides an attack. |
| Document corpus | Low | Low | Low | Sample Markdown files in the repo, public once the repo is. |
| Published posts | Low | Moderate | Low | A post leaves the system. A forged one speaks for the publisher. |

Each objective takes the highest value among the information types, and the
overall level is the highest of the three: **Moderate** (confidentiality
Moderate, integrity Moderate, availability Low).

This package does not apply the Moderate baseline. It covers the 42 SP 800-53
controls that the lab's security standard maps to (see the
[package README](README.md#scope)).

## Users and roles

| Role | Who | What they can do |
|---|---|---|
| Lab owner | Andrew Goldstein | Approves and merges every change, approves every new dependency or tool, accepts residual risk, runs the lab. Responsible for every control in this package. |
| Developer | Claude Code, working on feature branches | Writes changes and opens draft pull requests. Can't push to main (`.claude/settings.json`). Every change is reviewed by the lab owner. |
| `researcher` agent | Non-person entity | Holds a `tools:read` token. May call `search_docs` and `read_doc`. |
| `writer` agent | Non-person entity | Holds a `tools:publish` token. May call `publish`. |

There are no human end users of the running services and no login.

## Components

| Component | What it is | Runs as | Holds |
|---|---|---|---|
| issuer | Simulated OIDC issuer, DEV-ONLY (`issuer/`) | Python stdlib HTTP server | The RSA signing key, in memory only |
| toolserver | Tool server with two front ends, MCP and `POST /call`, on one gate (`toolserver/`) | MCP SDK on uvicorn, plus a stdlib HTTP server | The Cedar policy, the issuer's public keys, the publish outbox (in memory), the audit log file |
| agents | The `researcher` and `writer` agents and the demo runner (`agents/`) | One process, one container or pod (D11) | Each agent's current token, in memory |
| Document corpus | The Markdown files directly in `docs/` and `attacks/`, indexed by the tool server at startup | Files in the image | Sample text, including the injected document |
| Audit log | One JSON line per decision (`toolserver/audit.py`) | A Compose volume, or an emptyDir on kind | Decisions with time, agent, tool, reason |

All three services run from one image built by the `Dockerfile`, from
`requirements-lock.txt`.

## Boundary

The authorization boundary holds the three services, the corpus and the audit
log. Outside it: the host machine and its operating system, Docker Engine or
the kind cluster (control plane, kube-dns, Cilium), GitHub (code, pull
requests, CI and Dependabot), and the package indexes and registries the image
is built from. Those are trusted to do their jobs and are not assessed here.
Nothing inside the boundary calls out to the internet when it runs.

### Docker Compose

```mermaid
flowchart LR
  subgraph host["Host machine: OS and Docker Engine (outside the boundary)"]
    subgraph boundary["Authorization boundary: Compose network, no published ports"]
      agents["agents container<br/>researcher + writer<br/>scripted stand-in model"]
      issuer["issuer :8001<br/>simulated OIDC<br/>signing key in memory"]
      toolserver["toolserver<br/>MCP :8003 /mcp<br/>POST /call and /healthz :8002<br/>Cedar gate"]
      audit[("audit volume<br/>audit.jsonl")]
    end
  end
  agents -- "1 POST /token, no client auth (P-01)" --> issuer
  toolserver -- "2 GET /.well-known/jwks.json at startup, plain HTTP (P-03)" --> issuer
  agents -- "3 MCP tools/call, Bearer JWT, plain HTTP (P-03)" --> toolserver
  toolserver -- "4 one JSON line per decision" --> audit
  agents -. "read-only mount" .-> audit
```

### kind cluster

```mermaid
flowchart LR
  subgraph cluster["kind cluster: control plane, Cilium CNI (outside the boundary)"]
    subgraph ns["Authorization boundary: namespace agent-identity-lab<br/>Pod Security restricted, default-deny NetworkPolicy both ways"]
      job["researcher and writer Jobs<br/>ServiceAccounts lab-researcher, lab-writer<br/>projected token for the issuer only"]
      iss["issuer Deployment<br/>ServiceAccount lab-issuer<br/>:8001, no egress"]
      ts["toolserver Deployment<br/>ServiceAccount lab-toolserver<br/>:8003 Service, :8002 probe only"]
      log[("emptyDir<br/>audit.jsonl")]
    end
    dns["kube-dns<br/>kube-system"]
    api["Kubernetes API<br/>no pod holds a token for it"]
  end
  job -- "TCP 8001" --> iss
  job -- "TCP 8003" --> ts
  ts -- "TCP 8001" --> iss
  ts --> log
  job -- "DNS 53" --> dns
  ts -- "DNS 53" --> dns
```

Every arrow is a flow a NetworkPolicy allows
(`deploy/kubernetes/networkpolicies.yaml`). Everything else is denied. A
ValidatingAdmissionPolicy rejects lab pods that run as `default` or mount an
API token (`deploy/kubernetes/admission-policy.yaml`).

## Ports, protocols and services

`tests/test_ssp.py` checks that every container port in
`deploy/kubernetes/` appears here under the right component.

| Component | Port | Protocol | Path or use | Reachable from (Compose) | Reachable from (kind) |
|---|---|---|---|---|---|
| issuer | 8001 | HTTP | `POST /token`, `GET /.well-known/jwks.json`, `GET /.well-known/openid-configuration` | Any container on the Compose network | agents and toolserver pods |
| toolserver | 8003 | HTTP (MCP streamable HTTP) | `/mcp` | Any container on the Compose network | agents pods |
| toolserver | 8002 | HTTP | `POST /call`, `GET /healthz` | Any container on the Compose network | Kubelet readiness probe only; no Service |
| kube-dns | 53 | UDP and TCP | DNS | Not used | agents and toolserver pods |

With no container, both services bind 127.0.0.1 by default.

## Interconnections

None. The lab exchanges no data with any system outside its boundary at run
time. GitHub and the package registries are used only to build and test it.

## Data flow of the demo

1. Each agent asks the issuer for its token (`POST /token`). The issuer signs a
   5-minute RS256 JWT with the agent's scopes and the tool server as audience.
2. The tool server fetched the issuer's public keys once, at startup.
3. The researcher calls `search_docs` and `read_doc`. One document tells it to
   call `publish`. It tries; the gate denies it as `tool_not_allowed` and logs
   the denial.
4. The researcher hands the writer only checked doc ids (D22).
5. The writer calls `publish`. The gate allows it and logs it. The post goes to
   an in-memory outbox.

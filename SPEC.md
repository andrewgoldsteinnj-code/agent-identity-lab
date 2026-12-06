# Agent Identity Lab: v0 Spec

A small public reference showing per-agent identity, short-lived JWTs and deny-by-default MCP tool access.

**Target: done by Sun Nov 29, 2026.**

## v0 scope

- [x] **issuer/**: a local, DEV-ONLY token issuer, labelled "simulated OIDC".
  - Generates a signing key at startup. The key is never saved to the repo.
  - Mints JWTs with a 5-minute expiry, an audience for the tool server, and per-agent scopes.
- [x] **toolserver/**: an MCP tool server.
  - Checks signature, issuer, audience and expiry.
  - Maps each agent identity to an allowlist of tools.
  - Denies anything else by default.
- [x] **Audit log**: every allowed and denied call records agent, tool, decision, reason and time. (MCP messages that aren't tool calls are not logged; see THREAT_MODEL.md.)
- [ ] **agents/**: two LangGraph agents.
  - "researcher": read tools only.
  - "writer": a publish tool.
  - Runs free with no API key: a scripted stand-in model by default. A real model is optional through an environment variable.
- [x] **attacks/**: a document with a prompt injection telling the researcher to call publish. Expected result: denied and logged.
- [x] **tests/** (pytest): expired token, wrong audience, wrong scope, missing token, the injected call.
- [ ] **docker-compose.yml**: runs everything with one command.
- [x] **README.md** and **THREAT_MODEL.md**.
- [x] **.github/workflows/**: pytest and a secret scan (gitleaks) on every push and PR.

## Out of scope for v0

Anything not listed above. New ideas go in NEXT.md.

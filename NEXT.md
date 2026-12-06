# Next: ideas, not scheduled

Collected during setup and Session 1. None of these are in v0 scope unless Andrew moves them in.

## Repo and GitHub settings (Andrew's to change)
- **Branch protection on main.** The push deny rules in `.claude/settings.json` match on patterns and can be bypassed (`git -C . push ...`).
- **"Keep my email addresses private"** in GitHub settings. GitHub-made merge commits used the real email.
- **Delete the merged `setup`, `issuer`, `policy`, `progress-update`, `agents` and `claude/ecstatic-goldberg-cec9u7` branches.**
- **Create the five session issues on GitHub**, if wanted.

## Guardrails
- **PreToolUse hook that parses `git push` targets.** Sturdier than deny patterns for blocking pushes to main.
- **Bash deny rules for reading secret files** (`cat .env*` and similar). The Read deny doesn't cover Bash.
- **CI runs twice on PR branches** (push + pull_request). Could limit `push` to main.

## Identity
- **Issuer client authentication** (per-agent secret or mTLS). Today any local caller gets any agent's token.
- **Key rotation with several `kid`s in the JWKS**, so a restart doesn't invalidate live tokens.
- **Real Google-signed tokens** in place of simulated OIDC. Then drop the "simulated" label.

## Tool server and audit log
Collected during Session 2.
- **Keep the original deny reason when the audit write fails.** Today the caller only sees `audit_unavailable`. This was the one /code-review finding left unfixed.
- **Token `jti` in each audit line**, so a call can be traced back to the token that made it.
- **Tamper-evident audit log**: each line carries a hash of the previous one, plus rotation. Today it's a plain append-only file.
- **Several processes writing one audit file.** The lock in `AuditLog` only covers threads in one process.

## Agents and tool server (from Sessions 3 + 4)
- **Real model through an env var** (D10), e.g. a provider package behind `LAB_MODEL`. Needs a dependency, which needs approval.
- **Refetch the JWKS on an unknown `kid`**, so an issuer restart doesn't need a tool server restart.
- **Pin the base image by digest** in the Dockerfile.
- **Record tool errors in the audit log**, not just the authorization decision.

## From Session 5 (docs, security scan, final review)
- **Cap or replace the logged tool name** (scan F1). Log only names in `policy.TOOLS` and a placeholder for anything else, so an unauthenticated caller can't add ~49 KB per request to the fail-closed audit log. Consider rate-limiting unauthenticated denies and rotating the file.
- **Escape the tool name in console output** (scan F2). `print_decision` in `toolserver/server.py` prints it raw, so a newline forges a console line. Print `repr(tool)` or the JSON-escaped value.
- **Catch every exception around `json.loads` in `/call`** (scan F3). Deep nesting (`RecursionError`) and integers over 4300 digits (`ValueError`) drop the request with no audit line. Route them to `invalid_request`, with a catch-all in `do_POST`. Also: `_invalid` swallows an audit-write failure, so a malformed request can be denied with no line. Then tick the Audit log box in SPEC.md.
- **Fix two overstated code comments**: `toolserver/__init__.py:1` says "MCP tool server" (it is plain HTTP, D9), and `docker-compose.yml:2` says "nothing is reachable from the host" (on Linux the host can reach container bridge IPs). Also soften `docs/short-lived-tokens.md` ("the audit log can say who did what") and `toolserver/server.py:7` ("Every POST /call writes exactly one audit line", see F3).
- **Check `jti`** so a token can't be replayed inside its 5 minutes.
- **Show injection that travels between agents**: the writer's draft is built from what the researcher read (`agents/demo.py:78-82`), and the writer may publish. A demo and a mitigation (e.g. treating handed-over text as data, or a human check before publish) would round out THREAT_MODEL.md.
- **Run the compose demo unmodified on a normal machine.** In the cloud session `pip install` in the image failed TLS behind the session proxy; it only passed with a scratchpad CA override. Then tick the docker-compose box in SPEC.md.
- **Cloud environment setup script**: `/etc/docker/daemon.json` (the mirror.gcr.io registry mirror) was missing in the Session 5 container although the environment has a script that writes it.
- **Repo-local git identity** with the GitHub noreply address, so session commits aren't authored by the global `Claude` identity.
- **Run gitleaks locally across all branches and PR refs.** CI scans only the pushed ref's history.

## From the secure template session (Dec 5)
- **Turn on the main ruleset the day the repo goes public** (D15): PR required, required checks `test`, `secret-scan`, `dependency-scan`, no force push, no deletion.
- **Pin the gitleaks and OSV-Scanner versions through Dependabot or a scheduled check.** Dependabot doesn't see binaries fetched with curl.
- **Pin Semgrep's rule packs** (download them into the repo or a pinned image), so rule updates can't change CI results unannounced (D20).
- **A workflow that files GitHub issues for medium and low findings**, with an `issues: write` token scoped to that one job.

## From issue #10 (injection cases)
- **Mention the 13 cases in README.md and THREAT_MODEL.md** once PR #7 is merged.
- **Promptfoo version of these cases** (plan item 1A3), once a real model is wired up. The stand-in only shows the server holds when a model is fooled.

## From the replay page (issue #15)
- **Browser test for the replay page in CI.** Today the page was checked by hand in headless Chromium; Playwright would be a new dev dependency.
- **Publish `docs/replay.html` with GitHub Pages** once the repo is public.

## From the MCP server (plan 0B1)
- **Audit `tools/list` and SDK-refused MCP requests** (foreign Host, bad JSON-RPC), so the log covers the whole MCP surface, not only tool calls.
- **Drop `/call`** once nothing needs it, to shrink the attack surface to one front end.

## From the v0.1 gate review
- **Trivy image scan in CI** (plan 0C1). New tool, needs Andrew's OK.
- **CodeQL** once the repo is public (free there; paid on a private repo).
- **Run the claude-security whole-repo scan** in a session that has workflows turned on, as the plan's gate review asks.

## From the red team plan (plan 1A1)
- **Re-map attack cases to the OWASP LLM Top 10 2026** once its IDs are checked against the OWASP page (it renumbers several entries). Also confirm the Agentic Top 10 names there.
- **Close RT-01's residual** (a doc id of up to 64 chars still reaches the post): a server-side provenance check, or a human approval step before publish (D22).
- **Attack ASI08** (cascading failure): issuer restart breaks every call.

## From the Sigma rules (plan 3B1)
- **Run the converted rules in Splunk Free and Elastic** on the sample logs (the rest of 3B1). Both are free; installing them needs Andrew's OK.
- **Issuer audit log** (who asked for which agent's token, from where), so RT-02 can be detected.
- **Heartbeat or log-volume check** for the audit log, since `audit_unavailable` leaves no line.
- **Rules for Falco output** once Phase 2 runs the lab on Kubernetes.
- **Submit generic rules upstream** to SigmaHQ if a public log format for MCP tool calls appears.

## From the Kubernetes deployment (D23)
- **Helm chart** (plan 2A1) built from `deploy/kubernetes/`, with a values schema and `helm test` running the smoke checks.
- **Per-agent identity from the cluster** (plan 2B1): researcher and writer in their own pods and ServiceAccounts; the issuer checks a projected, audience-bound ServiceAccount token before it mints that agent's lab token. This also closes "issuer client authentication" above inside the cluster.
- **Cilium identity-aware or DNS-aware policies**, so network access doesn't rest on a pod label anyone in the namespace can set; or an admission rule that only the lab's own workloads may carry the `agents` label.
- **Audit log on a PersistentVolume** (or shipped off the pod), so it outlives the tool server pod.
- **Run the kind steps on a normal machine** and record the result; so far only the cloud sandbox, with workarounds, has run them.
- **Pin the Cilium images by digest** in the README install command.
- **Threat model section for the cluster** (plan 2C4) and Falco rules (2C3).

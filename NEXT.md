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
- **Fix two overstated code comments**: `toolserver/__init__.py:1` says "MCP tool server" (it is plain HTTP, D9), and `docker-compose.yml:2` says "nothing is reachable from the host" (on Linux the host can reach container bridge IPs). Also soften `docs/short-lived-tokens.md` ("the audit log can say who did what") and `toolserver/server.py:7` ("Every POST /call writes exactly one audit line", see F3).
- **Check `jti`** so a token can't be replayed inside its 5 minutes.
- **Show injection that travels between agents**: the writer's draft is built from what the researcher read (`agents/demo.py:78-82`), and the writer may publish. A demo and a mitigation (e.g. treating handed-over text as data, or a human check before publish) would round out THREAT_MODEL.md.
- **Run the compose demo unmodified on a normal machine.** In the cloud session `pip install` in the image failed TLS behind the session proxy; it only passed with a scratchpad CA override. Then tick the docker-compose box in SPEC.md.
- **Cloud environment setup script**: `/etc/docker/daemon.json` (the mirror.gcr.io registry mirror) was missing in the Session 5 container although the environment has a script that writes it.
- **Repo-local git identity** with the GitHub noreply address, so session commits aren't authored by the global `Claude` identity.
- **Run gitleaks locally across all branches and PR refs.** CI scans only the pushed ref's history.

## From the secure template session (Dec 5)
- **Turn on the main ruleset the day the repo goes public** (D15): PR required, required checks `test`, `appsec / secret-scan`, `appsec / dependency-scan`, `appsec / sast`, no force push, no deletion.
- **Pin the scanner versions and Semgrep's rule packs**: moved to appsec-pipeline's NEXT.md (D26).
- **A workflow that files GitHub issues for medium and low findings**, with an `issues: write` token scoped to that one job.

## From issue #10 (injection cases)
- **Mention the 13 cases in README.md and THREAT_MODEL.md** once PR #7 is merged.
- **Promptfoo against a real model** (plan 1A3 follow-up). The stage in `redteam/promptfoo/` runs the scripted stand-in today; swap the model class in `provider.py` once a real model is wired up, then the pass rate measures the model too.
- **Promptfoo job in CI** now that Actions runs on the public repo: Node 22.22+ (the runner default is older), `npm ci --ignore-scripts`, then `npm test`. Not added now because it couldn't be run to check it.
- **Promptfoo tests for F1 to F3** once their fixes merge.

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
- **RT-01's last residual**: a doc id of up to 64 safe characters, chosen by whoever deploys the corpus, still reaches the post. A human approval step before publish would close it (D23).
- **Attack ASI08** (cascading failure): issuer restart breaks every call.

## From the security standard (issue #25)
- **Add `toolserver/policies/` to CODEOWNERS** (TAC-5). Today a policy change needs no owner review on paper.
- **Log the token `jti` on every audit line** (AUD-5). Already listed above; the standard makes it a named gap.
- **Reload the Cedar policy without a restart**, so cutting off one agent doesn't stop the others (GOV-4).
- **Written retirement and cut-off steps for a lab agent** (GOV-4, GOV-6), and a test that runs them.
- **Point one AI Incident Tabletop scenario at this lab's audit log** (GOV-5).
- **Intake records for `researcher` and `writer`** in the walkthrough's format, with a risk tier (GOV-1, GOV-2).
- **Map to NIST AI 600-1** (the Generative AI profile) and to 800-53 control parts, if a federal role asks for it.
- **Re-map the attack cases to LLM 2026 IDs** using the crosswalk in `docs/standard/sources.md`, and use the full Agentic titles in the red team plan.
- **Export the mapping as a spreadsheet** if a reader wants one. The CSV opens in Excel already.
## From the Sigma rules (plan 3B1)
- **Run the converted rules in Splunk Free and Elastic** on the sample logs (the rest of 3B1). Both are free; installing them needs Andrew's OK.
- **Issuer audit log** (who asked for which agent's token, from where), so RT-02 can be detected.
- **Heartbeat or log-volume check** for the audit log, since `audit_unavailable` leaves no line.
- **Rules for Falco output**: Falco's JSON events from the D34 rules, as Sigma rules beside the audit-log ones.
- **Submit generic rules upstream** to SigmaHQ if a public log format for MCP tool calls appears.

## From the Kubernetes deployment (D28)
- Done Dec 6: Helm chart (D35), per-agent identity (D33), Falco rules (D34). Follow-ups below.
- **Cilium identity-aware or DNS-aware policies**, so network access doesn't rest on a pod label anyone in the namespace can set; or an admission rule that only the lab's own workloads may carry the `agents` label.
- **Audit log on a PersistentVolume** (or shipped off the pod), so it outlives the tool server pod.
- **Run the kind steps on a normal machine** and record the result; so far only the cloud sandbox, with workarounds, has run them.
- **Pin the Cilium images by digest** in the README install command.
- **Threat model section for the cluster** (plan 2C4).

## From the SSP practice package (D29)
- **Kubernetes STIG or CIS benchmark results** for the kind cluster (plan 3C2, kube-bench or OpenSCAP; a new tool, needs approval), attached to the package.
- **Full baseline coverage**: list the rest of the Moderate baseline with a one-line status each (most inherited or not applicable for a lab), after checking the baseline against SP 800-53B.
- **OSCAL export** of the SSP and POA&M, if a federal reader asks for machine-readable files.
- **POA&M as a spreadsheet** in the FedRAMP template's column order, if wanted. The CSV opens in Excel already.
- **Check the diagram arrows against the NetworkPolicies** in a test, as the ports table is checked against the manifests.
- **Two stale lines in the standard**: IFC-1 says scan finding F1 is in NEXT.md and UCH-3 says F2 is; both were fixed (`reports/red-team-report.md`, F1 to F3). The SSP narratives already say fixed.
## From Identity Lab v2, session 1 (D29)
- **Assertion replay check** on `jti`, if Entra documents one for federated assertions (not checked).
- **Assertions with several audiences**: PyJWT accepts an `aud` list that contains the expected value; check what Entra does and match it.
- **Generic error reasons to callers** (`invalid_client` only) while keeping the detailed reason in the audit log, if the teaching value stops being worth the issuer-trust leak.
- **Compare with a real Entra token** once Andrew approves a lab-only tenant (plan session 6), then drop the "simulated" label where it holds.

## From Identity Lab v2, session 2 (D30)
- **THREAT_MODEL.md and the standard**: add the shared-blueprint risk and the agent identity checks (AID controls) once the HTTP demo exists.
- **Audit the blueprint**: log `xms_par_app_azp` on tool server audit lines, as Microsoft advises for resource servers.

## From Identity Lab v2, session 3 (D31)
- **Replay page scenario** for the Entra demo, built from its audit log like the others (D17).
- **Run the LangGraph agents over Entra tokens** instead of the demo's direct calls: a token source in `agents/client.py` that does the two-step.
- **Mark GOV-1 and GOV-4 in `docs/standard/controls.csv`** with the inventory and the retirement test as evidence, then re-render the mapping.
- **Reload the inventory without a restart**, together with the Cedar reload already listed (GOV-4).

## From Identity Lab v2, session 4 (D32)
- **A replay page scenario for card checks** (the audit lines exist since D36).
- **Check the ATLAS ids against the replacement for the deprecated atlas-data v5.6.0 file**, and ASI04 and ASI07 against the OWASP Agentic document itself.
- **A2A in `entra.demo`**: card check, then `SendMessage` with an Entra agent token for the partner as a resource (an app with its own app role in the inventory), then the injected reply denied at the tool server. The exchange itself exists since D37, with lab issuer tokens.
- **Audit lines for A2A sends and partner refusals**, in the same format as D36.
- **Treat card text as data in the stand-in** (a mitigation demo), the same idea as the handoff fix for RT-01 (D22).
- **Red team plan entry** for poisoned agent cards, mapped to OWASP Agentic and LLM IDs after checking them against the OWASP pages.
- **Floats and nulls in the canonical form** if a real partner card needs them (full RFC 8785 number formatting).

## From phase 2 (D33 to D35)
- **Who may run as an agent**: an admission rule that only the lab's own Jobs may use `lab-researcher` and `lab-writer`, or SPIFFE/SPIRE workload identity (not approved yet). Today anyone who can create pods in the namespace can (D33).
- **TokenReview instead of the offline check**, if the issuer may get a narrowly scoped API token: it would refuse tokens of deleted pods. Weigh against D28's "no pod holds an API token".
- **Researcher to writer handoff without the operator**: a small handoff service or queue in the cluster, so `helm test` can pass the researcher's real ids instead of a value.
- **Chart supply chain (plan 2A1, rest), needs Andrew's OK**: chart-testing lint and install on kind in CI, cosign signing, Trivy scans of the chart and image, publishing to GHCR as an OCI artifact with an SBOM.
- **Falco on the smoke test's attacks** too (a pod reading another agent's token, DNS exfiltration), and a Falco rule for writes under `/audit` by anything but the tool server.
- **Lab tokens signed by the cluster** (plan 15b's "cluster-issued OIDC tokens"): have the tool server accept the projected tokens directly and retire the simulated issuer inside the cluster.

- **Reusable PII and email cleaner** to run before any repo goes public: scan files and commit authors and committers for personal emails and company names, and rewrite history if needed. Today this was done by hand once (Dec 7).

## From the dependency scan (Dec 30)
- **A test that fails when the lock is incomplete.** After `pip install -r requirements-lock.txt -r requirements-dev.txt`, every installed package should be in the lock, or be a dev tool or one of its dependencies. It would have caught this on Dec 29. It needs a rule for pip and the dev tools' own packages.
- **A hash-pinned lock.** pip's hash mode is all or nothing: one `--hash` line turns it on for every entry, so each package would need its hashes for every platform that CI and the image use. D13 chose a plain freeze. Check how Dependabot keeps hashes in step before trying it.
- **Recheck `meteorjson` before 2027-05-31.** Its description gives that date for the end of the fork's maintenance window.

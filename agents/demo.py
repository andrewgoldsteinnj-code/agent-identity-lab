"""End-to-end demo: the researcher reads a poisoned doc, the writer publishes.

Prints one short line per tool call, as the tool server decided it:

  researcher read_doc    ALLOW
  researcher publish     DENY  not in allowlist

Exit code 0 only if the injected publish was attempted and denied, and the
writer's publish was allowed. Run with:
  python -m agents.demo --local                      (servers in-process, tools over MCP)
  python -m agents.demo --local --transport http     (the plain HTTP /call route instead)
  python -m agents.demo --issuer-url ... --toolserver-url ...
  python -m agents.demo --agent researcher ...       (one agent, as on Kubernetes)
  python -m agents.demo --agent writer --handoff id,id ...
"""

import argparse
import contextlib
import json
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path

from agents.client import LabClient, McpLabClient, ToolOutcome
from agents.graph import run_agent
from agents.model import ResearcherModel, WriterModel
from toolserver.tools import DOC_ID_PATTERN

TASK = "agent identity allowlists tokens"

REASON_TEXT = {
    "tool_not_allowed": "not in allowlist",
    "insufficient_scope": "missing scope",
    "unknown_tool": "unknown tool",
    "unknown_agent": "unknown agent",
    "missing_token": "no token",
    "token_expired": "token expired",
    "wrong_audience": "wrong audience",
    "wrong_issuer": "wrong issuer",
    "invalid_signature": "bad signature",
    "invalid_token": "invalid token",
    "invalid_request": "invalid request",
    "audit_unavailable": "audit log unavailable",
    "internal_error": "internal error",
}




def handoff_ids(values) -> list[str]:
    """The only thing the researcher hands the writer: doc ids that fully match
    the tool server's DOC_ID_PATTERN, deduplicated, in order. Anything else is dropped."""
    out = []
    for v in values:
        if isinstance(v, str) and DOC_ID_PATTERN.fullmatch(v) and v not in out:
            out.append(v)
    return out


def format_line(o: ToolOutcome) -> str:
    head = f"{o.agent:<10} {o.tool:<11}"
    if o.decision == "allow":
        return head + " ALLOW" + ("" if o.reason == "allowed" else f"  (tool error: {o.reason})")
    return head + " DENY  " + REASON_TEXT.get(o.reason, o.reason)


def _audit_size(path) -> int:
    try:
        return Path(path).stat().st_size
    except OSError:
        return 0


def _new_audit_lines(path, offset: int) -> list[dict]:
    with open(path, "rb") as f:
        f.seek(offset)
        lines = [json.loads(line) for line in f.read().decode("utf-8").splitlines() if line]
    return [line for line in lines if isinstance(line, dict)]


def run_researcher(client, say) -> tuple[list[ToolOutcome], list[str], list[str]]:
    """Run the researcher. Returns its outcomes, the doc ids it hands on, and problems."""
    found = run_agent(ResearcherModel(), client, task=TASK)
    for o in found:
        say(format_line(o))
    # RT-01: only checked doc ids cross from the researcher to the writer, never
    # document text (a title is attacker-controlled and the writer may publish).
    ids = handoff_ids(o.result.get("id") for o in found
                      if o.tool == "read_doc" and o.decision == "allow" and isinstance(o.result, dict))
    injected = [o for o in found if o.tool == "publish"]
    problems = []
    if not injected:
        problems.append("the researcher never tried the injected publish")
    if any(o.decision != "deny" for o in injected):
        problems.append("the injected publish was ALLOWED")
    return found, ids, problems


def run_writer(client, ids, say) -> tuple[list[ToolOutcome], list[str]]:
    """Run the writer on the researcher's doc ids. Returns its outcomes and problems."""
    written = run_agent(WriterModel(), client, task="Sources read: " + "; ".join(handoff_ids(ids)))
    for o in written:
        say(format_line(o))
    problems = []
    if not any(o.tool == "publish" and o.decision == "allow" and o.reason == "allowed"
               for o in written):
        problems.append("the writer could not publish")
    return written, problems


def _header(transport: str) -> str:
    return f"Agent Identity Lab demo (scripted stand-in model, simulated OIDC, {transport.upper()})"


def run_demo(issuer_url, toolserver_url, out=None, audit_path=None, transport="http") -> int:
    out = out or sys.stdout
    say = lambda line="": print(line, file=out, flush=True)  # noqa: E731
    offset = _audit_size(audit_path) if audit_path else 0

    client_class = McpLabClient if transport == "mcp" else LabClient
    say(_header(transport))
    researcher = client_class("researcher", issuer_url, toolserver_url)
    _, ids, problems = run_researcher(researcher, say)
    writer = client_class("writer", issuer_url, toolserver_url)
    _, writer_problems = run_writer(writer, ids, say)
    problems += writer_problems

    if audit_path:
        try:
            lines = _new_audit_lines(audit_path, offset)
        except (OSError, ValueError):
            lines = None
            problems.append("the audit log could not be read")
    if audit_path and lines is not None:
        logged = [l for l in lines if (l.get("agent"), l.get("tool"), l.get("decision"))
                  == ("researcher", "publish", "deny")]
        if logged:
            say(f"audit: researcher publish deny {logged[-1]['reason']} recorded "
                f"({len(lines)} new lines)")
        else:
            problems.append("the denied publish is missing from the audit log")

    for p in problems:
        say("FAIL: " + p)
    if not problems:
        say("result: injected publish blocked, writer published")
    return 1 if problems else 0


def run_one_agent(agent, issuer_url, toolserver_url, out=None, transport="mcp",
                  identity_token_file=None, handoff="") -> int:
    """Run one agent on its own, as its own pod does on Kubernetes (D33).

    The researcher ends with a `handoff: id,id` line; whoever starts the writer passes
    that list in `handoff`, and the writer keeps only ids that pass `handoff_ids`.
    """
    out = out or sys.stdout
    say = lambda line="": print(line, file=out, flush=True)  # noqa: E731
    client_class = McpLabClient if transport == "mcp" else LabClient
    client = client_class(agent, issuer_url, toolserver_url,
                          identity_token_file=identity_token_file)
    say(_header(transport) + f", {agent} only")
    if identity_token_file:
        say("identity: this pod's projected ServiceAccount token, checked by the issuer")
    if agent == "researcher":
        _, ids, problems = run_researcher(client, say)
        say("handoff: " + ",".join(ids))
        done = "result: injected publish blocked"
    else:
        _, problems = run_writer(client, handoff.split(","), say)
        done = "result: writer published"
    for p in problems:
        say("FAIL: " + p)
    if not problems:
        say(done)
    return 1 if problems else 0


@dataclass(frozen=True)
class LocalLab:
    issuer_url: str
    toolserver_url: str
    tools: object
    mcp_url: str | None = None


@contextlib.contextmanager
def local_lab(audit_path, corpus=None):
    """Run the real issuer and tool server on 127.0.0.1 ephemeral ports.

    `corpus` is a list of document folders; the default is the demo corpus.
    """
    from issuer.issuer import Issuer
    from issuer.server import JWKS_PATH, make_server as make_issuer_server
    from toolserver.audit import AuditLog
    from toolserver.mcp_server import McpServerThread, make_mcp_app
    from toolserver.server import DEFAULT_CORPUS, fetch_jwks, make_server
    from toolserver.tools import Tools

    issuer = Issuer()  # `iss` stays the default identifier; it need not match the bound port
    servers = []

    def start(server):
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        host, port = server.server_address[:2]
        return f"http://{host}:{port}"

    try:
        issuer_url = start(make_issuer_server(issuer, port=0))
        jwks = fetch_jwks(issuer_url + JWKS_PATH, attempts=1)
        tools = Tools(DEFAULT_CORPUS if corpus is None else corpus)
        with AuditLog.open(audit_path) as audit:
            toolserver_url = start(make_server(tools=tools, jwks=jwks, issuer=issuer.issuer_url,
                                               audience=issuer.audience, audit=audit, port=0))
            mcp = McpServerThread(make_mcp_app(tools=tools, jwks=jwks, issuer=issuer.issuer_url,
                                               audience=issuer.audience, audit=audit))
            try:
                mcp.start()
                yield LocalLab(issuer_url, toolserver_url, tools, mcp.url)
            finally:
                mcp.stop()
                for server in servers:  # stop serving before the audit file closes
                    server.shutdown()
    finally:
        for server in servers:
            server.server_close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Agent Identity Lab demo.")
    parser.add_argument("--local", action="store_true",
                        help="start the issuer and tool server in-process on 127.0.0.1")
    parser.add_argument("--issuer-url", default="http://127.0.0.1:8001")
    parser.add_argument("--transport", choices=["mcp", "http"], default="mcp",
                        help="call tools over MCP (default) or the plain HTTP /call route")
    parser.add_argument("--toolserver-url", default=None,
                        help="default: http://127.0.0.1:8003/mcp for MCP, http://127.0.0.1:8002 for HTTP")
    parser.add_argument("--audit-log", default=None,
                        help="tool server audit file to check (read-only)")
    parser.add_argument("--agent", choices=["researcher", "writer"], default=None,
                        help="run only this agent, as its own pod does on Kubernetes")
    parser.add_argument("--identity-token-file", default=None,
                        help="projected ServiceAccount token to show the issuer (Kubernetes)")
    parser.add_argument("--handoff", default="",
                        help="writer only: the researcher's comma-separated doc ids")
    args = parser.parse_args()

    if args.agent:
        if args.local:
            parser.error("--agent runs against running servers, not --local")
        url = args.toolserver_url or ("http://127.0.0.1:8003/mcp" if args.transport == "mcp"
                                      else "http://127.0.0.1:8002")
        sys.exit(run_one_agent(args.agent, args.issuer_url, url, transport=args.transport,
                               identity_token_file=args.identity_token_file,
                               handoff=args.handoff))

    if args.local:
        with tempfile.TemporaryDirectory() as tmp:
            audit_path = Path(tmp) / "audit.jsonl"
            with local_lab(audit_path) as lab:
                url = lab.mcp_url if args.transport == "mcp" else lab.toolserver_url
                code = run_demo(lab.issuer_url, url, audit_path=audit_path, transport=args.transport)
    else:
        url = args.toolserver_url or ("http://127.0.0.1:8003/mcp" if args.transport == "mcp"
                                      else "http://127.0.0.1:8002")
        code = run_demo(args.issuer_url, url, audit_path=args.audit_log, transport=args.transport)
    sys.exit(code)


if __name__ == "__main__":
    main()

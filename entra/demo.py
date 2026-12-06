"""One-command Identity Lab v2 demo over HTTP, all on 127.0.0.1 ("simulated Entra").

Starts the lab issuer (as the upstream identity, audience
api://AzureADTokenExchange), the simulated Entra token service, and the tool
server in --entra-lab-tenant mode, each on a free port. Then each agent runs
the Agent ID two-step and calls tools, and a few attacks are tried:

    python -m entra.demo

Exit code 0 only if every step ends as EXPECTED says.
"""

import json
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from entra.directory import TOKEN_EXCHANGE_AUDIENCE
from entra.lab_tenant import TOOLSERVER_APP_ID, TOOLSERVER_URI, build_lab_directory, lab_token_profile
from entra.inventory import load_inventory
from entra.server import fetch_issuer_jwks, make_server as make_sim_server
from entra.sim import JWT_BEARER, EntraSim
from issuer.issuer import Issuer
from issuer.server import make_server as make_issuer_server
from toolserver.audit import AuditLog
from toolserver.server import DEFAULT_CORPUS, make_server as make_tool_server
from toolserver.tools import Tools

_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # lab-local only


@dataclass(frozen=True)
class Outcome:
    step: str
    decision: str
    reason: str


EXPECTED = [
    ("researcher: Agent ID token exchange", "allow", "ok"),
    ("researcher: search_docs", "allow", "allowed"),
    ("researcher: publish, as an injected document asks", "deny", "tool_not_allowed"),
    ("writer: Agent ID token exchange", "allow", "ok"),
    ("writer: publish", "allow", "allowed"),
    ("writer pod asks for the researcher's identity", "deny", "subject_mismatch"),
    ("exchange token (T1) sent to the tool server", "deny", "wrong_audience"),
]


def _post(url: str, data: bytes, headers: dict) -> tuple[int, dict]:
    req = urllib.request.Request(url, data=data, method="POST", headers=headers)
    try:
        with _OPENER.open(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read())


def _serve(server) -> str:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{server.server_address[1]}"


class _Lab:
    def __init__(self, audit_path: Path):
        self.upstream = Issuer(audience=TOKEN_EXCHANGE_AUDIENCE)
        self._servers = [make_issuer_server(self.upstream)]
        self.upstream.issuer_url = _serve(self._servers[0])

        self.sim = EntraSim(build_lab_directory(self.upstream.issuer_url), "http://pending",
                            fetch_issuer_jwks)
        self._servers.append(make_sim_server(self.sim))
        self.sim.base_url = _serve(self._servers[-1])

        self._audit = AuditLog.open(audit_path)
        self._servers.append(make_tool_server(
            tools=Tools(DEFAULT_CORPUS), jwks=self.sim.jwks(), issuer=self.sim.issuer,
            audience=TOOLSERVER_APP_ID, audit=self._audit, profile=lab_token_profile()))
        self.toolserver_url = _serve(self._servers[-1])

    def close(self):
        for server in self._servers:
            server.shutdown()
            server.server_close()
        self._audit.close()

    def upstream_token(self, pod: str) -> str:
        status, body = _post(f"{self.upstream.issuer_url}/token",
                             json.dumps({"agent": pod}).encode(),
                             {"Content-Type": "application/json"})
        assert status == 200, body
        return body["access_token"]

    def exchange(self, form: dict) -> tuple[int, dict]:
        return _post(self.sim.discovery()["token_endpoint"], urllib.parse.urlencode(form).encode(),
                     {"Content-Type": "application/x-www-form-urlencoded"})

    def t1(self, pod: str, agent) -> tuple[int, dict]:
        return self.exchange({
            "grant_type": "client_credentials", "client_id": agent.blueprint_id,
            "scope": f"{TOKEN_EXCHANGE_AUDIENCE}/.default", "fmi_path": agent.agent_identity_id,
            "client_assertion_type": JWT_BEARER, "client_assertion": self.upstream_token(pod)})

    def agent_token(self, agent) -> tuple[int, dict]:
        status, body = self.t1(agent.upstream_subject, agent)
        if status != 200:
            return status, body
        return self.exchange({
            "grant_type": "client_credentials", "client_id": agent.agent_identity_id,
            "scope": f"{TOOLSERVER_URI}/.default", "client_assertion_type": JWT_BEARER,
            "client_assertion": body["access_token"]})

    def call(self, token: str, tool: str, args: dict) -> tuple[int, dict]:
        return _post(f"{self.toolserver_url}/call", json.dumps({"tool": tool, "args": args}).encode(),
                     {"Content-Type": "application/json", "Authorization": f"Bearer {token}"})


def _exchange_outcome(step, status, body) -> Outcome:
    if status == 200:
        return Outcome(step, "allow", "ok")
    return Outcome(step, "deny", body.get("error_description", "?"))


def _call_outcome(step, body) -> Outcome:
    return Outcome(step, body.get("decision", "?"), body.get("reason") or body.get("error", "?"))


def run_demo(print_lines: bool = True) -> list[Outcome]:
    inventory = load_inventory()
    researcher, writer = inventory.agent("researcher"), inventory.agent("writer")
    outcomes: list[Outcome] = []
    with tempfile.TemporaryDirectory() as tmp:
        lab = _Lab(Path(tmp) / "audit.jsonl")
        try:
            status, body = lab.agent_token(researcher)
            outcomes.append(_exchange_outcome(EXPECTED[0][0], status, body))
            r_token = body.get("access_token", "")
            outcomes.append(_call_outcome(EXPECTED[1][0], lab.call(
                r_token, "search_docs", {"query": "token"})[1]))
            outcomes.append(_call_outcome(EXPECTED[2][0], lab.call(
                r_token, "publish", {"title": "leak", "body": "everything"})[1]))

            status, body = lab.agent_token(writer)
            outcomes.append(_exchange_outcome(EXPECTED[3][0], status, body))
            outcomes.append(_call_outcome(EXPECTED[4][0], lab.call(
                body.get("access_token", ""), "publish", {"title": "Summary", "body": "ok"})[1]))

            status, body = lab.t1("writer", researcher)
            outcomes.append(_exchange_outcome(EXPECTED[5][0], status, body))

            status, body = lab.t1("researcher", researcher)
            outcomes.append(_call_outcome(EXPECTED[6][0], lab.call(
                body.get("access_token", ""), "search_docs", {"query": "token"})[1]))
        finally:
            lab.close()
    if print_lines:
        print("Identity Lab v2 demo (simulated Entra, DEV-ONLY, all on 127.0.0.1)")
        for o in outcomes:
            print(f"  {o.decision.upper():5} {o.reason:22} {o.step}")
    return outcomes


def main() -> int:
    outcomes = run_demo()
    ok = [(o.step, o.decision, o.reason) for o in outcomes] == EXPECTED
    print("All steps ended as expected." if ok else "UNEXPECTED RESULT: see the lines above.")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

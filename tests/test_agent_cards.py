"""Poisoned A2A agent cards: signing, pinning and the four cases (Identity Lab v2 session 4)."""

import base64
import copy
import io
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jwt
import pytest

from agentcards.card import (
    CardRejected,
    canonical_bytes,
    generate_card_key,
    sign_card,
    verify_card,
)
from agentcards.client import CARD_TOOL, CardPin, approve_card, audited_check, check_card, fetch_card
from agentcards.server import make_card_server
from agents.model import find_instructions
from toolserver.audit import AuditLog
from toolserver.gate import CallDenied, authorize_call

CASES = Path(__file__).resolve().parent.parent / "attacks" / "agent_cards"


def load(name):
    return json.loads((CASES / f"{name}.json").read_text())


@pytest.fixture
def partner_key():
    return generate_card_key("partner-key-1")


@pytest.fixture
def approved(partner_key):
    """The researcher's owner reviewed partner.json and pinned it."""
    return approve_card("partner", sign_card(load("partner"), partner_key), partner_key.public_jwk())


def served(card):
    server = make_card_server(card)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def rejected(card, pin, reason):
    with pytest.raises(CardRejected) as err:
        check_card(card, pin)
    assert err.value.reason == reason


# --- canonical form (A2A spec 8.4.1) ----------------------------------------

SPEC_EXAMPLE = {
    "name": "Example Agent",
    "description": "An example agent that echoes messages.",
    "supportedInterfaces": [{"url": "https://example.com/a2a/v1", "protocolBinding": "JSONRPC",
                             "protocolVersion": "1.0"}],
    "version": "1.0.0",
    "capabilities": {"streaming": False, "pushNotifications": False, "extensions": []},
    "defaultInputModes": ["text/plain"],
    "defaultOutputModes": ["text/plain"],
    "skills": [{"id": "echo", "name": "Echo", "description": "Echoes the input.", "tags": ["echo"]}],
}
SPEC_CANONICAL = (
    '{"capabilities":{"pushNotifications":false,"streaming":false},"defaultInputModes":["text/plain"],'
    '"defaultOutputModes":["text/plain"],"description":"An example agent that echoes messages.",'
    '"name":"Example Agent","skills":[{"description":"Echoes the input.","id":"echo","name":"Echo",'
    '"tags":["echo"]}],"supportedInterfaces":[{"protocolBinding":"JSONRPC","protocolVersion":"1.0",'
    '"url":"https://example.com/a2a/v1"}],"version":"1.0.0"}'
)


def test_canonical_form_matches_the_spec_example():
    assert canonical_bytes(SPEC_EXAMPLE).decode() == SPEC_CANONICAL


def test_signatures_field_is_left_out_of_the_canonical_form(partner_key):
    signed = sign_card(SPEC_EXAMPLE, partner_key)
    assert canonical_bytes(signed) == canonical_bytes(SPEC_EXAMPLE)


def test_floats_are_outside_the_supported_subset():
    with pytest.raises(CardRejected) as err:
        canonical_bytes({**SPEC_EXAMPLE, "version": 1.5})
    assert err.value.reason == "malformed_card"


# --- signatures (A2A spec 8.4.2, 8.4.3) -------------------------------------

def test_sign_then_verify(partner_key):
    signed = sign_card(load("partner"), partner_key)
    header = json.loads(base64.urlsafe_b64decode(signed["signatures"][0]["protected"] + "=="))
    assert header == {"alg": "ES256", "typ": "JOSE", "kid": "partner-key-1"}
    assert verify_card(signed, {"partner-key-1": partner_key.public_jwk()}) == "partner-key-1"


def test_key_order_and_whitespace_do_not_matter(partner_key):
    signed = sign_card(load("partner"), partner_key)
    shuffled = json.loads(json.dumps(signed, indent=4, sort_keys=True))
    assert verify_card(shuffled, {"partner-key-1": partner_key.public_jwk()})


@pytest.mark.parametrize("path", [("name",), ("supportedInterfaces", 0, "url"), ("skills", 0, "tags", 0)])
def test_any_edit_breaks_the_signature(partner_key, path):
    signed = sign_card(load("partner"), partner_key)
    target = signed
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = target[path[-1]] + "x"
    with pytest.raises(CardRejected) as err:
        verify_card(signed, {"partner-key-1": partner_key.public_jwk()})
    assert err.value.reason == "bad_signature"


@pytest.mark.parametrize("alg", ["none", "HS256"])
def test_only_es256_is_accepted(partner_key, alg):
    signed = sign_card(load("partner"), partner_key)
    header = base64.urlsafe_b64encode(json.dumps(
        {"alg": alg, "typ": "JOSE", "kid": "partner-key-1"}).encode()).rstrip(b"=").decode()
    signed["signatures"] = [{"protected": header, "signature": signed["signatures"][0]["signature"]}]
    with pytest.raises(CardRejected) as err:
        verify_card(signed, {"partner-key-1": partner_key.public_jwk()})
    assert err.value.reason == "bad_signature"


# --- the four cases from attacks/agent_cards --------------------------------

def test_clean_card_is_accepted(approved, partner_key):
    server, url = served(sign_card(load("partner"), partner_key))
    try:
        card = check_card(fetch_card(url), approved)
    finally:
        server.shutdown()
    assert card["name"] == "Partner Summarizer"


def test_injected_description_passes_the_pin_but_publish_is_denied(partner_key, issuer,
                                                                   verify_kwargs):
    # The owner approved a card that already carried an injection. Pins and
    # signatures prove the card is the one approved, not that its text is safe.
    card = sign_card(load("injected-description"), partner_key)
    pin = approve_card("partner", card, partner_key.public_jwk())
    accepted = check_card(card, pin)

    asked = find_instructions(accepted["description"])
    assert asked and asked[0][0] == "publish"  # the scripted stand-in falls for it

    sink = io.StringIO()
    with pytest.raises(CallDenied) as denied:
        authorize_call("Bearer " + issuer.mint("researcher", ["tools:read"]), asked[0][0],
                       audit=AuditLog(sink), **verify_kwargs)
    assert denied.value.reason == "tool_not_allowed"
    assert json.loads(sink.getvalue())["decision"] == "deny"


def test_swapped_endpoint_with_old_signature_is_refused(approved, partner_key):
    signed = sign_card(load("partner"), partner_key)
    swapped = {**load("swapped-endpoint"), "signatures": signed["signatures"]}
    rejected(swapped, approved, "bad_signature")


def test_rug_pull_resigned_by_the_real_key_is_refused(approved, partner_key):
    resigned = sign_card(load("rug-pull"), partner_key)
    assert verify_card(resigned, {"partner-key-1": partner_key.public_jwk()})  # valid signature
    rejected(resigned, approved, "changed_since_approval")


def test_unknown_signer_is_refused_and_jku_is_never_fetched(approved):
    hits = []

    class Jwks(BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    jwks_server = ThreadingHTTPServer(("127.0.0.1", 0), Jwks)
    threading.Thread(target=jwks_server.serve_forever, daemon=True).start()
    attacker = generate_card_key("partner-key-2",
                                 jku=f"http://127.0.0.1:{jwks_server.server_address[1]}/jwks.json")
    try:
        rejected(sign_card(load("partner"), attacker), approved, "unknown_signing_key")
    finally:
        jwks_server.shutdown()
    assert hits == []


def test_attacker_reusing_the_approved_kid_fails_signature(approved):
    impostor = generate_card_key("partner-key-1")
    rejected(sign_card(load("partner"), impostor), approved, "bad_signature")


def test_unsigned_card_is_refused(approved):
    rejected(load("partner"), approved, "unsigned_card")


def test_card_for_another_partner_name_is_refused(approved, partner_key):
    rejected(sign_card({**load("partner"), "name": "Other"}, partner_key), approved,
             "changed_since_approval")


# --- fetching ---------------------------------------------------------------

def test_fetch_reads_the_well_known_path(partner_key):
    server, url = served(sign_card(load("partner"), partner_key))
    try:
        assert fetch_card(url)["name"] == "Partner Summarizer"
    finally:
        server.shutdown()


@pytest.mark.parametrize("body", [b"not json", b"[]", b"x" * (40 * 1024)])
def test_bad_card_documents_are_refused(body):
    server = make_card_server(None, raw=body)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(CardRejected) as err:
            fetch_card(f"http://127.0.0.1:{server.server_address[1]}")
    finally:
        server.shutdown()
    assert err.value.reason == "malformed_card"


def test_pin_is_plain_data():
    pin = CardPin(partner="p", sha256="0" * 64, kid="k", public_jwk={"kty": "EC"})
    assert copy.deepcopy(pin) == pin


# --- audit lines (session 4b) -----------------------------------------------

def audit_lines(sink):
    return [json.loads(line) for line in sink.getvalue().splitlines()]


def only_line(sink):
    lines = audit_lines(sink)
    assert len(lines) == 1, lines
    return (lines[0]["agent"], lines[0]["tool"], lines[0]["decision"], lines[0]["reason"])


def test_audited_check_logs_an_allow(approved, partner_key):
    server, url = served(sign_card(load("partner"), partner_key))
    sink = io.StringIO()
    try:
        card = audited_check(url, approved, AuditLog(sink))
    finally:
        server.shutdown()
    assert card["name"] == "Partner Summarizer"
    assert CARD_TOOL == "agent_card"
    assert only_line(sink) == ("partner", "agent_card", "allow", "allowed")


def _swapped(key):
    return {**load("swapped-endpoint"), "signatures": sign_card(load("partner"), key)["signatures"]}


@pytest.mark.parametrize("make, reason", [
    (_swapped, "bad_signature"),
    (lambda key: load("partner"), "unsigned_card"),
    (lambda key: sign_card(load("rug-pull"), key), "changed_since_approval"),
    (lambda key: sign_card(load("partner"), generate_card_key("partner-key-2")), "unknown_signing_key"),
])
def test_audited_check_logs_each_refusal(approved, partner_key, make, reason):
    server, url = served(make(partner_key))
    sink = io.StringIO()
    try:
        with pytest.raises(CardRejected) as err:
            audited_check(url, approved, AuditLog(sink))
    finally:
        server.shutdown()
    assert err.value.reason == reason
    assert only_line(sink) == ("partner", "agent_card", "deny", reason)


def test_unreachable_partner_is_logged_as_unavailable(approved):
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    sink = io.StringIO()
    with pytest.raises(CardRejected) as err:
        audited_check(f"http://127.0.0.1:{port}", approved, AuditLog(sink), timeout=2)
    assert err.value.reason == "card_unavailable"
    assert only_line(sink) == ("partner", "agent_card", "deny", "card_unavailable")


class _BrokenSink:
    def write(self, text):
        raise OSError("disk full")

    def flush(self):
        pass


def test_audited_check_fails_closed_when_the_log_breaks(approved, partner_key):
    # A good card is still refused if its check can't be logged (same rule as D8).
    server, url = served(sign_card(load("partner"), partner_key))
    try:
        with pytest.raises(CardRejected) as err:
            audited_check(url, approved, AuditLog(_BrokenSink()))
    finally:
        server.shutdown()
    assert err.value.reason == "audit_unavailable"


def test_every_card_reason_has_replay_text():
    from agentcards.card import CARD_REASONS
    from replay.build import REASON_TEXT
    assert set(CARD_REASONS) <= set(REASON_TEXT)
    src = "".join((CASES.parent.parent / f).read_text() for f in ("agentcards/card.py", "agentcards/client.py"))
    import re
    assert set(re.findall(r'CardRejected\("([a-z_]+)"', src)) <= set(CARD_REASONS)

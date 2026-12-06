"""A sample partner agent that only serves its Agent Card, on 127.0.0.1 (D32)."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from agentcards.client import WELL_KNOWN_PATH


def make_card_server(card: dict | None, raw: bytes | None = None, host: str = "127.0.0.1",
                     port: int = 0) -> ThreadingHTTPServer:
    """Serve `card` as JSON, or `raw` bytes as they are (for malformed-card tests)."""
    body = raw if raw is not None else json.dumps(card).encode()

    class Handler(BaseHTTPRequestHandler):
        server_version = "lab-partner-agent"
        sys_version = ""
        timeout = 10

        def log_message(self, format, *args):
            pass

        def do_GET(self):
            if self.path != WELL_KNOWN_PATH:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return ThreadingHTTPServer((host, port), Handler)

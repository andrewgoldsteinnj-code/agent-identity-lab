import time

DEFAULT_ISSUER = "http://localhost:8001"
DEFAULT_AUDIENCE = "agent-identity-lab-toolserver"
TOKEN_TTL_SECONDS = 300


class Issuer:
    def __init__(
        self,
        issuer_url=DEFAULT_ISSUER,
        audience=DEFAULT_AUDIENCE,
        clock=time.time,
        signing_key=None,
    ):
        raise NotImplementedError

    def mint(self, agent_id, scopes, ttl=TOKEN_TTL_SECONDS):
        raise NotImplementedError

    def jwks(self):
        raise NotImplementedError

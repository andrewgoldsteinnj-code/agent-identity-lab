"""Agent-to-tool allowlist for the tool server. Deny by default."""

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


# Every tool the server knows, mapped to the token scope it needs.
TOOLS = MappingProxyType({})

# Which tools each agent identity (token `sub`) may call.
AGENT_TOOLS = MappingProxyType({})


def check(agent, tool) -> Decision:
    raise NotImplementedError

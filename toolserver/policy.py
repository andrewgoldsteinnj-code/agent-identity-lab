"""Agent-to-tool allowlist for the tool server. Deny by default.

A call is allowed only if the agent is known, the tool is known, and the tool
is on that agent's allowlist. Matching is exact and case-sensitive.
"""

from dataclasses import dataclass
from types import MappingProxyType


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str


# Every tool the server knows, mapped to the token scope it needs.
TOOLS = MappingProxyType({
    "search_docs": "tools:read",
    "read_doc": "tools:read",
    "publish": "tools:publish",
})

# Which tools each agent identity (token `sub`) may call.
AGENT_TOOLS = MappingProxyType({
    "researcher": frozenset({"search_docs", "read_doc"}),
    "writer": frozenset({"publish"}),
})


def check(agent, tool) -> Decision:
    if not isinstance(agent, str) or agent not in AGENT_TOOLS:
        return Decision(False, "unknown_agent")
    if not isinstance(tool, str) or tool not in TOOLS:
        return Decision(False, "unknown_tool")
    if tool in AGENT_TOOLS[agent]:
        return Decision(True, "allowed")
    return Decision(False, "tool_not_allowed")

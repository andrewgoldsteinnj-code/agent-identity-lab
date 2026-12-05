"""Agent-to-tool policy for the tool server. Deny by default (DECISIONS D6, D7, D19).

The rules live in a Cedar policy, `toolserver/policies/lab.cedar`: which agent may
call which tool, and which token scope that needs. This module keeps the tool
registry (tool -> scope; the tools themselves are code) and asks Cedar for the
decision. Matching is exact and case-sensitive, and names are passed to Cedar as
entity ids, never pasted into policy text.
"""

import re
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

import cedarpy

POLICY_FILE = Path(__file__).resolve().parent / "policies" / "lab.cedar"
_POLICY_TEXT = POLICY_FILE.read_text(encoding="utf-8")
_RESOURCE = {"type": "ToolServer", "id": "lab"}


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


def _cedar_allows(agent: str, tool: str, scopes: list[str]) -> bool:
    try:
        result = cedarpy.is_authorized(
            {"principal": {"type": "Agent", "id": agent},
             "action": {"type": "Action", "id": tool},
             "resource": _RESOURCE,
             "context": {"scopes": list(scopes)}},
            _POLICY_TEXT, [])
    except Exception:
        return False  # fail closed
    return result.allowed and not result.diagnostics.errors


def _derive_allowlist() -> MappingProxyType:
    agents = sorted(set(re.findall(r'Agent::"(\w+)"', _POLICY_TEXT)))
    table = {a: frozenset(t for t, scope in TOOLS.items() if _cedar_allows(a, t, [scope]))
             for a in agents}
    return MappingProxyType({a: tools for a, tools in table.items() if tools})


# Which tools each agent identity (token `sub`) may call, as the Cedar policy says.
AGENT_TOOLS = _derive_allowlist()


def check(agent, tool, scopes=None) -> Decision:
    """Decide one call. `scopes` are the token's scopes; None asks only about the allowlist."""
    if not isinstance(agent, str) or agent not in AGENT_TOOLS:
        return Decision(False, "unknown_agent")
    if not isinstance(tool, str) or tool not in TOOLS:
        return Decision(False, "unknown_tool")
    needed = [TOOLS[tool]]
    granted = needed if scopes is None else [s for s in scopes if isinstance(s, str)]
    if _cedar_allows(agent, tool, granted):
        return Decision(True, "allowed")
    if scopes is not None and _cedar_allows(agent, tool, needed):
        return Decision(False, "insufficient_scope")
    return Decision(False, "tool_not_allowed")

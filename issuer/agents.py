"""Which scopes each lab agent gets in its token."""

AGENT_SCOPES: dict[str, list[str]] = {
    "researcher": ["tools:read"],
    "writer": ["tools:publish"],
}

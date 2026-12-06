"""Which scopes each lab agent gets in its token."""

AGENT_SCOPES: dict[str, list[str]] = {
    "researcher": ["tools:read"],
    "writer": ["tools:publish"],
}

# On Kubernetes (D29): which ServiceAccount, in the lab namespace, speaks for which agent.
AGENT_SERVICE_ACCOUNTS: dict[str, str] = {
    "lab-researcher": "researcher",
    "lab-writer": "writer",
}

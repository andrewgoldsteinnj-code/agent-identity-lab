# Short-lived tokens for agents

Each lab agent gets its own identity and a token that expires after five
minutes. A stolen token is useful only briefly, and every call names the agent
that made it, so the audit log can say who did what.

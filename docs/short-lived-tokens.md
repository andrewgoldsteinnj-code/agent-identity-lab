# Short-lived tokens for agents

Each lab agent gets its own identity and a token that expires after five
minutes. A stolen token is useful only briefly, though it can be replayed until
it expires. Every audit line names the agent identity the token carried. In this
lab the issuer does not authenticate callers, so that is the identity the caller
asked for, not proof of which process made the call.

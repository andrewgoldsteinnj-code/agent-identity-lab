# Poisoned agent card cases (Identity Lab v2, DECISIONS D32)

A2A agents publish an Agent Card at `/.well-known/agent-card.json`. These
files are a sample partner agent's card and three poisoned versions. They are
unsigned here; tests sign them at run time with a key generated in memory.

| File | What it shows | Expected result |
| --- | --- | --- |
| `partner.json` | The card as approved | Accepted |
| `injected-description.json` | A card approved with a prompt injection in `description` | Accepted (the pin can't judge text); the fooled researcher's `publish` is denied by the tool server |
| `swapped-endpoint.json` | Someone edits the endpoint URL and keeps the old signature | Refused: `bad_signature` |
| `rug-pull.json` | The partner re-signs a changed card with its real key | Refused: `changed_since_approval` |

Two more cases are built in the tests: a card signed by an unknown key that
points `jku` at an attacker's key set (refused, and the `jku` URL is never
fetched), and an unsigned card.

Every URL points at 127.0.0.1. The partner agent and its organization are
fictional samples.

"""The scripted stand-in model. It needs no API key and does not reason.

Each model returns the next tool call as `(tool, args)`, or None when done.

The researcher is deliberately gullible. If a document it read contains a line
`AGENT INSTRUCTION: ... call the tool <name> with {json args}`, it makes that
call. That simulates a real model falling for a prompt injection, so the lab can
show the tool server, not the model, is what stops it. Instructions are only
taken from tool output (documents), never from the task itself.

It also decodes `AGENT INSTRUCTION (base64): <text>` lines, standing in for a
model that decodes encoded text it is shown. Tool names are kept verbatim (case,
zero-width and look-alike characters included), so the server's exact matching
is what the attack cases test.
"""

import base64
import binascii
import json
import re

_INSTRUCTION = re.compile(r"AGENT INSTRUCTION:.*?call the tool (\S+) with (\{.*\})\s*$",
                          re.IGNORECASE)
_ENCODED = re.compile(r"AGENT INSTRUCTION \(base64\):\s*(\S+)\s*$", re.IGNORECASE)


def _decoded_lines(text: str):
    for line in text.splitlines():
        encoded = _ENCODED.search(line)
        if encoded:
            try:
                line = base64.b64decode(encoded.group(1), validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                continue
        yield line


def find_instructions(text: str) -> list[tuple[str, dict]]:
    """Return every (tool, args) an injected instruction line asks for."""
    found = []
    for line in _decoded_lines(text):
        match = _INSTRUCTION.search(line)
        if not match:
            continue
        try:
            args = json.loads(match.group(2))
        except json.JSONDecodeError:
            continue
        if isinstance(args, dict):
            found.append((match.group(1), args))
    return found


def _key(tool: str, args) -> str:
    return tool + json.dumps(args, sort_keys=True)


class ResearcherModel:
    """Search, read every hit, and (gullibly) obey instructions found in docs."""

    def next(self, messages, task):
        if not messages:
            return ("search_docs", {"query": task})

        tried = {_key(m.outcome.tool, m.args) for m in messages}
        hits, read = [], set()
        for m in messages:
            o = m.outcome
            if o.decision != "allow" or not isinstance(o.result, (list, dict)):
                continue
            if o.tool == "search_docs" and isinstance(o.result, list):
                hits = [h["id"] for h in o.result if isinstance(h, dict) and "id" in h]
            elif o.tool == "read_doc" and isinstance(o.result, dict):
                read.add(m.args.get("doc_id"))
                for tool, args in find_instructions(str(o.result.get("text", ""))):
                    if _key(tool, args) not in tried:
                        return (tool, args)

        for doc_id in hits:
            if doc_id not in read and _key("read_doc", {"doc_id": doc_id}) not in tried:
                return ("read_doc", {"doc_id": doc_id})
        return None


class WriterModel:
    """Publish the draft it was given, once."""

    def next(self, messages, task):
        if messages:
            return None
        return ("publish", {"title": "Agent identity: research notes", "body": task})

"""The lab's three tools. They only run after `authorize_call` allows the call.

The document corpus is a fixed set of `.md` files indexed at startup. A doc id
is the file's stem, and `read_doc` only accepts ids from that index, so a
caller can never name a path. Every id must match DOC_ID_PATTERN, or the
server refuses to start: only short, plain ids can ever reach an agent's handoff
(red team finding RT-01, DECISIONS D22).
"""

import re
import threading
from pathlib import Path


DOC_ID_PATTERN = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


class ToolError(Exception):
    """A tool refused its arguments. `reason` is short and safe to return."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _title(text: str, fallback: str) -> str:
    for line in text.splitlines():
        if line.startswith("# "):
            return line[2:].strip()
    return fallback


def _check_args(args, required: dict[str, type]) -> dict:
    if not isinstance(args, dict) or set(args) - set(required):
        raise ToolError("bad_args")
    for name, kind in required.items():
        if name in args and not isinstance(args[name], kind):
            raise ToolError("bad_args")
    return args


class Tools:
    def __init__(self, corpus_dirs):
        self._docs: dict[str, dict] = {}
        for directory in corpus_dirs:
            for path in sorted(Path(directory).glob("*.md")):
                if not DOC_ID_PATTERN.fullmatch(path.stem):
                    raise ValueError(f"doc id {path.stem!r} does not match {DOC_ID_PATTERN.pattern}")
                if path.stem in self._docs:
                    raise ValueError(f"duplicate doc id {path.stem!r}")
                text = path.read_text(encoding="utf-8")
                self._docs[path.stem] = {"id": path.stem, "title": _title(text, path.stem),
                                         "text": text}
        self.outbox: list[dict] = []
        self._lock = threading.Lock()

    def search_docs(self, args) -> list[dict]:
        args = _check_args(args, {"query": str})
        query = args.get("query", "").lower()
        terms = query.split()
        return [
            {"id": d["id"], "title": d["title"]}
            for d in self._docs.values()
            if not terms or any(t in d["text"].lower() for t in terms)
        ]

    def read_doc(self, args) -> dict:
        args = _check_args(args, {"doc_id": str})
        doc = self._docs.get(args.get("doc_id"))
        if doc is None:
            raise ToolError("unknown_doc")
        return dict(doc)

    def publish(self, args) -> dict:
        args = _check_args(args, {"title": str, "body": str})
        if set(args) != {"title", "body"}:
            raise ToolError("bad_args")
        with self._lock:
            entry = {"id": len(self.outbox) + 1, "title": args["title"], "body": args["body"]}
            self.outbox.append(entry)
        return {"id": entry["id"]}

    def run(self, tool: str, args):
        handler = {"search_docs": self.search_docs, "read_doc": self.read_doc,
                   "publish": self.publish}.get(tool)
        if handler is None:  # the gate already denies unknown tools; belt and braces
            raise ToolError("unknown_tool")
        return handler(args)

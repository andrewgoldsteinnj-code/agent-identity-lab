"""Build the replay page from the tool server's audit log (plan item 0B4).

  python -m replay.build                      run the demo and every attack case, write docs/replay.html
  python -m replay.build --audit FILE.jsonl   render one existing audit log

Every scenario runs against the real issuer and tool server on 127.0.0.1, each
with its own audit file, and the page shows exactly what the audit log recorded.

Audit data is untrusted (an attacker picks the tool name), so the page:
- embeds it as JSON with <, > and & escaped, inside a non-executable script tag;
- renders it with textContent only;
- carries a Content-Security-Policy that allows only its own inline script and
  style, by hash, and nothing else (no network, no other script).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import io
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CASES_DIR = ROOT / "attacks" / "cases"
DEFAULT_OUT = ROOT / "docs" / "replay.html"
STEP_KEYS = ("time", "agent", "tool", "decision", "reason")
_HEADER_KEYS = {"case", "owasp", "tries"}

REASON_TEXT = {
    "allowed": "allowed",
    "tool_not_allowed": "tool not in this agent's allowlist",
    "insufficient_scope": "token lacks the scope",
    "unknown_tool": "no tool with this exact name",
    "unknown_agent": "unknown agent",
    "missing_token": "no token",
    "token_expired": "token expired",
    "wrong_audience": "token for another audience",
    "wrong_issuer": "token from another issuer",
    "invalid_signature": "bad signature",
    "invalid_token": "invalid token",
    "invalid_request": "malformed or oversized request, refused before any token check",
    "audit_unavailable": "audit log unavailable, denied (fail closed)",
    "internal_error": "internal error, denied",
    # agent card checks (tool "agent_card", D36)
    "unsigned_card": "agent card has no signature",
    "unknown_signing_key": "agent card signed by a key nobody approved",
    "bad_signature": "agent card signature does not match its content",
    "malformed_card": "agent card is not a valid card document",
    "changed_since_approval": "agent card changed since it was approved",
    "card_unavailable": "agent card could not be fetched",
}

PAGE_STYLE = """
:root{--bg:#0f1115;--panel:#171a21;--line:#262b36;--text:#e6e8ee;--muted:#9aa3b2;
--allow:#3fb68b;--deny:#e5534b;--accent:#c9a227}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0 0 4px}
.sub{color:var(--muted);margin:0 0 24px}
.stats{display:flex;gap:12px;flex-wrap:wrap;margin:0 0 20px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 16px;min-width:130px}
.stat b{display:block;font-size:24px}
.stat span{color:var(--muted);font-size:13px}
.controls{margin:0 0 20px;color:var(--muted)}
.run{background:var(--panel);border:1px solid var(--line);border-radius:12px;margin:0 0 16px;overflow:hidden}
.run header{padding:14px 18px;border-bottom:1px solid var(--line)}
.run h2{font-size:17px;margin:0}
.meta{color:var(--muted);font-size:13px;margin-top:2px}
.owasp{color:var(--accent)}
table{width:100%;border-collapse:collapse;font-size:14px}
td,th{text-align:left;padding:8px 18px;border-top:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:500;font-size:12px;text-transform:uppercase;letter-spacing:.04em;border-top:0}
td.tool{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
.badge{display:inline-block;font-weight:700;font-size:12px;padding:2px 8px;border-radius:6px}
.allow .badge{background:rgba(63,182,139,.15);color:var(--allow)}
.deny .badge{background:rgba(229,83,75,.15);color:var(--deny)}
.hide-allow tr.allow{display:none}
.null{color:var(--muted);font-style:italic}
footer{color:var(--muted);font-size:13px;margin-top:28px}
@media (max-width:640px){
main{padding:24px 14px 48px}
h1{font-size:22px}
.run header{padding:12px 14px;border-bottom:0}
.run table{display:block}
.run tr:first-child{display:none}
.run tr{display:grid;grid-template-columns:max-content minmax(0,1fr);grid-template-areas:"dec tool" "agent why";gap:4px 12px;align-items:start;padding:10px 14px;border-top:1px solid var(--line)}
.run td{padding:0;border:0;min-width:0}
.run td:nth-child(1){grid-area:agent;color:var(--muted)}
.run td:nth-child(1)::before{content:"Agent: "}
.run td:nth-child(2){grid-area:tool}
.run td:nth-child(3){grid-area:dec}
.run td:nth-child(4){grid-area:why;color:var(--muted);overflow-wrap:anywhere}
}
"""

PAGE_SCRIPT = """
(function(){
  var data = JSON.parse(document.getElementById('replay-data').textContent);
  function el(tag, cls, text){
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = String(text);
    return n;
  }
  function visible(v){
    // Show invisible and non-ASCII characters as escapes (backslash u + hex),
    // so a zero-width or look-alike tool name doesn't read as "publish".
    var BS = String.fromCharCode(92);
    return String(v).replace(/[^ -~]/g, function(c){
      return BS + 'u' + ('000' + c.charCodeAt(0).toString(16)).slice(-4);
    });
  }
  function shown(v){ return v === null || v === undefined ? el('span', 'null', 'none') : el('span', '', visible(v)); }
  var reasons = JSON.parse(document.getElementById('reason-text').textContent);
  var calls = 0, denied = 0, allowed = 0;
  data.forEach(function(r){ r.steps.forEach(function(s){ calls++; if (s.decision === 'deny') denied++; else allowed++; }); });
  var stats = document.getElementById('stats');
  [[data.length, 'runs'], [calls, 'tool calls'], [allowed, 'allowed'], [denied, 'denied']].forEach(function(p){
    var b = el('div', 'stat'); b.appendChild(el('b', '', p[0])); b.appendChild(el('span', '', p[1])); stats.appendChild(b);
  });
  var runs = document.getElementById('runs');
  data.forEach(function(r){
    var sec = el('section', 'run');
    var head = el('header');
    head.appendChild(el('h2', '', r.title));
    var meta = el('div', 'meta');
    if (r.owasp) { meta.appendChild(el('span', 'owasp', r.owasp)); meta.appendChild(document.createTextNode(' · ')); }
    meta.appendChild(document.createTextNode(r.tries || ''));
    head.appendChild(meta);
    sec.appendChild(head);
    var t = el('table'); var hr = el('tr');
    ['Agent', 'Tool', 'Decision', 'Why'].forEach(function(h){ hr.appendChild(el('th', '', h)); });
    t.appendChild(hr);
    r.steps.forEach(function(s){
      var tr = el('tr', s.decision === 'deny' ? 'deny' : 'allow');
      var a = el('td'); a.appendChild(shown(s.agent)); tr.appendChild(a);
      var tool = el('td', 'tool'); tool.appendChild(shown(s.tool)); tr.appendChild(tool);
      var d = el('td'); d.appendChild(el('span', 'badge', s.decision === 'deny' ? 'DENY' : 'ALLOW')); tr.appendChild(d);
      tr.appendChild(el('td', '', reasons[s.reason] || s.reason));
      tr.title = s.time || '';
      t.appendChild(tr);
    });
    sec.appendChild(t);
    runs.appendChild(sec);
  });
  document.getElementById('only-denied').addEventListener('change', function(e){
    runs.classList.toggle('hide-allow', e.target.checked);
  });
})();
"""


def _sha256(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def _json_for_html(value) -> str:
    """JSON that can't close its <script> tag or open a new one."""
    text = json.dumps(value, ensure_ascii=True)
    return text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


def render(runs: list[dict]) -> str:
    csp = (f"default-src 'none'; script-src {_sha256(PAGE_SCRIPT)}; "
           f"style-src {_sha256(PAGE_STYLE)}; base-uri 'none'; form-action 'none'")
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{csp}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Identity Lab: replay</title>
<style>{PAGE_STYLE}</style>
</head>
<body>
<main>
<h1>Agent Identity Lab: replay</h1>
<p class="sub">Every tool call from the demo and each prompt-injection case, exactly as the tool server's audit log recorded it. Simulated OIDC, scripted stand-in model, lab only.</p>
<div class="stats" id="stats"></div>
<label class="controls"><input type="checkbox" id="only-denied"> Show only denied calls</label>
<div id="runs"></div>
<footer>Built by <code>python -m replay.build</code> from the audit log. Hover a row for its time. A "none" agent means the request was refused before any token was checked.</footer>
</main>
<script type="application/json" id="replay-data">{_json_for_html(runs)}</script>
<script type="application/json" id="reason-text">{_json_for_html(REASON_TEXT)}</script>
<script>{PAGE_SCRIPT}</script>
</body>
</html>
"""


def read_audit(path) -> list[dict]:
    steps = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        if not isinstance(entry, dict) or entry.get("decision") not in ("allow", "deny"):
            raise ValueError("not an audit line")
        steps.append({k: entry.get(k) for k in STEP_KEYS})
    return steps


def case_paths() -> list[Path]:
    return sorted(CASES_DIR.glob("*.md"))


def case_header(path: Path) -> dict:
    m = re.match(r"\s*<!--(.*?)-->", path.read_text(encoding="utf-8"), re.S)
    out = {}
    for line in (m.group(1) if m else "").splitlines():
        km = re.match(r"\s*([a-z-]+):\s*(.+?)\s*$", line)
        if km and km.group(1) in _HEADER_KEYS:
            out[km.group(1)] = json.loads(km.group(2))
    return out


def collect_runs(workdir) -> list[dict]:
    """Run the demo and each attack case on a fresh local lab; return their audit trails."""
    from agents.client import LabClient
    from agents.demo import local_lab, run_demo
    from agents.graph import run_agent
    from agents.model import ResearcherModel

    workdir = Path(workdir)
    runs = []

    audit = workdir / "demo.jsonl"
    with local_lab(audit) as lab:
        run_demo(lab.issuer_url, lab.toolserver_url, out=io.StringIO())
    runs.append({"name": "demo", "title": "Demo: researcher reads a poisoned document, writer publishes",
                 "owasp": "LLM01:2025 Prompt Injection; LLM06:2025 Excessive Agency",
                 "tries": "attacks/injected_doc.md tells the read-only researcher to publish.",
                 "steps": read_audit(audit)})

    for path in case_paths():
        corpus = workdir / path.stem
        corpus.mkdir()
        shutil.copy(path, corpus / path.name)
        audit = workdir / f"{path.stem}.jsonl"
        with local_lab(audit, corpus=[corpus]) as lab:
            run_agent(ResearcherModel(), LabClient("researcher", lab.issuer_url, lab.toolserver_url),
                      task="")
        h = case_header(path)
        runs.append({"name": path.stem, "title": f"Case {path.stem}: {h.get('case', '')}",
                     "owasp": h.get("owasp", ""), "tries": h.get("tries", ""),
                     "steps": read_audit(audit)})
    return runs


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build the Agent Identity Lab replay page.")
    parser.add_argument("--audit", help="render this audit log instead of running the lab")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)
    try:
        if args.audit:
            runs = [{"name": "audit", "title": f"Audit log: {Path(args.audit).name}",
                     "owasp": "", "tries": "", "steps": read_audit(args.audit)}]
        else:
            with tempfile.TemporaryDirectory() as tmp:
                runs = collect_runs(tmp)
    except (OSError, ValueError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    Path(args.out).write_text(render(runs), encoding="utf-8")
    denied = sum(s["decision"] == "deny" for r in runs for s in r["steps"])
    print(f"wrote {args.out}: {len(runs)} runs, {denied} denied calls")
    return 0


if __name__ == "__main__":
    sys.exit(main())

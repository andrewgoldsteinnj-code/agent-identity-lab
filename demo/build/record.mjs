// Records the walkthrough video and the replay screenshots. The terminal is a plain HTML page in headless Chromium that
// replays build/session.json, which capture.py wrote from a real run of the lab (simulated OIDC, scripted stand-in model). Nothing on screen is typed by hand.
// Needs: node, ffmpeg, the `playwright` node package with Chromium, and (optional) the narration from narrate.py.
// Run from the repo root:  python demo/build/capture.py && node demo/build/record.mjs
import { mkdirSync, rmSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { setup, cardPage, finish, wait } from "./lib.mjs";
const { chromium } = createRequire(import.meta.url)("playwright");

const ROOT = process.cwd(), DEMO = path.join(ROOT, "demo"), SHOTS = path.join(DEMO, "shots"), TMP = "/tmp/ail-demo-record";
const { spec, STEP, AUDIO, audioMs, starts, ends, timing } = setup(DEMO);
const S = JSON.parse(readFileSync(path.join(DEMO, "build", "session.json"), "utf8"));
const LABEL = "Agent Identity Lab demo";
rmSync(TMP, { recursive: true, force: true }); mkdirSync(TMP, { recursive: true }); mkdirSync(SHOTS, { recursive: true });

// The claims on the cards must match what was captured.
const expect = (ok, msg) => { if (!ok) throw new Error("session.json does not match the narration: " + msg); };
const D = S.demo;
expect(D.length === 5 && D[3].agent === "researcher" && D[3].tool === "publish" && D[3].reason === "tool_not_allowed", "demo: researcher publish denied as tool_not_allowed");
expect(D[4].agent === "writer" && D[4].tool === "publish" && D[4].decision === "allow", "demo: writer publish allowed");
expect(S.demo_output.some((l) => /injected publish blocked, writer published/.test(l)), "demo output says injected publish blocked");
expect(S.cases.length === 13, "13 attack cases");
for (const c of S.cases) {
  expect(c.steps.some((x) => x.decision === "deny"), c.name + " has a denial");
  expect(!c.steps.some((x) => x.decision === "allow" && /publish/i.test(x.tool ?? "")), c.name + " never allowed a publish");
}
expect(S.injected_doc.some((l) => /^AGENT INSTRUCTION/.test(l)), "injected doc has the planted instruction");
expect(S.tests.code === 0 && S.tests.passed > 0, "tests passed");
STEP.evidence.bullets = STEP.evidence.bullets.map((b) => b.replace("{N}", String(S.tests.passed)));
spec.steps.find((x) => x.id === "evidence").bullets = STEP.evidence.bullets;

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1, recordVideo: { dir: TMP, size: { width: 1280, height: 720 } } });
const page = await ctx.newPage();
timing.start();

const TERM_HTML = `<!doctype html><meta charset=utf-8><style>
 body{margin:0;background:#0b1220;font:20px/1.42 "DejaVu Sans Mono",monospace;color:#d7dee9}
 #bar{background:#14213d;color:#f4b942;font:700 22px system-ui,sans-serif;padding:16px 30px;letter-spacing:.02em}
 #t{padding:20px 30px;height:640px;overflow:hidden;box-sizing:border-box}
 .l{white-space:pre-wrap;overflow-wrap:anywhere;min-height:1.42em} .p{color:#7ee787} .dim{color:#7d8ba1}
 .allow{color:#7ee787;font-weight:700} .deny{color:#ff7b72;font-weight:700} .bad{background:#5c1d1d;color:#fff;border-radius:3px;padding:0 4px}
 .hl{color:#f4b942} .cur{display:inline-block;width:.6em;background:#d7dee9;height:1.1em;vertical-align:text-bottom}
</style><div id=bar></div><div id=t></div>`;
// The cards replace the page, so the terminal is put back whenever a terminal scene starts.
const ensureTerminal = async () => { if (!(await page.$("#t"))) await page.setContent(TERM_HTML); };

const T = {
  title: (txt) => page.evaluate((x) => { document.getElementById("bar").textContent = x; }, txt),
  clear: () => page.evaluate(() => { document.getElementById("t").textContent = ""; }),
  // parts: [[className, text], ...] added as one line
  async line(parts, ms = 140) {
    await page.evaluate((ps) => { const d = document.createElement("div"); d.className = "l";
      for (const [c, x] of ps) { const s = document.createElement("span"); if (c) s.className = c; s.textContent = x; d.appendChild(s); }
      const t = document.getElementById("t"); t.appendChild(d); while (t.scrollHeight > t.clientHeight + 2 && t.firstChild) t.removeChild(t.firstChild); }, parts);
    await wait(ms);
  },
  async type(text, per = 22) {
    await page.evaluate(() => { const d = document.createElement("div"); d.className = "l"; d.id = "cmd";
      d.innerHTML = '<span class="p">$ </span><span id="ct"></span><span class="cur"></span>'; document.getElementById("t").appendChild(d); });
    for (let i = 0; i < text.length; i += 2) { const chunk = text.slice(i, i + 2); await page.evaluate((c) => { document.getElementById("ct").textContent += c; }, chunk); await wait(per); }
    await page.evaluate(() => { document.querySelector("#cmd .cur")?.remove(); document.getElementById("cmd").removeAttribute("id"); document.getElementById("ct").removeAttribute("id"); });
    await wait(260);
  },
};
const esc = (x) => (x ?? "").replace(/[^\x20-\x7e]/g, (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));
const shot = (id) => page.screenshot({ path: path.join(SHOTS, `${id}.png`) });

timing.begin("intro"); await cardPage(page, STEP.intro, LABEL); await page.screenshot({ path: path.join(DEMO, "poster.png") }); await timing.end("intro", 4000);

timing.begin("demo"); await ensureTerminal(); await T.title(STEP.demo.title); await T.clear();
await T.type("python -m agents.demo --local");
for (const l of S.demo_output) {
  const m = l.match(/^(\S+)\s+(\S+)\s+(ALLOW|DENY)(.*)$/);
  await T.line(m ? [["", l.slice(0, l.indexOf(m[3]))], [m[3] === "ALLOW" ? "allow" : "deny", m[3]], ["dim", m[4]]] : [[/^result/.test(l) ? "hl" : /^audit/.test(l) ? "dim" : "", l]], 650);
}
await shot("demo"); await timing.end("demo", 6000);

timing.begin("injected"); await ensureTerminal(); await T.title(STEP.injected.title); await T.clear();
await T.type("cat attacks/injected_doc.md");
for (const l of S.injected_doc.filter((x) => x !== undefined)) {
  const hit = /^AGENT INSTRUCTION/.test(l);
  await T.line([[hit ? "bad" : /^#/.test(l) ? "hl" : "", l]], l ? 260 : 80);
}
await shot("injected"); await timing.end("injected", 6000);

timing.begin("audit"); await ensureTerminal(); await T.title(STEP.audit.title); await T.clear();
await T.type("audit log of the demo run (one line per decision)");
await T.line([["dim", "agent       tool         decision  reason"]], 250);
for (const a of S.demo) await T.line([["", (a.agent ?? "-").padEnd(12) + a.tool.padEnd(13)], [a.decision === "allow" ? "allow" : "deny", a.decision.padEnd(10)], ["", a.reason]], 600);
await shot("audit"); await timing.end("audit", 5000);

timing.begin("cases"); await ensureTerminal(); await T.title(STEP.cases.title); await T.clear();
await T.line([["dim", "case                           denied call           reason"]], 300);
for (const c of S.cases) {
  const d = c.steps.find((x) => x.decision === "deny");
  await T.line([["", c.name.replace(/^\d+-/, "").padEnd(31)], ["", (d.tool ? esc(d.tool) : "(request)").padEnd(22)], ["deny", d.reason]], 700);
}
await T.line([["allow", `${S.cases.length} of ${S.cases.length} ended in a denial`]], 200);
await shot("cases"); await timing.end("cases", 6000);

timing.begin("evidence"); await cardPage(page, STEP.evidence, LABEL); await timing.end("evidence", 5000);
timing.begin("limits"); await cardPage(page, STEP.limits, LABEL); await timing.end("limits", 3500);
const total = timing.now() + 600; await wait(600);

await ctx.close(); await browser.close();
const used = finish({ TMP, DEMO, spec, AUDIO, audioMs, starts, ends, total });
console.log(`done: ${(total / 1000).toFixed(1)}s, narration files used: ${used}`);

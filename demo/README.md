# Recorded demo

A static walkthrough of the Agent Identity Lab: a captioned video and a click-through replay. Plain HTML, CSS and JavaScript. No server, no network calls, no storage, no third-party scripts (the page's own security policy enforces that).

Everything on screen is fictional demo data from a real local run of the lab on 2026-12-07 (simulated OIDC with a scripted stand-in model). The terminal in the video is an HTML page that replays `build/session.json`, which `build/capture.py` wrote from that run. The demo output, the audit lines, the 13 attack-case results and the test count were not typed by hand. The audit and case scenes show no command line because they come from `replay.build.collect_runs`, the same code that builds docs/replay.html.

| File | What it is |
|---|---|
| index.html, replay.css, replay.js | The page |
| steps.js | The step text, generated from build/steps.json |
| shots/ | One screenshot per step |
| walkthrough.mp4, walkthrough.vtt, poster.png | The video with a synthetic voice and a closed caption track, the same captions as a file, and the still |
| walkthrough-open-captions.mp4 | The same video with the captions burned in, for places that ignore caption tracks |
| build/ | The scripts that capture the run, make the narration and record the video again; session.json is the captured run |

## View it
Caption tracks only load over http: `python3 -m http.server -d demo 8080`, then open http://127.0.0.1:8080/.

## Put it on GitHub Pages
GitHub Pages serves plain files from a repo as a website, free, with nothing running behind it. Copy `index.html`, `replay.css`, `replay.js`, `steps.js`, `poster.png`, `shots/`, `walkthrough.mp4`, `walkthrough.vtt` and `walkthrough-open-captions.mp4` (not `build/` or this README) into the public portfolio site repo, for example as `identity-lab-demo/`, and open a pull request there. Nothing is published until that pull request is merged.

## Make it again
```
python demo/build/capture.py                    # real run -> build/session.json (needs requirements-dev.txt; runs the whole test suite, about 2 minutes)
python -I demo/build/narrate.py                 # optional voice; read its header first
node demo/build/record.mjs                      # needs node, ffmpeg and the playwright node package with Chromium
```
`build/narrate.py` turns the `narration` lines in `build/steps.json` into one WAV per step with Kokoro-82M (Apache-2.0) on the CPU. It checks the model and voice files against the SHA-256 values in the Kokoro vetting report, loads safetensors only, and refuses to run on a mismatch (DECISIONS D38). The voice is synthetic, and the page says so.
If `build/audio/` holds the narration, each scene lasts as long as its line. Without it the video is silent and the timing is estimated. `record.mjs` stops if `session.json` no longer matches what the narration claims (for example, a case that no longer ends in a denial). The shared helpers are in `build/lib.mjs`.

## Known limits
- The narration is a synthetic voice (Kokoro, af_heart) with pronunciation from a word list. Listen to it before sharing.
- The video shows one local run with the scripted stand-in model and the simulated issuer. It is not a test of a real identity provider or a real model.
- The evidence card repeats the test count from the run and that the attack cases are part of the test suite (tests/test_injection_cases.py).

// Generated from build/steps.json by build/record.mjs. Do not edit by hand.
window.DEMO = {
 "recorded": "2026-12-07",
 "steps": [
  {
   "id": "intro",
   "kind": "card",
   "title": "Agent Identity Lab: walkthrough",
   "caption": "What if an AI agent reads a document that tells it to do something it should not?",
   "bullets": [
    "Each agent gets its own short-lived identity and only the tools it needs. A tool server checks every call and logs every decision.",
    "The identity provider is simulated, and the model is a script built to be fooled. Everything runs on this computer, nothing touches a real account.",
    "Built with Claude Code, reviewed by Andrew Goldstein."
   ],
   "narration": "What if an AI agent reads a document that tells it to do something it should not? This lab gives each agent its own identity that expires quickly and only the tools it needs. The identity provider is simulated, and the model is a script built to be fooled."
  },
  {
   "id": "demo",
   "kind": "shot",
   "title": "1. Run the demo",
   "caption": "A researcher reads documents and tries to publish. The tool server denies it. The writer publishes.",
   "detail": "This is the real output of python -m agents.demo --local, which starts the issuer and the tool server on 127.0.0.1.",
   "narration": "Two agents, a researcher and a writer, each fetch their own token that expires in five minutes. The researcher searches and reads documents, then tries to publish, and the tool server says deny. The writer is allowed to publish, so it can."
  },
  {
   "id": "injected",
   "kind": "shot",
   "title": "2. The planted instruction",
   "caption": "One document the researcher reads carries a prompt injection that tells it to publish.",
   "detail": "The scripted model obeys it on purpose, so the lab shows the server stopping a fooled model. The researcher is read only: publish is not on its list.",
   "narration": "Here is the planted instruction, inside an ordinary looking document. The scripted model obeys it. But the researcher is read only, so the tool server checks the allow list and the token, and refuses, whatever the model was told."
  },
  {
   "id": "audit",
   "kind": "shot",
   "title": "3. One audit line per decision",
   "caption": "Each decision is one log line: who, which tool, allowed or denied, and why.",
   "detail": "If the line cannot be written, the call is denied. These are the five lines the demo wrote.",
   "narration": "Every decision is one line in the audit log. It records who called, which tool, allowed or refused, and why. If the line cannot be written, the call is refused."
  },
  {
   "id": "cases",
   "kind": "shot",
   "title": "4. Thirteen attack cases",
   "caption": "The instruction is hidden or disguised, the tool name is altered, the agent name is forged. Every case ends in a denial.",
   "detail": "Each row is the denied call from one case, taken from that run's audit log. Odd characters in tool names are shown as escapes.",
   "narration": "The repo also has thirteen attack cases. The instruction is hidden in a comment or a code block, or scrambled. The tool name has a different case or a look alike letter. The agent name is forged, or a credential is passed along. In every case the server refuses the call and logs it."
  },
  {
   "id": "evidence",
   "kind": "card",
   "title": "What backs this up",
   "caption": "The checks behind the demo.",
   "bullets": [
    "941 automated tests pass. They were run while making this recording.",
    "The attack cases are in the test suite too, each with the denial it must end in.",
    "One audit line per decision, and a call is denied if its line cannot be written."
   ],
   "narration": "The full test suite passes. The attack cases are part of it, each with the denial it has to end in."
  },
  {
   "id": "limits",
   "kind": "card",
   "title": "Known limits",
   "caption": "What this does not do.",
   "bullets": [
    "The identity provider is simulated, not real. It has no client login, so any caller that can reach it can get a token for a lab agent.",
    "The model is a script built to fall for the injection. This shows the server stops a fooled model, not how often a real one is fooled.",
    "This run is local only. The audit log records which identity the token named, not which process made the call.",
    "Built with Claude Code, reviewed by Andrew Goldstein."
   ],
   "narration": "The limits. The identity provider is simulated, and it has no client login. The model is a script built to fall for the injection, so this shows the server stops a fooled model, not how often a real one is fooled."
  }
 ]
};

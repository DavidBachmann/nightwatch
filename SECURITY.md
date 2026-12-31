# Security policy

Nightwatch handles audit data and talks to model providers, so security reports get our highest priority.

## Reporting a vulnerability

Please report a vulnerability privately through GitHub. Open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue.

Include what you found, how to reproduce it, and what an attacker could do with it. We aim to answer within three working days.

Nightwatch has no releases yet. We fix security issues on the `main` branch.

## What counts

These are in scope, and we want to hear about them:

- A way for the model, or anything that controls model input, to see a private evidence value: region names, job IDs, approvers, record references, advisory text or raw logs.
- A way to call the evidence service without a valid case grant.
- A way to use a grant outside its case, tools, window, call budget or lifetime.
- A way to make the detector accept events it should reject, or to suppress or forge a page.
- A way to make a Sprite accept a request that the detector did not sign, or to replay one.
- A way to make the evidence service accept a scheduler receipt with a bad signature.
- A way for a report that fails validation to reach an operator, a page or a case file.
- A credential or token that reaches a log, a prompt, a page, a case file or a Sprite's disk.
- A way for a Sprite to use a connector that belongs to the other Sprite's role.
- A way for a Sprite to reach a public host other than the connector gateway while its egress policy is set.
- A way for the investigator to act on production systems. It must only read and recommend.

The trust roots are the detector Machine, the scheduler signing key and the Fly.io organization. A finding that needs control of one is out of scope, and so is the synthetic demo data. The [threat model](docs/threat-model.md) explains these limits.

## Notes for reviewers

- The [threat model](docs/threat-model.md) lists what an attacker gets from each part, and the residual risks.
- [docs/design.md](docs/design.md#owasp-risk-mapping) has the OWASP table with file references, and [docs/reference.md](docs/reference.md#where-data-stays) says where data stays.
- Each tool in `internal/evidence` builds its strict projection from its own allowlist struct. The investigator filters each result again. Leak tests plant marker strings in every operator-only field.
- `internal/grant` (HMAC case grants), `internal/wakesig` (Ed25519 wake signatures) and `internal/receipt` (Ed25519 scheduler receipts in DSSE envelopes) hold the three signing schemes. Changes there need tests for tampering, and for expiry and replay where they apply.

## OWASP mapping

This table covers the OWASP Top 10 for Agentic Applications (2026) and the OWASP Top 10 for LLM Applications (2025). Each row names the control in Nightwatch, or a gap. [docs/design.md](docs/design.md#owasp-risk-mapping) has the file references.

| ID | Risk | Nightwatch |
| --- | --- | --- |
| ASI01 | Agent Goal Hijack | The detector sets the goal and recipe. No free text from logs or advisories reaches the model. |
| ASI02 | Tool Misuse and Exploitation | Read-only tools, limited by a case grant and 12 tool calls per job. |
| ASI03 | Identity and Privilege Abuse | No keys in Sprites, one label per connector, a proxy-only detector token, and an egress policy that denies every public domain, checked by `nightwatch doctor`. |
| ASI04 | Agentic Supply Chain Vulnerabilities | All tools are Go code in this repository, and models come from an approved list. Release binaries carry a build provenance attestation. Gap: no release exists yet. |
| ASI05 | Unexpected Code Execution (RCE) | Not applicable. The model has no shell, code or file tool. |
| ASI06 | Memory & Context Poisoning | No memory between cases. No feedback learning. |
| ASI07 | Insecure Inter-Agent Communication | Ed25519 wake signatures with audience, timestamp and nonce. Gap: plain HTTP on the WireGuard private network. |
| ASI08 | Cascading Failures | A held page waits for the triage deadline at most, and a fixed rule decides about it. A slow or failed model changes neither. A rule-based report replaces a failed model. |
| ASI09 | Human-Agent Trust Exploitation | Code sets confidence. Pages use fixed texts. Only a person closes a case. |
| ASI10 | Rogue Agents | The investigator acts only while the detector's request is open, and every tool call is audited. |
| LLM01:2025 | Prompt Injection | As ASI01, plus report validation in both the investigator and the detector. |
| LLM02:2025 | Sensitive Information Disclosure | Strict projections and marker leak tests. Logs carry codes, not content. |
| LLM03:2025 | Supply Chain | Pinned Go modules and staticcheck; CI actions pinned to commits; release binaries with checksums and build provenance. Gap: no release exists yet. |
| LLM04:2025 | Data and Model Poisoning | Not applicable: no training and no retrieval store. Scheduler receipts are signed. |
| LLM05:2025 | Improper Output Handling | Model text never runs. Escaped HTML with a strict Content-Security-Policy. No links in reports. |
| LLM06:2025 | Excessive Agency | Read-only investigator. A person makes every decision. |
| LLM07:2025 | System Prompt Leakage | Not applicable. The prompts hold no secret. |
| LLM08:2025 | Vector and Embedding Weaknesses | Not applicable. No embeddings. |
| LLM09:2025 | Misinformation | Every claim cites evidence and must fit the scheduler counts. No claims of proof. |
| LLM10:2025 | Unbounded Consumption | 5 model calls, 12 tool calls and a $1 cap per job. Gap: no monthly cap across jobs. |

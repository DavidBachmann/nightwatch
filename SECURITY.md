# Security policy

This page says how to report a vulnerability in Nightwatch, and what is in scope. Nightwatch handles audit data and talks to model providers, so security reports get our highest priority.

## Reporting a vulnerability

Please report a vulnerability privately through GitHub. Open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue.

Include what you found, how to reproduce it, and what an attacker could do with it. We aim to answer within three working days.

Nightwatch has no releases yet. We fix security issues on the `main` branch.

## What counts

These are in scope, and we want to hear about them:

- A way for the model, or anything that controls model input, to see a private evidence value: region names, job IDs, approvers, record references, advisory text or raw logs.
- A way to call the evidence service without a valid case grant, the signed token for one case.
- A way to use a grant outside its case, tools, window, call budget or lifetime.
- A way to make the Detector accept events it should reject, or to suppress or forge a page.
- A way to make a Sprite accept a request that the Detector did not sign, or to replay one.
- A way to make the evidence service accept a scheduler receipt with a bad signature.
- A way for a report that fails validation to reach an operator, a page or a case file.
- A credential or token that reaches a log, a prompt, a page, a case file or a Sprite's disk.
- A way for a Sprite to use a connector that belongs to another Sprite's role.
- A way for a Sprite to reach a public host other than the connector gateway while its egress policy is set.
- A way for the investigator to act on production systems. It must only read and recommend.

The trust roots are the Detector Machine, the scheduler signing key and the Fly.io organization. A finding that needs control of one is out of scope, and so is the synthetic demo data. The [threat model](docs/threat-model.md#trust-roots) explains these limits.

## Notes for reviewers

- The [threat model](docs/threat-model.md) lists what an attacker gets from each part, and the [known gaps](docs/threat-model.md#residual-risks-and-gaps).
- The [OWASP table](docs/design.md#owasp-risk-mapping) names the control or the gap for each risk of the OWASP Top 10 for Agentic Applications (2026) and for LLM Applications (2025). It also names the code.
- The [reference](docs/reference.md#where-data-stays) says where data stays.
- Each tool in `internal/evidence` copies only the fields of its own fixed list into the answer for the model. The investigator filters each result again. Leak tests plant marker strings in every private field.
- Three packages hold the signing schemes for grants, wake requests and receipts: `internal/grant` (HMAC), `internal/wakesig` (Ed25519) and `internal/receipt` (Ed25519 in DSSE envelopes). `internal/actionsig` signs approved actions with the wake key. Changes there need tests for tampering, and for expiry and replay where they apply.

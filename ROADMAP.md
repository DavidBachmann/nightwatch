# Roadmap

This file lists what Nightwatch does today, what we are building during Fly.io Hack-mas, and what comes after. We update it as work lands.

## Built

- **Watchman.** Authenticated event intake, one-minute windows, the read-surge and new-region rules, and cases stored in SQLite with a page outbox. It pages before any model runs: no investigation starts until the case's first page has an outcome.
- **Evidence service.** A private service on the Fly network with six investigation tools. The model sees only counts, coverage flags and opaque references. Signed case grants limit each investigation to one case, a set of tools and a time window. Approved jobs prove themselves with Ed25519-signed scheduler receipts in DSSE envelopes.
- **Investigator.** A bounded tool loop on a Sprite: at most 5 model calls, 12 tool calls and a cost cap per case. Every report cites evidence IDs and passes rule tables for assessments and actions. A rule-based report takes over when the model fails. A small Guard model triages ambiguous signals.
- **Model layer.** OpenRouter and Anthropic adapters behind one interface. In production, every call goes through a Sprites connector, so no Sprite holds a model key.
- **Notifier.** Email through Resend, with Slack as an option. When a case is resolved, the owner gets the case file by email. Watchman signs every wake request, and the notifier holds only the public key.
- **Demo.** An analytics API with 84,291 synthetic records, an approved sync job that signs receipts, and one crawler for both the attack and the approved backfill.
- **Dispatcher and case page.** Watchman wakes the investigator with a signed request and a fresh case grant, and re-checks every report against evidence it fetches itself. An answer it cannot check never appears anywhere. It sends the update email, serves a private case page, and offers the `incidents`, `inspect`, `acknowledge` and `resolve` commands.
- **`nightwatch doctor`.** Checks that each Sprite reaches only its own connectors, that Watchman's token can wake a sleeping Sprite but not run commands on it, and that no other connector in the organization admits a Nightwatch Sprite. Setup gives each Sprite an egress policy that allows only the connector gateway, and the doctor checks that a public host stays out of reach.
- **`nightwatch simulate`.** The whole system on one laptop, with no Fly.io account: the attack, the approved backfill and a model outage, through the real services. A scorecard mode (`-repeat N`) reports correct answers, false alarms, missed attacks, cost and how often the rule-based report took over. Each run checks that the page went out before the first model call, then resolves the case and checks the case file email.
- **Standard vocabulary.** Every rule carries MITRE ATT&CK technique IDs, and every checked report carries a confidence level. Code sets both from the evidence, never the model. A case file is built once, so a retried email sends the same bytes.
- **`nightwatch setup`.** Guided onboarding, from a Fly.io account to a test email in your inbox. It shows a plan and asks once before it changes anything, and a second run does only what is missing. It never replaces a private network connection that it did not create. `nightwatch test-page` sends a page with a fixed text through the real outbox, without a case.
- **OCSF export.** `nightwatch inspect NW-42 -ocsf` prints a case as an OCSF 1.10.0 Incident Finding for a SIEM or a data lake. Code sets every value, and only checked answers add report text.
- **Tracing.** Watchman exports a trace of every job attempt over OTLP/HTTP, with a span per model call and per tool call in the OpenTelemetry GenAI conventions v0.1.0. Spans hold names, counts, statuses and times, never case text or evidence values. Span lengths are upper bounds until the investigator records start times.
- **The live demo.** On December 27, 2026, the attack run and the approved-backfill run went through a real deployment on Fly.io. The attack case ended as suspected misuse and the backfill case as attributed to an approved job, both with confidence high. In both, the first page reached Resend before the investigator woke.

## In progress, until January 1, 2027

- **Releases.** A tagged release builds the binaries with checksums and a signed build provenance attestation. A published container image is still needed, so that setup works without a source checkout.

## Next

- **Response modes.** Today Nightwatch notifies and reports, and that stays the default. An opt-in mode would add proposed fixes:
  - A separate fixer Sprite drafts a fix and opens a pull request for a person to review.
  - Only that Sprite's connector can write, and only to the repositories you choose, so the investigator never gets write access.
  - Nothing merges or deploys without your approval.
- **Source-aware investigation.** An opt-in, read-only view of your repositories and releases, so the investigator can check whether a deployment explains a signal.
- An operator feedback loop. Nightwatch learns nothing from feedback until a person approves it.
- A switch to refuse the older receipt JSON, once every scheduler signs DSSE envelopes.
- Learned baselines and live audit feeds in place of fixed baselines.
- More investigation recipes: identity, configuration and deployment integrity.
- Team escalation policies, roles and single sign-on.

## Not planned

- **Changes without a person.** Nightwatch recommends actions such as suspending or rotating a credential, and a future mode may propose fixes. A person always approves before anything changes.

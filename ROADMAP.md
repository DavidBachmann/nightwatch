# Roadmap

This file lists what Nightwatch does today, what we are building during Fly.io Hack-mas, and what comes after. We update it as work lands.

## Built

- **Watchman.** Authenticated event intake, one-minute windows, the read-surge and new-region rules, and cases stored in SQLite with a page outbox. It pages before any model runs.
- **Evidence service.** A private service on the Fly network with six investigation tools. The model sees only counts, coverage flags and opaque references. Signed case grants limit each investigation to one case, a set of tools and a time window. Approved jobs prove themselves with Ed25519-signed scheduler receipts.
- **Investigator.** A bounded tool loop on a Sprite: at most 5 model calls, 12 tool calls and a cost cap per case. Every report cites evidence IDs and passes rule tables for assessments and actions. A rule-based report takes over when the model fails. A small Guard model triages ambiguous signals.
- **Model layer.** OpenRouter and Anthropic adapters behind one interface. In production, every call goes through a Sprites connector, so no Sprite holds a model key.
- **Notifier.** Email through Resend, with Slack as an option, and export of the finished case file to Box. Watchman signs every wake request, and the notifier holds only the public key.
- **Demo.** An analytics API with 84,291 synthetic records, an approved sync job that signs receipts, and one crawler for both the attack and the approved backfill.
- **Dispatcher and case page.** Watchman wakes the investigator with a signed request and a fresh case grant, and re-checks every report against evidence it fetches itself. An answer it cannot check never appears anywhere. It sends the update email, serves a private case page, and offers the `incidents`, `inspect`, `acknowledge` and `resolve` commands.
- **`nightwatch doctor`.** Checks that each Sprite reaches only its own connectors, that Watchman's token can wake a sleeping Sprite but not run commands on it, and that no other connector in the organization admits a Nightwatch Sprite.

## In progress, until January 1, 2027

- **Case-closed email.** When a case is resolved, the owner gets the case file by email. This replaces the export to Box.
- **`nightwatch setup`.** Guided onboarding, from a Fly.io account to a test email in your inbox, safe to run again.
- **`nightwatch simulate`.** The whole system on one laptop with no Fly.io account. A scorecard mode reports correct and false alarms, missed attacks, cost and how often the rule-based report took over.
- **Standard vocabulary.** MITRE ATT&CK technique IDs and a confidence level on every case, both set by code, not by the model.
- **The live demo.** The attack run and the approved-backfill run against a real Fly.io app.

## Next

- Tracing of every model and tool call with the OpenTelemetry conventions for generative AI.
- Case export as OCSF incident findings.
- An operator feedback loop. Nightwatch learns nothing from feedback until a person approves it.
- Scheduler receipts in a standard signing envelope (DSSE).
- Learned baselines and live audit feeds in place of fixed baselines.
- More investigation recipes: identity, configuration and deployment integrity.
- Team escalation policies, roles and single sign-on.
- A published container image and release binaries, so setup needs no source checkout.

## Not planned

- **Automatic containment.** Nightwatch recommends actions such as suspending or rotating a credential. A person always decides and acts.

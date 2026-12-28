# Roadmap

This file lists what Nightwatch does today, what we are building during Fly.io Hack-mas, and what comes after. We update it as work lands.

Nightwatch is [open source](LICENSE) and self-hosted. You run it in your own Fly.io organization and connect your own providers. We operate no hosted Nightwatch service. You can also run `nightwatch investigate` offline against a log file before deploying anything.

Our goal is a self-hosted security agent that watches your application, investigates suspicious activity and tells you when it can no longer trust what it sees. It wakes you when the evidence cannot explain a case. A quiet night should mean that Nightwatch found nothing that needed you, and that it could have seen it. We started with the API keys you issue to vendors.

## Built

- **`nightwatch investigate`.** It reads a log export on your computer, with no account, network or model. It accepts the app's own JSON lines, Fly's log stream envelope, a Loki export and `fly logs --json` output, and it proposes a mapping from the file. It compares a time window with the same time on seven earlier days. It leads with a new operation, a new caller on a familiar route or a caller change. Every number is a fact that Nightwatch checks against the logs. The request list, the watch rule and the mapping save together. For raw-URL logs it suggests route templates from the whole file, and it asks you to review any part that may be a customer value.
- **Live log feed.** Watchman pairs one Fly app's log stream, stores each completed request, and verifies the first one by reading it back. Coverage shows each feed's state, its gaps and the last page. The demo app has been paired live since December 27, 2026.
- **Watches.** An exact-operation rule that you save from a case. It starts in observe-only mode and pages only after an accepted test page and an explicit enable. Each watch opens one case, and pause and disconnect give a receipt of what stopped.
- **Live baseline.** After each closed window, Watchman runs the `investigate` engine on the paired feed's stored requests, against the same window on seven earlier periods. Each break opens its own checked case: a new operation, a volume surge, a new caller or a caller change. A surge is the median of ordinary earlier windows times a factor, so a signed backfill never raises the bar for the next crawl, and reads without a credential are compared on their own. Routes you did not approve are only counted. History that you import is parsed on your laptop, and only approved fields leave it. A window too large to copy still opens counted cases.
- **Page only when the evidence cannot explain it.** Watchman drops a held page only when its own check, request by request, finds a response receipt and a signed job receipt for every read in the case. A drop resolves the case, so a later surge opens a new one. Everything else pages: suspected misuse, uncertainty, a model failure, a failed wake and the deadline. Each case records the fixed rule's answer at detection and at the decision, so you can see whether the agent was worth the wait. A rules-only mode lets the fixed rule decide alone.
- **Consent tied to the tested recipients.** A watch pages only the recipients that its test page reached. The notifier keeps a private version of each route's recipients, and Watchman checks it at start and every 10 minutes. A recipient change holds the watch's pages, and one notice through the normal paging route names the watches to test again. A watch's case files stay private until a test reaches their email recipients. When a hold ends, you choose to resume future pages only or to release the backlog too.

- **Watchman.** Authenticated event intake, one-minute windows, the read-surge and new-region rules, and cases stored in SQLite with a page outbox. It holds a critical page for at most two minutes while the investigator works, and the hold survives a restart.
- **Evidence service.** A private service on the Fly network with six investigation tools. The model sees only counts, coverage flags and opaque references. Signed case grants limit each investigation to one case, a set of tools and a time window. Approved jobs prove themselves with Ed25519-signed scheduler receipts in DSSE envelopes.
- **Investigator.** A bounded tool loop on a Sprite: at most 5 model calls, 12 tool calls and a cost cap per case. Every report cites evidence IDs and passes rule tables for assessments and actions. A rule-based report takes over when the model fails. A small Guard model triages ambiguous signals.
- **Model layer.** OpenRouter and Anthropic adapters behind one interface. In production, every call goes through a Sprites connector, so no Sprite holds a model key.
- **Notifier.** Email through Resend, with Slack as an option. When a case is resolved, the owner gets the case file by email. Watchman signs every wake request, and the notifier holds only the public key.
- **Demo.** An analytics API with 84,291 synthetic records, an approved sync job that signs receipts, and one crawler for both the attack and the approved backfill.
- **Dispatcher and case page.** Watchman wakes the investigator with a signed request and a fresh case grant, and re-checks every report against evidence it fetches itself. An answer it cannot check never appears anywhere. It sends the update email, serves a private case page, and offers the `incidents`, `inspect`, `acknowledge` and `resolve` commands.
- **`nightwatch doctor`.** Checks that each Sprite reaches only its own connectors, that Watchman's token can wake a sleeping Sprite but not run commands on it, and that no other connector in the organization admits a Nightwatch Sprite. Setup gives each Sprite an egress policy that allows only the connector gateway, and the doctor checks that a public host stays out of reach.
- **`nightwatch simulate`.** The whole system on one laptop, with no Fly.io account: the attack, the approved backfill, a model outage, an investigator that cannot be woken and a late receipt, through the real services. A scorecard mode (`-repeat N`) reports correct answers, false alarms, missed attacks, cost and how often the rule-based report took over. Each run checks that the page went out within the deadline, or that no page went out for a checked explanation, and the summary line compares the investigator with the fixed rule.
- **Standard vocabulary.** Every rule carries MITRE ATT&CK technique IDs, and every checked report carries a confidence level. Code sets both from the evidence, never the model. A case file is built once, so a retried email sends the same bytes.
- **`nightwatch setup`.** Guided onboarding, from a Fly.io account to a test email in your inbox. It shows a plan and asks once before it changes anything, and a second run does only what is missing. It never replaces a private network connection that it did not create. `nightwatch test-page` sends a page with a fixed text through the real outbox, without a case.
- **OCSF export.** `nightwatch inspect NW-42 -ocsf` prints a case as an OCSF 1.10.0 Incident Finding for a SIEM or a data lake. Code sets every value, and only checked answers add report text.
- **Tracing.** Watchman exports a trace of every job attempt over OTLP/HTTP, with a span per model call and per tool call in the OpenTelemetry GenAI conventions v0.1.0. Spans hold names, counts, statuses and times, never case text or evidence values. Span lengths are upper bounds until the investigator records start times.
- **The live demo.** On December 27, 2026, the attack run and the approved-backfill run went through a real deployment on Fly.io. The attack case ended as suspected misuse and the backfill case as attributed to an approved job, both with confidence high. Under the policy of that day, the first page reached Resend before the investigator woke in both runs.

## In progress, until January 1, 2027

In order of priority:

1. **Baseline breaks wake you.** A break in the live baseline enters the same held page as a built-in rule and wakes the investigator. Watchman drops the page only when its own check covers every request of that break, and a window too large to check always pages. Watches that you set yourself page without the investigator.
2. **Evidence health.** Nightwatch checks that it can still see what each watch needs, independently of the model. When an enabled watch stops receiving caller identity, Nightwatch tells the watch's recipients that it can no longer detect a match, and it sends a recovery notice when identity returns. Coverage shows the state of each watch.
3. **Private route values.** New-route detection never keeps a customer value from a route. A route that fits an approved template is counted as that template, and you approve a new template on your laptop.
4. **An investigator that earns its place.** A real model chooses the next check from what it finds. After an unexpected guest read, it follows the job link when one is verified. Otherwise it compares the credential's activity, and for an unfamiliar region it checks identity and deployment history to see whether a credential handover explains the change. Watchman checks each claim, and the case shows which manual checks you could skip. When the fixed rule saves the same work, we credit the rule.
5. **The same wait for the investigator and the rule.** An answer of "not explained" keeps the page held while scheduler coverage is still incomplete, so the investigator gets the same bounded chance to see a late receipt as the fixed rule. The deadline stays.
6. **Sensitive data in logs.** A local check for likely personal data and exposed credentials in fields you did not map. Only categories and counts leave the check, warnings are deduplicated, and no detected value appears in a notification.
7. **Five actions to a verified watch.** Install, connect Fly.io, pair the app, save a watch and test it, without editing mappings, config files or tokens by hand.
8. **Releases.** A tagged release builds the binaries with checksums and a signed build provenance attestation. A published container image is still needed, so that setup works without a source checkout.

## Additional Hack-mas targets

- **Unexpected access after an upload.** Investigate a thumbnail worker's first successful read of guest data. Link the read to an upload only when independent request and job records agree. An unfamiliar access pattern can surface the effects of an unknown vulnerability. Its cause may remain unknown. The evidence service links one exact read to its job and upload through gateway records and signed scheduler records, and rechecks the link on every call. Watchman runs this investigation for a case with one read, runs the link check again itself before it accepts an answer, and always pages the finding. Next: find the worker's read among ordinary reads in a busy minute, and check the job's other reads before reporting the scope of the upload.
- **Possible scraping.** Detect a jump in distinct records read even when request volume stays flat, also inside a surge of the whole route. Show when the logs lack enough information to compare. We finish the work underway and start no new threat categories before January 1.

## Next

- **Account takeover.** Connect unusual exports to authenticated sessions and check for approved bulk work before drawing conclusions.
- **Abuse of paid features.** Connect requests to SMS verification, email delivery and AI usage. A spike in code requests means more when we know how many messages arrived and how many people signed in.
- **Runaway automation.** Group outbound calls by job and attempt to find retries that multiply paid work.
- **Stolen provider keys.** Let your installation compare your outbound logs with usage or audit records it reads directly from your provider. Check for missing logs, reporting delays and shared keys before treating unmatched activity as suspected misuse.
- **Follow one request through your app.** A server-generated job reference connects a request to the worker jobs and outbound calls that it caused. The investigator can then ask what else that job touched, and Watchman checks each link.
- **A morning digest.** Nightwatch lists what it explained overnight and what each explanation rests on, so a quiet night is still reviewable without a page.
- **More evidence health checks.** Warn when request IDs become unreliable and lower the confidence of attributions that depend on them. Report lost approval coverage when a scheduler stops signing receipts. Show coverage for each investigation recipe as well as each watch.
- **Watch Nightwatch itself.** Pair Watchman's own job log, so that a hundred times as many investigations, each under its cost cap, still reach you.
- **Extensions.** A mapping per log format and a recipe per investigation, so that you can add your own and share them. The core stays small and checks every extension's facts the same way.
- **Response modes.** Today Nightwatch notifies and reports, and that stays the default. An opt-in mode would add proposed fixes:
  - A separate fixer Sprite drafts a fix and opens a pull request for a person to review.
  - Only that Sprite's connector can write, and only to the repositories you choose, so the investigator never gets write access.
  - Nothing merges or deploys without your approval.
- **Source-aware investigation.** An opt-in, read-only view of your repositories and releases, so the investigator can check whether a deployment explains a signal.
- An operator feedback loop. Nightwatch learns nothing from feedback until a person approves it.
- A switch to refuse the older receipt JSON, once every scheduler signs DSSE envelopes.
- Baselines that follow weekly patterns, and more log stores than Fly's log stream.
- More investigation recipes: identity, configuration and deployment integrity.
- Team escalation policies, roles and single sign-on.

## Not planned

- **Changes without a person.** Nightwatch recommends actions such as suspending or rotating a credential, and a future mode may propose fixes. A person always approves before anything changes.
- **A hosted service.** You run every part in your own organization. We operate no infrastructure for it, hold none of your data and require no Nightwatch account.

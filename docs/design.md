# Nightwatch
## Architecture and design for a self-hosted security agent

**Design 0.5 - 27 December 2026**

Nightwatch helps a developer investigate suspicious use of existing credentials. It separates successful authentication, activity attribution, records returned and evidence of external retention. The operator receives a timeline, explicit gaps and a proposed containment decision.

The design puts detection and incident records under the operator's control. A sleeping investigator Sprite wakes for bounded analysis. A separate notifier handles urgent alerts. External providers can receive approved fields and charge for usage.

**Status.** This document mixes the built system with plans. The detector is built: intake, two rules, cases, the page outbox, the dispatcher and the operator API. The evidence service with eight tools is built. So are the investigator, with the Guard and the Expert, and the notifier, with Resend email and optional Slack. Signed scheduler receipts, an optional integration, and the `setup`, `doctor` and `simulate` commands work too. Nightwatch reads no source code, repositories, source maps or release artifacts. It runs no replays, fixes nothing and opens no pull requests. Each section marks its planned parts. [ROADMAP.md](../ROADMAP.md) lists what is built and what comes next.

**Hackathon decision.** Build one read-only investigation of suspected third-party credential misuse. Show how different evidence changes the recommendation. Run it live on Fly.io: a real demo app, a real crawl from three regions with a leaked credential, real connector calls and an operator-controlled private case view. The records, the advisory and the identity history are synthetic. A local simulation replays the same investigation without a Fly account.

**Platform constraints.** Fly Machines cannot open connections to Sprites. So the detector wakes each Sprite through its service URL with a proxy-only token. The wake response carries the result back. The connector gateway closes requests after 120 seconds, which bounds every model call. Section 14 lists the resolved decisions.

**Beyond the demo (planned).** Deployment comparisons, JavaScript source maps and isolated application replay could support later investigations. Sections 6 and 8 describe these plans. None of them is built, and no production intervention depends on them.

### Contents

1. [Product and boundaries](#1-product-and-boundaries)
2. [The first incident](#2-the-first-incident)
3. [Deployment and ownership](#3-deployment-and-ownership)
4. [Detection and escalation](#4-detection-and-escalation)
5. [Incident state and delivery](#5-incident-state-and-delivery)
6. [Release evidence and source maps (planned)](#6-release-evidence-and-source-maps-planned)
7. [Agent tools and recipes](#7-agent-tools-and-recipes)
8. [Containment and human handoff](#8-containment-and-human-handoff)
9. [Connectors and credentials](#9-connectors-and-credentials)
10. [Data protection and threat model](#10-data-protection-and-threat-model)
11. [Operator interface](#11-operator-interface)
12. [Cost and reliability](#12-cost-and-reliability)
13. [Tests and release gates](#13-tests-and-release-gates)
14. [Delivery plan and decisions](#14-delivery-plan-and-decisions)
15. [Primary references](#15-primary-references)

## 1. Product and boundaries

### Intended users

An independent developer runs a small service with automation accounts, deployment logs and an on-call channel. They can see individual alerts. They need to understand the sequence, scope and consequences of an unexpected change.

Nightwatch works alongside existing monitoring. It provides reviewable security recipes, private evidence queries and a durable case file. The operator owns the deployment, provider accounts, budgets and policies. No Nightwatch-operated backend receives case data.

| Question | Required evidence | Limit of the conclusion |
|---|---|---|
| What changed? | Per-credential request rates, response counts and source regions | A spike triggers investigation. It cannot identify a caller. |
| Was it expected? | Trusted scheduler receipts and the approved job scope | A calendar entry alone cannot account for individual requests. |
| What did the application return? | Successful response receipts and deduplicated record references | Server logs cannot establish external retention. |
| Does the provider notice apply? | Provider, product, time window and affected connection scope | An overlap alone cannot prove credential theft. |
| What should I do? | Current credential status, dependent jobs and provider guidance | A human owns containment and recovery. |

### Boundaries

The demo covers one tenant, service, environment, account policy and notification route. It reads synthetic identity and application audit records. It queries a private service for job receipts, access counts and a synthetic provider notice. Production credentials and customer data stay out of the demo.

Nightwatch cannot certify a system as uncompromised or infer intent from an anomaly. It performs no active probing, account changes, production patches or automatic shutdowns. The operator retains existing paging and recovery procedures. A later pilot runs in shadow mode before anyone relies on it.

### Design priorities

1. Critical signals reach a human even if model calls fail.
2. Local policy determines authority. A model can choose evidence queries within that policy.
3. Every claim names a supporting record, its scope and any gaps.
4. The system limits inference, evidence disclosure and investigation time per case.
5. A quiet service generates zero model calls.

## 2. The first incident

All names, counts and times are fictional. The exercise models a provider incident affecting an existing analytics connection. The application stays healthy. Every observed request authenticates with the same 183-day-old credential. Its permissions remain unchanged.

| UTC | Record | Response |
|---|---|---|
| 03:42 | E1 closes the 03:41–03:42 UTC window with 847 requests from three regions. The baseline is 12 requests from one region. | The detector holds the page for triage and wakes the Expert at once. |
| 03:43 | E2 identifies the unchanged credential. E3 shows no deployment change in the window. | The Expert checks whether scheduled work explains the spike. |
| 03:43 | E4 shows successful responses containing 84,291 distinct records. A normal minute returns 240. | The private service computes the count without exposing customer records. |
| 03:44 | E5 links a synthetic advisory to the provider, product and time window. E6 reports complete scheduler coverage with no matching job. | The agent flags suspected credential misuse. No late receipt arrives, so the detector's fixed rule sends the page at the deadline with the checked finding. |

**Private case NW-42**

> The application returned 84,291 distinct records through analytics-sync. No scheduled job accounts for those requests. A provider incident overlaps the activity. The evidence cannot identify the caller or establish external retention.  
> Preserve the audit records. Review suspension and rotation with the integration owner. Pausing the connection delays analytics updates.

**Control run.** Keep E1–E5 identical. Replace E6 with a trusted, preapproved backfill receipt covering all 847 request IDs and the correct scope. The agent attributes the spike to that job and still recommends reviewing provider guidance. The detector's own check finds a response receipt and a signed job receipt for every request of the case, so no page goes out. The detector resolves the case as explained, with the evidence IDs. The operator finds the resolved case in the case list: the report, its advice to review the provider guidance and the advisory are all there, but nobody was woken. Any later firing on the credential opens a new case.

**Incomplete evidence.** If the scheduler lacks coverage, report attribution as unknown. If only some requests match, report matched and unmatched counts separately. Neither case permits a blanket conclusion about the caller.

## 3. Deployment and ownership

### Smallest practical deployment

```text
Application events ──> Detector on a Fly Machine ──> SQLite cases and outbox
                           │
                           ├── Sprite URL, proxy-only token ──> Notifier Sprite
                           │   (request carries the message,    └── Resend, Slack (Bot)
                           │    response carries the receipt)
                           ├── Sprite URL, proxy-only token ──> Investigator Sprite
                           │   (request carries the job,        ├── OpenRouter (approved fields)
                           │    response carries the report)    └── Fly private network connector
                           │                                          │ one host, one port
                           ├── 6PN ──────────────────────────> Evidence service (Fly Machine)
                           │   (signals, operator projection)        │
                           │                                    Audit and policy store
                           └── planned: broker ──> isolated replay A and B
                                                    (no connector grants)
```

Traffic only flows in the directions shown. Fly Machines cannot open connections to a Sprite, and no Sprite calls the detector.

| Component | Placement and lifetime | Owns | Failure behavior |
|---|---|---|---|
| Detector | Always-on Fly Machine | Intake, rules, case records, dispatch and delivery | `GET /healthz` reports the last event, the oldest pending page and failed pages. An outside monitor that reads it is the operator's to add. |
| Investigator | One durable Sprites 2 Sprite | Guard, Expert, the bounded tool loop and finished job results for 24 hours | The detector retains pending jobs, and the evidence service retains evidence. |
| Broker (planned) | Optional trusted service for later releases | Worker creation, deadlines, teardown and result capture | It refuses new replays when cleanup fails. |
| Replay workers (planned) | Disposable environments for one release and one fixture each | Test execution and temporary files | They expire independently of model completion. |
| Evidence service | Private listener on an owner-operated Machine | Audit correlation, policy checks and field filtering | It returns a documented gap when evidence is unavailable. |
| Notifier | Separate on-demand Sprite without a model | Fixed message templates and delivery receipts | The detector retries through the outbox. `GET /healthz` shows pending and failed pages to an outside monitor. |
| Release store (planned) | Owner-controlled private storage | Build artifacts, source maps and manifests | The agent reports missing evidence and skips replay. |
| Operator CLI and case page | Operator's computer, through `fly proxy` to the detector's private operator listener | Listing, inspection, acknowledgement, resolution and the Markdown case file | Existing notification channels remain available. |

The evidence service runs as its own Fly app with its own volume. Only its private listener accepts evidence queries. The build has no replay broker, application workers or release store. The evidence service holds synthetic records in the demo. The detector runs separate loops for ingestion, rule evaluation, dispatch and delivery. Each loop does bounded work per tick, and at most four jobs run at once. A slow provider never blocks ingestion. The initial deployment uses one SQLite writer and a persistent volume. It has a single point of failure.

The planned broker would hold its own credential, which no model ever receives. A production deployment should separate the broker process and identity from the log reader. Combining them would limit deployment work, but it would increase the impact of a detector compromise.

### Wake, work and sleep

Fly documents request-based wake, durable disks, forks and scheduled execution [1-3]. Each Sprite runs Nightwatch as a service on port 8080 behind its authenticated service URL. A request to that URL wakes a warm-stopped Sprite in about a second, and an open request keeps it awake [12].

The detector commits the job before it sends the wake request. The request carries the job: case ID, signal summary, recipe and a short-lived case grant. The investigator works while the request stays open and returns the report in the response. The notifier works the same way and returns the provider receipt. No Sprite needs a route back to the detector.

The detector authenticates with a scoped Sprites token. The token has only the `proxy` action, only on the two Nightwatch Sprites, and only for service port 8080 [13]. It cannot run commands, read files or change configuration. Setup refuses a Sprite whose service URL is public. Each request also carries the detector's Ed25519 signature, bound to the receiving service, with a timestamp and a single-use nonce (`internal/wakesig`).

The detector owns retries. A lost response leaves the job pending, and the detector retries it with the same job ID. The investigator keeps each finished result for 24 hours and returns it again for a repeated job ID. A scheduled automation that reconciles abandoned cases and checks connector access is planned. It would never act as the only urgent trigger, because Fly can skip overlapping automation runs [2].

The Sprite sleeps 30 seconds after the last request closes. No persistent model stream, dashboard polling or log subscription keeps the investigator awake.

## 4. Detection and escalation

### Intake contract

The detector accepts authenticated events from approved collectors at `POST /v1/events`. In the demo, the analytics API sends its own access events. Fly Log Shipper could supply application logs later [4]. Identity and storage evidence require their own trusted sources.

```json
{
  "schema": 1,
  "source": "access-audit",
  "event_id": "evt-10025",
  "observed_at": "2026-12-27T03:41:25Z",
  "service": "analytics",
  "environment": "demo",
  "kind": "read.completed",
  "integration_ref": "analytics-sync",
  "credential_ref": "cred-17",
  "request_ref": "req-101",
  "region_ref": "region-3",
  "outcome": "success",
  "operation": "GET /v1/records"
}
```

The authenticated source determines tenant and permitted event types. The detector records receipt time separately. It rejects excessive sizes, unknown schemas and unapproved fields. The adapter replaces sensitive identities with stable local references. It drops cookies, request bodies, tokens and raw file contents before persistence.

Today the baselines in the detector's config name each monitored credential, its expected reads per minute and its expected regions. A credential without a baseline records a coverage warning, and `GET /healthz` counts those warnings. A missing baseline never implies approval. A versioned policy with permissions, high-impact actions and a digest on each case is planned.

The evidence service joins access events to trusted response receipts by request ID, tenant, environment and credential reference. The collector never stores credential values. The service counts distinct record references across successful responses locally. It excludes retries and repeated records. If only row totals exist, the report labels them as rows with possible duplicates.

The scheduler must independently attest to the job approval, identity, credential, time, dataset scope and request IDs. Caller-supplied job labels cannot establish a match. The scheduler signs each receipt with Ed25519 in a DSSE envelope (Dead Simple Signing Envelope, version 1.0.2). The payload type is `application/vnd.nightwatch.job-receipt+json`. The signature covers DSSE's pre-authentication encoding, so a signature made for another payload type never verifies as a receipt. The payload must be the receipt's canonical JSON, byte for byte. The canonical JSON may hold at most 768,000 bytes, so the envelope fits the 1 MiB body limit. The evidence service holds only the public key and ignores `keyid`. It verifies the signature before it attributes any request. It still accepts the older receipt JSON with a `signature` field, and it records which format arrived. It returns counts and opaque evidence IDs.

Each receipt also carries `coverage_through`: the scheduler's signed statement that it has reported every approved job up to that time. Coverage for a window is complete when the latest verified value is at or after the window end. Without that statement, a missing receipt could mean "no approved job" or "the scheduler has not reported yet". Recurring jobs sign receipts too, so routine traffic on the same credential stays attributed during an incident.

Signed job receipts are an advanced integration. Most operators have application logs only, and their vendor never signs a receipt. The `scheduler` block of the evidence config is optional. Without it, no job history is connected. The scheduler routes then answer 404 with the code `job_source_not_connected`. `match_jobs` answers status `missing` with the same code and the gap detail "No job history is connected.", and the investigator does not ask again. The detector's request check gets HTTP 200 with status `missing`, the same code, coverage `none` and empty data, so the detector can tell it from no answer. Every observed request stays observed, and approval is unknown. The reports and the case thread say "Approval unknown. No job history connected." No text subtracts the baseline from a count to claim a number of unexplained or unapproved requests.

Each tool result carries a coverage value and its gaps as fixed codes. The report distinguishes a denied call, an absent record and an unavailable source. Later traffic adapters must provide complete denominators for rate calculations.

### System 1: Detector

The detector implements the first two rules (`internal/detect`). The other thresholds are proposals for evaluation against historical events.

| Signal | Initial rule | Action | Status |
|---|---|---|---|
| Integration read surge | A complete minute contains at least 500 reads and at least ten times the expected count for that credential. | Queue a critical page under the triage hold and invoke the Expert directly. | Built |
| Unusual integration activity | A new region appears without a critical volume match. | Ask the Guard to check the scheduled workload. Page only when the triage needs a person. | Built |
| Sustained 5xx | Two consecutive one-minute windows each have at least 100 requests, 20 errors and 10% errors. | Page immediately and request Expert review. | Planned |
| New exception after deploy | Five occurrences of a new exception within ten minutes of deployment | Ask the Guard to triage. | Planned |
| Unusual volume | Two consecutive windows exceed the baseline threshold and minimum volume. | Ask the Guard to triage. | Planned |
| Unexpected deployment | A trusted deployment event has no matching approved release after a two-minute grace period. | Page and start the integrity recipe. | Planned |
| Missing collector heartbeat | Three missing one-minute heartbeats | Report degraded coverage through the independent monitor. | Planned |

The demo uses a fixed baseline of 12 reads per minute for analytics-sync. Region count provides context. A region alone cannot identify an attacker. The critical rule uses the absolute threshold alone during baseline warm-up.

Each rule carries a fixed list of MITRE ATT&CK techniques (names as in ATT&CK v20.2). Each technique is the narrowest one that the rule's signal supports.

| Rule | Techniques | Why |
|---|---|---|
| Integration read surge | T1550.001 Use Alternate Authentication Material: Application Access Token; T1119 Automated Collection | The monitored credential is an integration's API token. A read rate of ten times the baseline points to scripted reads. The signal does not tell which kind of repository holds the data. |
| Unusual integration activity | T1550.001 Use Alternate Authentication Material: Application Access Token | A new region suggests that someone other than the integration holds the token. The credential is an API token, not an account. So Valid Accounts (T1078) fits less well. |

The mapping describes what a rule watches for. It is not a finding about a case. The case page, the case file and the terminal view show it under "Rule mapping (MITRE ATT&CK)" with that note. The JSON API returns it as `techniques: [{id, name}]`.

### Live baseline of a paired feed

The detector also compares every paired feed with its own history, one closed window at a time, as the [deploy guide](deploy.md#compare-a-feed-with-its-own-history) describes. A break opens a baseline case. A volume surge and a new operation are critical, and a new caller and a caller change are moderate. A baseline case gets the work of its severity, as a case of a built-in rule does. A critical case holds its first page under the triage hold and wakes the Expert with `integration-activity.v1`. A moderate case gets the Guard's triage. The detector routes by severity alone, so a later kind of break needs no wiring of its own.

A baseline case has no minute window. Its job freezes the baseline window that opened the case, the window's length, the operation of the break and the counts of the case's checked facts: the break's successful requests in the window, and the median of its ordinary prior windows. The first evidence row (E1) carries the credential, the window and these counts. The operation goes in E1's operator projection only, so the investigator still sees counts and opaque refs. A feed line names no integration, so the evidence case names the feed instead. The evidence service takes any window that ends after it starts, and the tools use the signal window.

Three kinds of baseline case can never lose their page. Every evidence check is scoped to one credential, so a break that names no single credential, such as a new operation, gets no job: its case needs a person, and its first page goes out at once. A window that held more rows than `baseline.max_rows` has no checked case behind its members, so the store never drops the page of a case with such a window and releases it with the reason `counted_window`. A case with one member gets the access recipe, which never explains an access away.

A window that may hold a break that no checked case covers sends a notice through the primary route. That is a window whose case failed its check, a window with more rows than `max_rows`, or a window with more breaks than one window opens cases for. The notice reuses the notice delivery kind with a second fixed template. It holds the feed, the window and the reason, and no case data, and it goes out once per window and reason.

For the later adaptive pilot (planned), the detector would store 60 complete one-minute counts. It would compare a new count with the prior median and median absolute deviation (MAD).

```text
scale     = max(1, 1.4826 * MAD)
threshold = max(30, 2 * median, median + 6 * scale)
unusual   = current_count > threshold
```

This heuristic would flag traffic changes. It assigns no probability of malicious activity. The detector would require 30 clean windows before enabling it, and fixed rules stay active during warm-up. It would exclude incomplete windows and freeze baseline learning during an active anomaly. Operators could reset a stale baseline after reviewing a traffic change.

The detector accepts a configurable lateness allowance of ten seconds by default. A late event that pushes a window over the threshold fires the rule once. Nothing retracts a page. Planned reliability rules would need limits on route count and exception groups to bound memory use.

### System 2: Guard

A smaller model runs the `integration-triage.v1` recipe on the investigator Sprite. It receives the signal's counts and references. It may make one evidence query, `compare_activity` or `match_jobs`, within two model calls. It returns a typed triage.

```json
{
  "decision": "escalate",
  "hypothesis": "An approved backfill may explain the new region.",
  "missing": ["match_jobs for the signal window"],
  "evidence": ["E1", "E2"]
}
```

Allowed decisions are `observe`, `escalate` and `insufficient_evidence`. The Guard may choose `observe` only when `match_jobs` for the signal window shows complete coverage and no unmatched requests. The detector checks the triage against evidence it fetches itself and rejects invented evidence IDs. Fixed critical rules always take precedence. A checked `observe` closes the triage without a page. Every other outcome pages a person, and an `escalate` decision does not start an Expert run. A Guard failure leaves the case visible for manual review.

### System 3: Expert

A frontier model starts with the case record and a list of authorized tools. It selects the next evidence request within the active recipe. It must identify at least one competing explanation and indicate what would distinguish it.

The Expert works alone, with separate tool calls inside the investigator. Role-specific workers are planned. The Release, Integrity and Replay roles below belong to later recipes, and only the first four roles have tools today. Dedicated agent Sprites become useful when a role needs a different access policy. Replay workers would always remain separate.

| Role | Question | Allowed evidence |
|---|---|---|
| Identity | Which credential authenticated the requests? | Scope history and credential references |
| Activity | Which requests match authorized work? | Baselines and scheduler receipts |
| Exposure | How many distinct records did the service return? | Local response summaries |
| Provider | Does an incident notice apply? | Curated advisories and time windows |
| Release (planned) | Which build produced the failure? | Resolved locations, change indicators and policy-approved excerpts |
| Integrity (planned) | Does deployed metadata match the approved release? | CI manifest, declared digests and deployment receipts |
| Replay (planned) | Does an approved fixture reproduce the symptom? | Selected release, test harness and synthetic inputs |

The Expert must gather `match_jobs`, `summarize_exposure` and `check_advisory` for the signal window before it may submit a report. The report labels observations, hypotheses and the recommended action separately, and each cites evidence IDs. `report.Validate` checks it, and one repair round is allowed. When the model fails, the investigator gathers the missing evidence itself and returns the rule-based report (`report.Deterministic`).

The detector gives the report that operators see a confidence level: high, medium or low, with short fixed reasons. Code computes it from the facts that the detector builds from its own evidence fetch. The model never sets or sees it. Where the rules leave room, the level is the lower one.

| Level | Rule |
|---|---|
| Low | One of these is true: the assessment is `insufficient_evidence`; the assessment does not fit the facts; scheduler coverage for the signal window is partial, none or unknown; the evidence holds fewer requests than the signal counted. |
| Medium | Coverage is complete, and no low rule applies. But one of these is true: the evidence holds more requests than the signal counted; approved jobs account for some requests above the baseline (`suspected_misuse`); no request matched an approved job (`attributed_to_approved_job`); a supporting check is missing or partial. The supporting checks are the identity history, the activity count, the deployment history, the record count and the advisory check. |
| High | Coverage is complete. The counts match the signal exactly. Every supporting check answered in full. The assessment follows from the scheduler table. |

The detector computes the level when it checks the answer. It stores the level with the result, so the case page and the update page agree. An answer that the detector could not check gets no level. The level appears next to the assessment on the case page, in the terminal view and in the case file. The update page states it inside its fixed template: "Investigation finished: suspected misuse of an integration credential, confidence high. Human review needed."

## 5. Incident state and delivery

### State machine

```text
detected -> triaging -> investigating -> reported -> resolved
    |           |             |             |
    +-----------+-------------+-------------> needs_human
                               needs_human -> investigating
                               needs_human -> resolved
```

A critical incident opens in `investigating`, and a moderate one opens in `triaging`. A baseline case whose break names no credential opens in `needs_human`. A checked report or triage moves the case to `reported` or `needs_human`. Only a person resolves a case, with one exception: the detector resolves a case whose page it dropped as explained. A signal after resolution opens a new case. Planned: an observation period, automatic closing after ten clean windows, and links between related cases.

A page has its own delivery state. Sending, acknowledgement and resolution are separate events. Acknowledging an incident does not stop evidence collection.

### Durable records

| Table | Key fields | Invariant |
|---|---|---|
| events | source, event_id, kind, observed_at, received_at, the validated fields | One accepted event per source and ID |
| windows | service, environment, integration, credential, minute, reads, pending | Rules see a window only after it is complete. A late event marks it pending again. |
| incidents | id, fingerprint fields, severity, state, version, first_seen, last_seen | One active case per fingerprint |
| jobs | id, incident_id, step, lease_until, attempts, fence, the frozen signal (counts, and for a baseline case its window, length and operation), the recipe and request that the first attempt chose, and rule_decides once the investigator's attempt for a held page ended | Only the current lease holder can commit its result. |
| job_results | job_id, attempt, status, report, triage, verification, displayed_report | At most one accepted answer per job |
| deliveries | id, incident_id, kind, destination, update_no, status, next_try, notice_key | One logical delivery per update and destination, and one baseline notice per feed, window and reason |
| scheduler_checks | incident_id, stage, requests, with_receipt, signed, coverage | One check per case at detection and one at the decision; the first of each stays |
| audit | sequence, at, actor, action, target | Triggers reject updates and deletes. |
| workers (planned) | id, incident_id, release, expires_at, last_status | Every worker has an expiry before creation. |
| ledger (planned) | reservation_id, incident_id, resource, maximum, actual, status | A reservation precedes any billable call. |

Evidence rows live in the evidence service's own database, not in the detector's. Its audit and evidence tables are append-only too.

The security fingerprint groups service, environment, integration, credential reference and signal. A later window with the same fingerprint updates the active case. A planned reliability adapter would group release and route events separately, without arbitrary message text.

The detector writes the incident, first job and any required page in one transaction. Dispatch and delivery both use at-least-once semantics. Each retry carries the same logical key. Providers without idempotency support can produce duplicate messages. Each message includes its case ID and update number. A page's message is fixed at its first attempt. A page under the triage hold has no attempt, so it can take the checked finding before it leaves the hold. An export renders the case file once, at its first attempt with the evidence service up (or without evidence once half its attempts have waited for that service), and stores the bytes with the delivery. Every retry after that sends exactly those bytes. A job never waits for a page.

A job claim holds a lease of twice the investigator call timeout, which is the job deadline plus 30 seconds. The lease outlasts a whole attempt, so it needs no renewal. Each claim increments the fencing token, and the detector rejects results with older tokens. The detector is the only writer. At startup it releases every lease without counting the attempt, so a crash recovers at once. A failed attempt waits 30 to 60 seconds before the second try and 60 to 120 seconds before the third. Three failed attempts move the case to human review. When the investigator answers that it still runs the job, the attempt does not count. The detector records each wake request, and the next try waits until the run of the last one must have ended. The detector cancels a due job of a resolved case, so it never runs.

## 6. Release evidence and source maps (planned)

Nothing in this section is built. Nightwatch reads no source maps, release artifacts, CI manifests or repositories today. The `get_deployment` tool reads a fixture of release times and digests, not a release store. ROADMAP.md lists an opt-in, read-only view of repositories and releases under Next.

The security recipe uses the private evidence service for audit questions. The publication contract below would apply only when the operator enables release analysis.

### Publication contract

CI produces the bundle after building the application and before promotion. A trusted deployment event records the actual release ID on each instance. Concurrent releases keep separate manifests.

```text
checkout/production/build-B/
  manifest.json
  assets/app.93a.js.map
  source-index.json
  dependencies.lock
  fixtures/session-v1.json
  replay-manifest.json
```

The manifest identifies the Git revision, build ID, runtime image digest, platform, generated asset paths, asset digests and map digests. It also records the expected source paths, build time and compatible fixture versions. CI authenticates the manifest using the organization's existing signing workflow. The detector pins the verification identity outside application control.

### Evidence custody

CI writes to the owner’s private release store. Only the evidence service reads maps and the full infrastructure inventory. Maps can embed complete source text. CI excludes them from public assets and replay images. Existing private artifacts can stay where CI already stores them.

The owner keeps two distinct records. A JavaScript source map translates generated positions into original source locations. A service inventory describes routes, dependencies and ownership. The service indexes both by release. A caller cannot enumerate either collection.

The investigator would present a short-lived case grant, as it does for audit tools today. The service would check the caller, case, applicable release, operation, expiry and response budget. The detector issues each grant after a job claim. It never embeds credentials in prompts, logs or automation commands.

The resolver would return separate projections for the private operator view and the investigator, as the audit tools do today. The detector retrieves operator-only details directly. The investigator cannot elevate its projection. The service logs each decision with its case ID, tool, fields returned and byte count.

### Resolution sequence

1. The agent requests the deployment associated with the event's instance and timestamp.
2. The resolver matches the generated filename and asset digest against the trusted release.
3. The resolver fetches the exact map and checks its digest and size.
4. A pinned local parser converts the frame using the adapter's documented line and column conventions.
5. The resolver stores the original path, position and mapping quality for the private case view.
6. Strict mode returns an opaque location ID, mapping status and a release-change indicator to the investigator.
7. The service records the generated frame, release, parser version and evidence references for the operator.

The resolver rejects external map URLs and paths outside the release namespace. It accepts only frames already recorded for that case. It checks line and column conventions against a known fixture. An ambiguous mapping produces an unresolved frame. The resolver never substitutes the latest branch.

An operator who needs the original map uses the existing CI artifact controls. Nightwatch exposes no map download, arbitrary file reader or general network proxy.

## 7. Agent tools and recipes

The investigator's tool loop owns execution. A model can select an allowed tool and supply typed arguments. It cannot supply a shell command, credential, arbitrary URL or new tool definition. The recipes live in Go code (`internal/investigator`), so a change goes through code review. Recipes in an operator-approved repository, apart from the monitored application, are planned.

### Tool contracts

Every tool call carries a case ID and a case grant. The evidence service takes the credential, the allowed tools and the time bounds from the grant and the case signal. It never takes them from tool arguments, and it clamps a requested window to the grant's window. The output envelope includes status, evidence ID, collection time, coverage, a truncation flag, gap codes and an error code.

These six tools are built (`internal/evidence`). The Expert may call all six, and the Guard may call `compare_activity` or `match_jobs`. The access recipe below adds `link_request` and `job_activity`. A case that a watch opened has two tools of its own, `summarize_requests` and `compare_periods`.

| Tool | Inputs | Result and boundary |
|---|---|---|
| `get_identity_history` | none; the grant sets the window | Credential age, status, scope changes in the window and days since rotation |
| `compare_activity` | window | Observed and expected requests and regions, with opaque refs for new regions |
| `match_jobs` | window | Requests that signed job receipts account for, unmatched requests, scheduler coverage and opaque job refs |
| `summarize_exposure` | window | Distinct records, rows, duplicate rows and the counting method |
| `check_advisory` | window | Whether a curated advisory overlaps the window and came before it, with an opaque ref. The text stays on the evidence host. |
| `get_deployment` | a time | Releases in the grant window and the age of the release live at that time, with an opaque ref |

A case about failed sign-ins (`baseline_sign_in_failures`) names no credential and no integration. Every tool that scopes by them refuses such a case with `case_without_credential` before it runs, so no query matches rows by an empty credential; `get_deployment` still answers. Two tools answer only for such a case. Their window is the case's sign-in signal window inside the grant window, and no argument can widen it. They show session refs and account refs, which the application made opaque, and never a username, a token, an operation, a request ID or a record ref. A session ties to its requests only through the application's own session record.

Both tools read the sessions of one source only. The evidence config binds a receipt source to one service in one environment with a `sessions` block, and the case's signal names the service and the environment: the Fly app and the environment of the paired feed. The bound source is the only one whose sessions the case sees, also for the earlier sessions of an account. A source without such a block cannot post session records at all, and a case whose service has no bound source gets `session_source_not_bound` with no rows. The operator projection names the source, its service and its environment, so the detector can check them.

Zero sessions must never read as a quiet window when records are missing. Each session batch carries a delivery mark: the source has sent every session record from `delivered_from` up to `delivered_through`. A batch with a mark and no records is a heartbeat, and the demo API sends one when no batch went out for 30 seconds. A mark never passes the start of a request that may still queue a record. A source starts a new `delivered_from` when it starts and when it loses a record, so one stored run of marks is one unbroken stretch, and a crash or a full queue never hides inside a run.

A planned restart, such as a deploy, ends a run cleanly. On a graceful stop, the demo API stops taking requests and waits for the open ones. Then it flushes its session records and sends a last batch with `clean_end` set. That batch says that the run ended at its `delivered_through` and that the source took no request after it. When the server shutdown times out or the flush fails, the demo API sends no such batch. The evidence service stores the clean end with the run, and a later mark of the same run cancels it. It joins a run that ended cleanly to the next run of the same source. The next run must start at or after the clean end, and at most 10 minutes later. Nothing was in flight across that gap, because the source took no requests. The evidence service cannot see whether another process served requests during the gap. The bound keeps that blind time to the length of a routine deploy. The demo API stops within 20 seconds, and a new Machine starts within a minute or two. A longer gap breaks the history, as an outage does, and so does a run without a clean end. In the rest of this section, a run means runs joined this way.

Coverage is complete only when one run covers the time range: the signal window for `sessions_started`, and for `session_activity` the session from its start to the end of the window and to two minutes before the call. Otherwise coverage is `partial` or `none`, with one gap: `session_source_silent` (no mark reaches the range), `session_records_behind` (the newest run ends inside it) or `session_delivery_interrupted` (the source restarted without a clean end, or lost records, inside it).

| Tool | Inputs | Result and boundary |
|---|---|---|
| `sessions_started` | an optional `filter`: `all`, the default, `new_operation` or `new_or_unknown` | The sessions of the case's session source that started in the window, with the total count and the filter. `new_operation_sessions` counts those whose `new_operation_so_far` is `yes`, and `new_operation_unknown_sessions` those whose `new_operation_so_far` is `unknown`. For each of the first 20 that the filter keeps, in order of start: the session ref, the account ref, the start, the count of the account's earlier sessions, `requests_so_far` and `new_operation_so_far`. With `new_operation`, the list keeps only the sessions whose `new_operation_so_far` is `yes`, and with `new_or_unknown` those whose `new_operation_so_far` is `yes` or `unknown`, so it can reach a session past the first 20. No records or rows |
| `session_activity` | a session ref of a session of that source that started in the window | Every request of the session so far, also after the window, by opaque operation ref: requests, counts by outcome, rows, distinct records only when every request of the operation listed its records, `new_for_account` and `earlier_sessions_using`. The account's earlier sessions of the same source: how many, and the operations they used, with sessions and requests for each |

An operation is new for an account when no earlier session of the account used it. A session that started earlier in the same window counts as an earlier session. `earlier_sessions_using` counts the earlier sessions that used the operation, over the account's whole history, not only the 20 listed operations. The account's earlier history is complete when one delivery run covers it. That run starts at or before the account's first session, and it reaches the end of the window and two minutes before the call. `new_for_account` is `no` when an earlier session used the operation. It is `yes` when none did and the history is complete. Otherwise it is `unknown`. A record that the source lost can only add an earlier use, so `no` never waits for a complete history.

`new_operation_so_far` says whether the session has used an operation that is new for its account, at the time of the call. It is `yes` when one of its operations is new and the account's earlier history is complete. It is `no` when no operation so far is new and the session's own requests are covered, by the coverage rule of `session_activity`. Otherwise it is `unknown`. `requests_so_far` counts the session's requests at the time of the call, as `requests` of `session_activity` does. A later call may find more requests, so both values are a snapshot. Records and rows stay in `session_activity`. When an answer holds an `unknown` value, it carries the gap `new_operation_unknown`, and `new_operation_unknown_sessions` says how many sessions the answer cannot classify. A clean restart keeps the account's history whole. After a crash or a loss, a source starts a new run that no earlier run joins. An account whose first session came before that run then gets `unknown` in place of `yes`. Any other `filter` value gets `invalid_args`.

Each recipe also has one terminal tool, `submit_report` or `submit_triage`, which ends the job. The tools below are planned. None of them exists.

| Tool (planned) | Inputs | Result and boundary |
|---|---|---|
| `get_source_map` | release ID, asset ID | Opaque, case-bound resolver handle. The map stays on the evidence host. |
| `resolve_stack_trace` | map handle, frames | At most 20 projected locations under the active disclosure policy |
| `read_source_excerpt` | case location ID, line range | Up to 80 approved lines. Strict mode denies this tool. |
| `get_deployment_diff` | two release IDs, indexed path | Change indicator in strict mode. An approved policy can allow a narrow diff. |
| `get_dependencies` | release, package filter | Locked versions and manifest references |
| `get_architecture` | service | Case-specific dependencies with opaque IDs in strict mode |
| `query_events` | time range, signal, group | Redacted aggregates within the case window |
| `request_replay` | approved fixture ID, release IDs | Broker job ID for a bounded comparison |
| `get_replay_result` | broker job ID | Exit status, normalized assertion result and artifact references |
| `propose_action` | action type, evidence IDs, rationale | An operator-facing proposal with no execution authority |

A match of an operator's watch (`watch_match`) opens a watch case. Its signal names the watched operation, no integration and no request. It names the watched caller, or none when the watch matches any caller. Unless one successful request opens a case of the watch, the signal also has `rule`, with the outcome, the count and the time. The case has one signal. It refuses every tool except the two below with `case_is_watch`, and every other case refuses these two with `case_not_watch`. So no query matches rows by an empty credential.

Both tools answer from a bounded copy of requests (`internal/requestset`), never from the receipts. The detector builds the copy once per job and stores it with `PUT /v1/cases/{case_id}/request-set`. The copy holds at most 2,000 requests from up to nine periods. The first period, P0, is the minute of the match. With a count, that is the match that reached the count, and P1, the hour before P0, holds the rest of its span. The others are earlier and serve as the comparison. The copy holds the requests for the watched operation by any caller, and every request of the callers that matched, which for a count are all callers whose requests reached it. When they do not all fit, those for the watched operation come first. Each period carries its total and its count for the watched operation, so an answer knows what the copy lacks. For a question about the watched operation, a period is complete when the feed saw all of it and the copy holds every one of those requests. For any other question, the copy must hold every request of the period. The evidence service keeps the first copy of a case, and refuses one that differs from the case's service, environment, operation, caller or minute.

| Tool | Inputs | Result and boundary |
|---|---|---|
| `summarize_requests` | a period, a grouping and an optional filter | The requests of one period by operation, caller, outcome, status, region or tenant. Each of the 20 largest groups has its requests, distinct records, returned rows and first and last time. A count that the logs do not hold is null |
| `compare_periods` | a grouping and an optional filter | The requests of each group in every period, the coverage of each period, and whether the group is new. New needs at least three complete earlier periods without the group |

The filter takes an operation, a caller ref and an outcome. A value that the copy does not hold gives an error code, so a mistyped name never reads as zero requests. Neither tool takes a window. The strict projection shows approved operations, plain region codes, counts and times. Callers and tenants are refs such as C1 and T1, and a watched caller is always C1. A route that the owner did not approve and an unusual region value read as `other`. The operator projection adds the real caller and tenant behind each ref. The strict projection is exactly the answer of `internal/requestset`, so the detector can compute it again from its own copy.

Each investigator call also carries its origin: the model turn that asked for it (0 for the fallback report), the initiator (`model` or `fallback`), the recipe's need for the tool and the prompt version. The need is `required` when the recipe enforces the tool and `optional` when the model chose it. Rows of earlier cases can also say `prescribed`: their prompt named the call, but nothing enforced it. The evidence service checks the origin strictly and refuses a bad one with `invalid_body`. It keeps the origin on the evidence row, and only the operator projection shows it. A call without an origin, as from an older investigator, still works.

A tool returns one of `ok`, `missing`, `denied`, `ambiguous`, `timeout` or `invalid`. The investigator checks every argument against the tool's schema. It filters every result through a per-tool allowlist before the model sees it. It reserves the highest possible cost of each model call before the call. A refused or invalid tool call still uses one of the recipe's calls. No model can expand its own access.

Planned: an interpreter that intersects recipe permissions with an installation policy before it exposes tools. Strict mode would remove excerpt access even when a recipe requests it. A release broker would supply only approved replay assets, independently of the map resolver.

### Security recipe

The YAML file below is a planned format. Today `internal/investigator/recipe.go` holds the same limits and tools in Go, and the report step uses `submit_report`, not `propose_action`. Fly does not interpret this file. The prompt is `expert.v7`, and with it the Expert chooses part of its investigation. The recipe refuses every other evidence call until `match_jobs` and `compare_activity` have answered for the signal window. `submit_report` also needs `summarize_exposure` and `check_advisory`, even when approved jobs account for every request. `get_deployment`, `get_identity_history` and `compare_response_shape` are optional. The prompt says what each one answers: a recent release can change the traffic, a permissions change on the credential can change what it reads, and the response pattern shows whether the usual responses went on beside new ones. When no job history is connected, `match_jobs` answers missing. The investigation goes on, and approval stays unknown. The prompt tells the Expert to stop when another call cannot change the finding. Evidence rows of earlier cases can name `expert.v5` or `expert.v6`, and their case pages still show them.

```yaml
schema: 1
id: integration-activity.v1
match:
  signals: [integration_read_surge, unusual_integration_activity]
  environment: demo
limits:
  deadline_seconds: 300
  model_calls: 5
  tool_calls: 12
  replay_workers: 0
steps:
  - id: scope
    tools: [get_identity_history, compare_activity, get_deployment]
    requires: [event_ref]
    produces: [activity_report]
  - id: investigate
    tools: [match_jobs, summarize_exposure, check_advisory]
    requires: [activity_report]
    produces: [attribution, exposure, provider_context]
  - id: report
    tools: [propose_action]
    requires: [event_ref]
    produces: [operator_report]
on_missing: record_gap
on_error: needs_human
on_deadline: needs_human
```

The detector fixes the recipe and the evidence window in each job. The Expert chooses the query order and tests alternative explanations. Validation requires a citation or an explicit unknown for every claim. It rejects any text that claims proof, and no assessment value claims confirmed theft.

The demo uses a fictional advisory that the detector loads into the evidence service. A future adapter should accept only operator-approved provider sources and record publication time, revisions and affected scope. Advisory text never reaches the model today. An unavailable feed produces an evidence gap.

A planned interpreter would validate the tool registry, conditions, role permissions and terminal states before installation. It would let the operator revoke a recipe at once. Today the loop limits in code prevent unlimited loops. The rule-based report covers every case in which the model fails.

### Access recipe

The access recipe (prompt `access.v4`) investigates one unexpected access, such as a worker credential that reads a guest record from a route that only the booking app used before. The detector's signal names that one request: its private request ID and its operation. Only the operator projection holds them, and the model never sees them. The recipe rests on two more evidence sources. The API gateway posts a record for each request to `POST /v1/gateway/records` with its own token: the installation, environment and service, the server's request ID, the credential and principal that authenticated, the operation, and the job reference that the gateway attached from its own state. The gateway is independent of the worker, so the worker cannot choose its job reference. The scheduler posts a job record for each job to `POST /v1/scheduler/jobs`: the same scope, the job reference, the principal the job runs as and the upload that created it. A job record must arrive in a DSSE envelope with the payload type `application/vnd.nightwatch.job-record+json`, signed with the scheduler key. The evidence service refuses an unsigned or badly signed record. A repeat of a record is a duplicate. A different record for the same request or job is stored too.

`link_request` takes the signal window and links the request that the signal names, and no other request. A response receipt in the window must hold that request ID for the case credential; otherwise the answer is `request_not_found`. A link needs exactly one gateway record for the request and exactly one job record for the job that the gateway attached. Both must come from the configured installation and the case's environment and service. The gateway's credential and operation must match the case, and the gateway and the job record must name the same principal. The gateway's time of the request must be within 60 seconds of its response receipt, and the scheduler must have created the job no later than 5 seconds after the request. Otherwise the request gets `link_missing`, `link_conflicting`, `principal_mismatch`, `operation_mismatch` or `time_mismatch`, and no job or upload ref. Times only refuse a link: a worker name, a client-supplied trace ID, another request of the same credential or two close timestamps never link the case. `job_activity` takes the job ref of the linked request. A job ref belongs to the signal whose link minted it. At call time the tool decides that signal's link again from the current gateway and job records, and it withholds the job's activity with the gap code when the request no longer links to that job. Otherwise it counts what the job accessed in the grant window: requests per operation, distinct records when every response listed them, and the time span. The strict projections hold counts, flags, times and the opaque refs Q1, W1, U1 and O1.

The detector sends a case to this recipe when the case's windows count exactly one successful read and that read's event names its `operation`, an optional intake field. A baseline case goes to it when it has exactly one member with a request ID and an operation. The detector then puts the read's request ID and operation in the signal it registers, at dispatch time, and a case of either step gets the Expert with the access recipe. The first attempt of a job chooses the recipe and the request and stores both on the job. Every later attempt registers the same signal and runs the same recipe, also after another read joined the case, so the evidence service never sees a second signal for the window. Today the region rule and a baseline case of a new caller with one read open such a case. The evidence service must run the version that knows these signal fields before the detector does, because it refuses unknown fields, so setup deploys it first.

The Expert must call `link_request` for the signal window before any other tool. After that, the prompt gives no order of calls. It states the goal, the narrowest focus that the evidence supports, the cost of each call and the conditions of each focus. The recipe offers `job_activity`, `compare_activity` and `ownership_history`, and allows five model calls and eight tool calls. The report has one of two assessments. `linked_unexpected_access` calls for a review of the worker's permissions and the job's other accesses. `unlinked_unexpected_access` calls for an investigation of the credential's other uses and lists the missing evidence. Neither explains the access away, and no hypothesis may be supported, because a link shows which job made an access, never why. The report repeats the link, each job's counts and the missing evidence codes, and each claim cites the one result it repeats. At least one hypothesis stays open, a contradicted one needs evidence besides the link, and the summary and rationale may not call the access explained, expected or benign. A later `job_activity` result that withheld the job withdraws the link, so a report that still claims it fails. The detector derives the link and the counts again from the operator projection, with the same rule and time limits. It accepts a link only for the exact request ID, operation, environment and service of its own signal, and job counts only for the job of that link. Then it asks the evidence service to decide the link again at that moment, through `POST /v1/cases/{case_id}/link-check`. That route takes only the window: it reads the request and the operation from the stored signal, writes its own evidence row and audit row, spends no grant budget, and returns the job it finds. When that job differs from the job of the cited link, the result is unverified with the problem `link_changed_after_report`. The rule-based report then shows the change and cites the check. When the check gets no answer, the result is unverified with the problem `link_check_unanswered`. When the evidence service does not answer at all, the problem is `evidence_unanswered`. In both cases the detector displays no report. It checks an access answer only when the answer arrives, so the case page says that the detector could not check it. The finding pages whatever the check finds, and also without a gateway or job records: an access report never drops a page under the triage hold.

Every access report carries a focus: what the person on call reviews, and from when. Code derives the one focus that the facts permit, and both the investigator and the detector check it. The approved interval runs from 60 minutes before the signal window to its end. `job_scope` applies when the case's request has a verified link. Otherwise two results decide. A timeline is a `compare_activity` result whose window holds the approved interval; its `first_new_region_at`, the first request from a region outside the baseline, is the region change time T. A history is an `ownership_history` result with the same kind of window and complete coverage. `handover` applies when the history lists a handover inside the approved interval at or before T: the review starts at the latest such handover. `unexplained` applies when the history lists none. `missing_evidence` applies in every other case, and the review covers the whole approved interval. With a complete history, the focus also names the owner at the read and, for a handover, the earlier owner that the person need not contact. The read time is the time of the request's response receipt in the `link_request` result. The owner at the read is the new owner of the latest handover before that time, or else the earlier owner of the first handover after it. When a handover comes at the read time, or the read time is unknown and a handover comes inside the signal window, the focus names neither owner. It never names an earlier owner to skip who gets the credential back before the review ends. A handover never lowers the urgency and never excuses the access, and the page text does not change: only the case page, the case file and the simulate story show the focus.

`ownership_history` reads signed change records from an optional change source. The source posts each record to `POST /v1/changes` with its own token, in a DSSE envelope with the payload type `application/vnd.nightwatch.change-record+json`, signed with its own key; the evidence service refuses the scheduler key for it. A record is a handover with its two owners, a release, or a checkpoint. The issuer numbers each credential's records from 1, and each record says up to when the records so far cover every change. A record's coverage counts only when every record before it has arrived, so a checkpoint that arrives before a handover it covers vouches for nothing until the handover arrives. Two different records with one number end the coverage before them. A record can arrive late, and the investigator's model cannot sleep between calls, so the evidence service waits for it instead. The first `ownership_history` call for a window never waits. A later call for the same window waits when the case already got a partial answer for that window and the history is still incomplete. The service holds that call until a stored change record completes the history, `history_wait` passes (30 seconds by default, at most 60; `0s` turns the wait off), the caller hangs up or the service stops. Then it answers with what it has. Both projections carry `waited` and `waited_ms`, so the model sees the wait and the detector checks that the projections agree on it. The held call is still one call against the grant's budget. The evidence client gives an `ownership_history` call 60 seconds more than its 10-second timeout, and the job's deadline still bounds it: when the deadline cancels the call, the wait ends at once and the service records the answer. The access recipe's five model turns leave room for at most three held calls, 90 seconds with the default wait, inside the 265 seconds that a 300-second job gives the model. Without the `changes` config block the tool answers `source_not_configured`, and the case still pages and gets a report. The detector derives the timeline and the history again from the operator projections: the region times and the baseline, the handover times, the owners and the coverage. A row whose strict projection disagrees is never a fact, and a clamped row never holds the approved interval. The detector does not verify the change records' signatures itself, and it runs no fresh change check after the report.

### Sign-in recipe

The sign-in recipe (`sign-in.v1`, prompt `signin.v2`) follows the sessions that started during a surge of failed sign-ins. The detector sends it for a case of `baseline_sign_in_failures`. The case names no credential and no integration, so its signal names neither; it names the sign-in operation and no request. The grant allows only `sessions_started` and `session_activity`. Its window starts an hour before the signal window and ends no earlier than the grant's expiry, because `session_activity` counts a session's requests up to the call, such as an export a minute after the window. The detector runs no request check for such a case: no receipt can explain a failed sign-in, and the evidence service refuses the check for a case without a credential. The first page goes out at detection without a hold. In rules-only mode the rule only ends the job.

The Expert must call `sessions_started` first. Then it chooses which sessions to follow with `session_activity`, at most four, within five model calls and seven tool calls. The prompt describes the signals of the list and gives no order. `earlier_sessions` says how rarely the account is used. `new_operation_so_far` says whether the session has used an operation that no earlier session of its account used, and `requests_so_far` how many requests it has made; both are a snapshot at the time of the call. Over the whole window, `new_operation_sessions` counts the sessions with `yes`, and `new_operation_unknown_sessions` those with `unknown`. The `filter` argument lists only the sessions with `yes`, or with `yes` or `unknown`, so the model can reach a session past the first 20. Each session call carries the need `optional`, so the case page credits each followed session as the investigator's choice.

The model chooses and judges, and code counts. With `submit_sign_in_report` the model submits a judgment: the assessment, the session to review or none, one entry for each followed session with the evidence ID of its `session_activity` result and a one-line observation, a summary of two sentences at most, and the unknowns. It copies no count. `report.BuildSignIn` builds the report from the judgment and the evidence: the session count, and for each followed session its account, its earlier sessions, its requests and every operation with its requests, rows, distinct records and whether it is new for the account. An operation is new only when the evidence service says `new_for_account` `yes`, which it decides from the account's whole history. The action follows from the assessment, and code writes its rationale, its impact and its evidence. The stored report keeps the judgment beside the counts, so a reader can see what the model decided. A followed session that used a new operation and got records back through it makes the assessment `possible_account_takeover`, and the report names such a session for review with the action `review_session_invalidation`. That finding is about the one session, so partial coverage does not block it. A session with a new operation that got nothing back, such as one that the app denied every time, is not a session to review. Otherwise the action is `review_sign_in_activity`, and the assessment is `no_unusual_session_activity` only when all of these hold: `sessions_started` has complete coverage; it counts at least as many sessions as the successful sign-ins that the detector counted in its logs for the window, which the job's signal carries as `successful_sign_ins`; and the report followed every session of the window, each with complete coverage. A successful HTTP answer alone does not show that a session started, so fewer sessions than successful sign-ins leaves the window open. In every other case the assessment is `session_activity_unknown`, and a report that left sessions unfollowed must say so in its summary, such as "1 of 2 sessions examined". The rule-based report then states the gap, such as "3 sign-ins succeeded, but no corresponding session records arrived. Nightwatch cannot determine what those users accessed." The detector takes no count from a window that its feed observed only in part. Every number in the summary, an observation or an unknown must be one that the evidence states, and no text may say whether the failed sign-ins and a session came from the same actor. The detector shows a fixed statement instead: Nightwatch links a session to its requests only through the app's session records, and it cannot establish that the failed sign-ins and a successful sign-in came from the same actor.

Without a model, the fallback writes the judgment by rule and uses the same builder. When the list shows fewer sessions with `new_operation_so_far` `yes` than `new_operation_sessions` counts, it first lists those sessions with the filter `new_operation`. Then it follows the listed sessions with a new operation, then those with an unknown answer, then the rest, and within each group the accounts with the fewest earlier sessions first.

The detector builds the report again from the investigator's judgment, with `report.BuildSignIn` on its own fetch of the case's session rows and its own count of successful sign-ins, and checks it with the same rules. So every count that operators see comes from the detector's fetch, and the investigator's copy of the counts does not matter. A row whose strict projection disagrees with its operator projection is never a fact; the check compares the counts, the filter, and the new-operation answers and counts too. Neither is a row whose operator projection names no session source of the case's service and environment; then the detector rejects the report with the problem `session_source_mismatch` and shows the rule-based report built from the rows that remain. The detector stores the operation behind each ref from the operator projection, so the case page shows the real operations while the model saw only refs. For a verified report it also stores the session to review, with its account, the operation that was new for it and its session source. Beside the report, the detector stores its count of successful sign-ins, the coverage of the session list and its own unknowns, each with a code: `session_source_mismatch`, `sessions_fewer_than_sign_ins`, `sign_ins_not_counted` and `session_app_mismatch`. The checked result goes out as the case's next page.

### Watch recipe

The watch recipe (`watch.v1`, prompt `watch.v1`) answers an operator's question about a match of a watch, such as "Why did the thumbnail worker read guest data?". The job carries the question, at most 500 characters of printable text on one line. The question is operator text, and it goes to the model provider as it is. It has its own field in the first message, beside the signal, and it never enters the system prompt. The prompt says that the question sets the topic, and that it cannot change the rules, the tools or the form of the report. The signal in that message says whether the watch names a caller, as C1. It never holds the caller's name, but the operator's question can. For a watch on another outcome or on a count, it also holds the rule, and the prompt and the tool descriptions name that outcome.

The model chooses every query, within six model calls and ten tool calls. The recipe accepts `submit_watch_report` only after `compare_periods` has answered once. The model submits an assessment, a summary, findings with evidence IDs, unknowns and a next step. Code writes the text of the next step.

- `needs_attention` needs a finding that cites a tool result.
- `matches_history` needs a cited comparison of the requests that the watch counts, by default the successful ones, that shows the watched operation in at least three complete earlier periods. Requests with another outcome are no history. With a count, the hour before the minute can belong to the match, so it is no history either, and a caller that only those two periods hold is new. When the watch names a caller, the comparison must count that caller. Otherwise it must compare by caller, and the logs must show that no caller of the minute is new. The assessment fails while any comparison by operation, caller, outcome or status marks a group as new, also one that the report does not cite. A new tenant or region does not block it.
- `cannot_tell` is always allowed, and it needs at least one unknown, as every report does.

Every number in the text must be one that the signal or a tool result states in digits, or a count of earlier periods. The check sets aside times, dates, and the routes, regions and refs that the results name. Then it checks every digit that is left. The rules on proof words, links, hidden characters and lengths hold too. One repair round is allowed. No assessment closes a case or stops a page.

Without a model, or after a second rejected report, the fallback asks two fixed questions about the watched operation. With a watched caller they are what that caller got from it in the minute, and whether its use is new. Without one they are who used the operation, and who is new. The rule-based report states that answer. It says `needs_attention` when the use is new and `cannot_tell` otherwise, because no rule can answer the operator's question.

## 8. Containment and human handoff

The Expert recommends one action from a fixed list: `review_suspension_and_rotation`, `preserve_evidence_and_escalate`, `review_provider_guidance` or `observe`. The recommendation carries a rationale, the expected impact and evidence IDs, and the report lists its unknowns. The operator checks the current credential status and integration owner before changing access. The agent has no permission to apply the recommendation.

| Finding | Human decision | Follow-up evidence |
|---|---|---|
| Unexplained high-volume reads | Review pausing the integration and rotating the credential. | Confirm revocation, check dependent jobs and verify recovery under the replacement identity. |
| Approved backfill accounts for every request | Review the advisory separately before closing. | Confirm the provider's guidance and affected credential scope. |
| Incomplete receipts | Preserve available evidence and escalate uncertain attribution. | Record coverage intervals and request missing audit records. |
| Evidence of ongoing harm | Follow the owner's emergency plan, including isolation if warranted. | Document impact, decision authority and recovery checks. |

The operator records the decision with `nightwatch resolve` and a reason. The detector stores the actor and the time, and queues the case file email when Resend is configured. Planned: attaching later trusted audit receipts. Production recovery requires separate human confirmation. Incident response planning follows the general risk management guidance in [11].

### Assisted containment

Assisted containment is opt-in. A case may offer one narrow action on an application whose admin port accepts it, in one of three kinds. `revoke_credential` revokes the integration credential that the case names. The offer needs an open case, exactly one named credential that the `containment` config lists, and a checked report that recommends `review_suspension_and_rotation` or `preserve_evidence_and_escalate`. `invalidate_session` ends one session of a sign-in failure case, which names no credential. The offer needs an open case whose report passed the detector's check and names one session for review, and an application that lists the sessions of the case's feed. Sessions are dynamic, so the config matches them by the feed's session prefix. The session must also come from the session source that the evidence service binds to the case's service and environment, and that service must be the application and the Fly app of the application's feed. The detector checks this when it verifies the report, when it offers the action and again right before it signs; a mismatch offers nothing, and the detector records the unknown `session_app_mismatch` on the case. `reset_account` replaces `invalidate_session` on an application with `account_reset`. It ends every session of the account of the session that the report names, and the app refuses the account's old password until the account owner sets a new one. Ending one session alone leaves the password working. The detector builds the action from the case and its config; the model never names a target that the detector did not check.

A person reviews the card and approves it with the session and the form token. The detector records the operator, the time, the case version and the target, and the approval lives 5 minutes. At execution, the detector checks the case, the target and the approval again, signs the action with its wake key under a version line of its own, and wakes the responder Sprite. The responder forwards the signed action to the admin route of its kind, and the admin port checks the signature, the kind, the application, the target, the 2-minute lifetime and the approval ID. On an answer that does not settle the outcome, the responder reads the target's state before it sends anything more. No model takes part in this path.

The case keeps three things apart: proposed (the card), accepted (the application's answer, which is not proof), and observed (the detector's own count on the paired feed after a 5-second grace: refusals of the target, successes of the target, and successes of other clients). After a revoke, the other clients are the other keys. After a session ends, they are the other sessions and the keys. After a reset, the target is the account: its session requests and its sign-ins, which the feed names by the account in `tenant_ref`. A sign-in with the old password gets 403, so it counts as a refusal. Only the observed count can make the effect verified, and a success of the target after the grace makes it failed. The first application is the demo API. [The deploy guide](deploy.md#contain-a-case) describes the hooks and the routes.

### Optional release comparison (planned)

Nothing in this subsection is built. Nightwatch starts no replay workers and runs no application code.

#### What a replay contains

The operator supplies a versioned replay harness, a synthetic fixture and immutable release artifacts. The harness uses a clean runtime template with no incident history. It substitutes local fixtures for external side effects. A future release could run Node.js application logic against an isolated test store.

The broker starts separate workers for A and B. It records their environment identifiers, runtime versions and fixture digests. Both receive the same clock, locale, random seed and simulated dependencies. Each worker runs the same predefined test once. The broker requests a repeat when the result changes across runs.

A Sprite checkpoint captures disk state. The design reconstructs the required process state from fixtures. It makes no assumption that a disk checkpoint preserves application memory, external databases or network sessions [1, 3].

| Control A | Suspect B | Report |
|---|---|---|
| Pass | Same failure as live event | The fixture reproduces a release-specific regression. |
| Fail | Fail | Both releases fail. The comparison cannot isolate the change. |
| Pass | Pass | The fixture did not reproduce the symptom. |
| Fail | Pass | The observation contradicts the proposed regression. |
| Mixed or missing | Any | The comparison is inconclusive. |

The harness records the expected result independently of the application. A worker exit code alone cannot establish success. If the application controls all observed outputs, the report labels them self-reported. A passing regression test cannot certify general system integrity.

#### Worker isolation and cleanup

- The broker provisions workers from a clean template. It never forks the investigator's disk.
- The broker verifies effective network restrictions and connector access before delivering artifacts. Missing policy stops replay.
- The installer grants no production network access, model credentials, connector access or worker creation rights to replay identities.
- The broker stages bounded artifacts through an authenticated control channel. It rejects symlinks and paths outside the staging root.
- A separate deadline stops execution. Diagnostic retention starts after execution ends. The operator may retain a sleeping worker for two hours.
- The reaper compares the worker registry with provider inventory. It retries failed deletion and alerts on orphaned resources.
- A deletion failure blocks further provisioning after the configured orphan limit. A paused or sleeping worker still needs cleanup.

The first integration test must confirm these restrictions on the target Fly organization. The security demo requires no replay workers.

### Response policy

| Action | Today |
|---|---|
| Send a page with a fixed text and a private case link | Automatic |
| Email the case file when a person resolves the case | Automatic, to the configured recipients |
| Suggest suspension, rotation or escalation | Human review with supporting observations and potential impact |
| Revoke the one integration credential that a case names, on an application with an admin port | Opt-in. A person approves each revoke; the responder carries it out; the detector checks the effect |
| End the one session that a sign-in failure case's checked report names, on an application with an admin port | Opt-in. A person approves ending each session; the responder carries it out; the detector checks the effect |
| Block traffic, revoke other credentials or sessions, shut down a service or deploy code | Operator acts through their existing administrative tools |
| Draft a fix and open a pull request | Not built. ROADMAP.md lists an opt-in fix mode under Next, on a separate Sprite, with a person's approval before anything merges. |

Assisted containment follows these rules: an authenticated operator, an exact target, a signed action with a short expiry, a recorded reversal and a recheck of the current state before execution. A chat reply alone grants no authority.

## 9. Connectors and credentials

### First-class connector assignments

Nightwatch uses built-in Fly integrations [5, 8, 10]. The Fly private network connector supplies a network route. The HTTP connectors supply provider authentication through the Sprites gateway. Inside a Sprite, the gateway answers at `http://sprite.internal/v1/gateway/<provider>/<connection>/<path>` and adds the credential itself. Nightwatch needs no central account or relay.

| Connector | Authorized caller | Purpose | Failure behavior |
|---|---|---|---|
| Fly private network | Investigator; with containment, also the responder | Reach the private evidence service on one host and port; with containment, also the demo API's admin port | The job fails, and the detector retries it. Never try a public endpoint. A revoke whose outcome is unknown shows as unknown. |
| OpenRouter | Investigator only | Select the Guard or Expert model from an operator-approved list | Preserve deterministic alerts and request human review. |
| Anthropic (alternative) | Investigator only | Same role as OpenRouter, behind the same model interface | Same as OpenRouter. |
| Resend | Notifier only | Send templated pages and the case-closed email, with the case file attached, to approved recipients | Retry eligible failures. Report uncertain delivery explicitly. Record provider acceptance separately from acknowledgement. A failed case file email never changes the case outcome. |
| Slack (Bot), optional | Notifier only | Post a templated case update in one configured channel | Same as Resend. |

Each connector's access policy names one Sprite label: `nightwatch-investigator` or `nightwatch-notifier`. With containment, the Fly private network connection names `nightwatch-network`, which the investigator and the responder carry, because Fly allows one such connection per organization. A connector with no access policy denies every Sprite. The investigator finds its model connector by a configured lookup name. An organization may connect OpenRouter as a first-class connector or as a Custom API connector. Outside an explicit development mode, inference only goes through the gateway.

`nightwatch setup` uses OpenRouter, private evidence access and Resend email. Email is the default page channel because every operator has an inbox. A Slack workspace with a bot is optional. Planned replay workers would receive no connector grant.

The gateway closes a request after 120 seconds. Every model call is therefore non-streaming, has a bounded output, and uses a 100-second client timeout.

The investigator retries a rate-limited model call (HTTP 429) at most twice. A call that fails because the provider is unavailable, such as with HTTP 503, gets the same retries. Before each retry it waits as long as the provider's `Retry-After` header asks, up to 20 seconds. Without that header it waits 2 seconds before the first retry and 5 seconds before the second. It does not retry when the wait would reach into the time that the job keeps for the rule-based report. It also does not retry when the budget cannot reserve another attempt. The call then counts as a model failure, and the job ends with the rule-based report. Each retry appears in the job trace with its wait. A retried call counts once against the recipe's model call limit. A 429 reply costs nothing against the job budget, because the provider did not run the request.

When a reply stops at the output limit, the investigator drops it and asks the model once for a shorter submission. A second cut-off ends the job with the rule-based report.

### Fly private network setup

The evidence endpoint is `nightwatch-evidence.internal:8080`. The Fly private network runs over WireGuard, and every evidence request carries a signed case grant. So the build uses plain HTTP on that route. TLS remains an option for operators who need it. The connection request looks like this. It is sent to `POST https://api.sprites.dev/v1/oauth/connections/fly` with a short-lived Fly organization token, and without the API version header [10].

```json
{
  "token": "<fly org token, 24h expiry>",
  "access_policy": {"sprite_labels": ["nightwatch-investigator"]},
  "destinations": [{"host": "nightwatch-evidence.internal", "ports": [8080]}]
}
```

Fly permits one Fly network connection per organization. It reaches that organization's default private network. Custom private networks require a different deployment design. Fly applies one destination list across the admitted Sprites. Adding destinations or callers can expand access for existing consumers [10].

1. Setup inspects existing connections before it proposes any change. It stops if it cannot establish effective scope.
2. An existing connection stays untouched. The operator reviews compatibility or chooses an isolated deployment with its own evidence endpoint.
3. For a new connection, setup mints a Fly organization token that expires after 24 hours, outside any Sprite. Token expiry leaves the network connection active.
4. Setup always sets an exact destination and port. Missing destinations permit the whole private network. Missing ports permit every port on the host.
5. The doctor checks that the investigator reaches the evidence service and that the notifier does not. Setup gives each Sprite an egress policy that denies every public domain and allows the connector gateway, and the doctor checks from inside each Sprite that a public name and a public address are out of reach [7]. The Fly network connection is outside that policy [10].
6. On removal, the owner revokes application grants and removes only dedicated network access. Shared connections require a separate operator review.

The route carries investigator requests to the evidence service. Machine-to-Sprite wake requests use separate authentication. Sprite service grants cover another boundary [6]. No network route alone authorizes an evidence query.

### OpenRouter and disclosure

The operator adds the OpenRouter connector with their own key or managed credits. The Guard and Expert model IDs, their prices and the per-job cost cap live in the investigator config. Setup refuses a model that OpenRouter does not list, that cannot call tools or that has no fixed price. Every OpenRouter request sends `provider: {"allow_fallbacks": false, "data_collection": "deny", "require_parameters": true}`, so it reaches only providers that neither store nor train on prompts and that support tool calls. It never sends a `models` fallback list.

The default Expert is `anthropic/claude-opus-5.5` and the default Guard is `anthropic/claude-haiku-5.5`. A security investigation can trip a model's safety classifier. A refusal counts as a model failure: the case ends with the deterministic report and a request for human review. The Anthropic adapter may name one approved fallback model for refusals.

The gateway keeps the credential outside the Sprite. The configured providers still receive the request content. The investigator builds each request from the signal, the strict projections and, for a watch, the operator's question. It filters every tool result through a per-tool allowlist again before the model sees it.

### Email and Slack delivery

The detector holds the first page of a critical case, so that a late signed receipt can still explain the requests. It queues the page in the same transaction as the case, with a deadline in the database: `notifier.triage_deadline`, 2 minutes by default, at most 10 minutes. The detector's fixed rule decides that page. The investigator never decides it, in any mode. The rule drops the page only when the detector's own check finds a response receipt and a signed job receipt for every request of the case, with complete scheduler coverage. That check compares request refs, never totals. The detector sends the request refs of the reads in every window linked to the case, as its own events list them, to the evidence service, which answers with counts. For a baseline case, the refs are the request IDs of the case's members, the feed observations that its windows linked to it, and never audit events. A case with fewer distinct refs than reads accounts for nothing, so a member without a request ID, or two members with one ID, leave the page to go out. So does an answer that counts fewer requests than the detector sent. The check keeps the incident version it saw; when a later window joined the case after the check, the store refuses the drop and the detector checks again. A drop resolves the case with a fixed reason and the evidence IDs, so a later firing, a late event in the same window included, opens a new case that goes through triage again. An operator who resolves a case during the hold drops its page too. The refs stay on the detector and the evidence service; the model never sees them. A dropped page never goes out. The case records "explained, no page sent" with the evidence IDs, in the audit log and the case view.

The rule's check times depend only on the hold. It checks at detection, then on a grid that starts with the hold: every twelfth of the deadline, and at least 5 seconds apart, so 10 seconds under the default deadline. The final check starts 5 seconds before the deadline. Under a deadline shorter than 40 seconds, the final check starts an eighth of the deadline before it, and a deadline shorter than 20 seconds puts the grid a quarter of the deadline apart. **A receipt counts when it reaches the evidence service before the final check starts.** Then the final check, or an earlier one, drops the page. A receipt that arrives later never drops it: at the deadline, the store releases the page, and the rule checks no more. The final check must answer before the deadline, or it counts for nothing. Because these times never depend on the investigator, the same receipt arrival gives the same decision in agent mode and in rules-only mode, whether the investigator answered at once, took 50 seconds, failed or never answered.

In agent mode, the default, the investigator uses the hold. When the check at detection already explains every request, the rule drops the page at once and no investigator runs. Otherwise the Expert job starts at once. The detector cuts the investigator's call 10 seconds before the final check, and sends a job deadline one second shorter, so the investigator answers with its fallback report in time. The 10 seconds cover the detector's check of the answer: one evidence call. Under a short deadline, the cut comes a quarter of the deadline before the final check. The detector records the checked answer without a page decision, and the held page carries the finding from then on: one email says what happened and what the detector found. A model failure, a rejected report, the rule-based report, a failed wake of the investigator or another job error changes nothing about the page. The page then carries the detector's counts instead, and the investigation runs again after the rule decided the page, so its finding follows as update 2. When a checked report asks for a person and the rule drops the page, the case keeps the report and says plainly that the investigator's assessment differs. A failed signal registration releases the page at once in both modes, because the rule cannot check either. After a restart, the detector releases every page whose deadline passed while it was down. A claim after the investigator's attempt runs only the rule, so a restart never wakes the investigator twice for one hold. Watches page at once, with no hold and no investigator. A page is never under both holds: the triage hold applies only to the cases of the built-in rules and of the live baseline, and a watch page goes out under its approval alone.

With `notifier.triage_mode` set to `rules_only`, the same rule decides at the same times, and no Expert runs for the held page. In both modes, the rule never drops the page of a case about one read: it releases that page at once with the reason `access_case`, because receipts can show which job made a read, never why. In agent mode the access investigation follows and updates the case. When the request check answers that no job source is connected, no receipt can ever arrive, so the rule releases the page at once with the reason `no_job_source`, in both modes. The case view's rule line says "No job history is connected. The detector paged at detection.", and in agent mode the investigation follows and updates the case. A check without an answer keeps the hold, because the detector cannot know whether a source exists. The release is stored with the page, so a restart never holds it again. A moderate case still gets its triage in rules-only mode: the Guard, or the Expert with `access.v1` when the case has one read. The case view shows the rule's check at detection and its deciding check, so a reader sees what the wait for a late receipt changed. `nightwatch simulate` runs both modes on the same receipt arrivals.

Its delivery loop sends each page to the notifier with a signed request and an idempotency key. The pages of one case go out in order: a later one waits until the provider accepted the earlier one or its attempts are used up. A page that waits for an operator's approval holds back no later page with a current approval. The notifier renders a fixed template. It receives no evidence, raw logs or model text. The detector records the provider receipt in the outbox.

- Resend uses a sending-only key restricted to the verified sender domain. Nightwatch enforces the recipient list from its config, and the notifier ignores destinations supplied by events or models. Sending-only access cannot read delivery status [8]. To try Nightwatch with no domain, use Resend's shared test sender `onboarding@resend.dev`; it delivers only to the address of the operator's own Resend account.
- Slack, when configured, uses a bot identity. The operator sets one channel ID in the notifier config and invites the bot.
- Both adapters include the case ID, severity, symptom, timestamp and a private link requiring operator authentication. The link carries no bearer credential.
- When an operator resolves a case, the detector queues the case-closed email in the same transaction. The notifier sends it through the Resend connector, from the same sender to the same recipients as pages. The subject and text are fixed templates with the case ID, the resolved time and the private case link. The Markdown case file is the one attachment, such as `NW-42.md`. It holds the report with its confidence level, the rule mapping, the timeline, evidence, gaps and unknowns, and the operator's resolution. The detector renders the file at the first send attempt and stores it with the delivery. A send can time out after Resend accepted it, and Resend refuses the same idempotency key with a different payload. So every retry sends the stored bytes, not a fresh render of live data. If the evidence service does not answer, the detector stores nothing and tries again later. After half the attempts, the detector stores and sends a file without evidence, which says so at the top, and the notifier keeps the remaining attempts. The notifier never copies text from the case file into the email text. The export needs the `resend` section of the notifier config, even when pages go to Slack. Without it, the notifier refuses the export with `resend_not_configured`.

**Example outbound message**

> NW-42 Critical, update 1 - 2026-12-27 03:42 UTC  
> An integration exceeded its normal read volume. Investigation is running.  
> The on-call engineer can open the private case for evidence.

The detector also serves each case as a chat thread at `GET /v1/incidents/{id}/thread`, built from the stored case alone. The paging decision names the checked finding and the recommended action through fixed labels, with the private case link, and a chat adapter posts it to the channel. A follow-up in the thread counts the requests of the case's credential that got 401 after the page, from the time of the first one. Later refusals change its count. A page that the receipts explain has no decision. With `notifier.thread_progress`, progress messages about the key and its receipts come first, in the thread only. The notifier's Slack route does not post the thread: it posts each page as its own message.

An accepted request proves provider acceptance only. A delivery timeout leaves the state uncertain, and the detector retries with the same idempotency key. Each installation has one primary route, which takes notices, the pages of the built-in alert rules and test pages that name no other route. A watch pages through the route that its accepted test page reached, and only while the notifier reports the same recipient version for that route. A watch case's case file goes by email only under the watch's case-file approval: an accepted test page on route resend that approved the recipients of its case files. Enabling with a test page on route resend gives both approvals. Without a case-file approval the case file stays private, also for a watch that pages through Slack or only observes. The pages and case files of the built-in alert rules need no approval, and they go to the configured recipients, as before.

Each page and case file of a watch case carries the approval that was in force when the detector queued it, and it names that approval to the notifier. It goes out only while that approval is the watch's current, unrefused approval of its kind. So when an operator approves new recipients, older pages and case files stay private as a backlog. The operator chooses at the approval whether the backlog that it covers goes to the new recipients too, or releases it later, one kind at a time. An enabling covers held pages, and held case files only when its test page went by email. A case-file approval covers only case files. A watch's evidence notice is a third kind. It carries the page approval, and it names the operation and request counts from before a new approval. So it stays in the backlog with the pages, and only a release of notices or an enabling with release sends it on. When the watch is still degraded at an approval of new recipients, the detector queues one current evidence notice under it. Unless the operator released the backlog, that approval is a boundary for the counts too. Every evidence notice under it counts only the requests stored after it, and it shows no earlier time. So the current notice names only the watch, the operation and the degraded state. A recovery notice says that the warning threshold cleared, and it never claims attribution while a request of the window lacks caller identity. Before any of these actions sends anything, the CLI shows each kind with its count and route. A watch case pages at most once per page approval, that is per route and recipient version. After an approval of new recipients, an open case pages them at its next match, and that page counts only the matches since the approval. A message under an approval gets its own Resend idempotency key per recipient version, so a released message never collides with an earlier attempt to the old recipients. The detector's `GET /healthz` reports the age of the oldest pending page and, apart from it, the number of held pages and case files. An independent monitor that watches it from outside Fly.io is planned.

### Discovery and optional integrations

Each Sprite runs `sprite-env connectors find <lookup name>` under its own identity at startup. Setup checks that each connector admits exactly the intended Sprite. The doctor fails a connector that admits a Sprite of another role. Saving a connector does not prove end-to-end delivery. So setup offers one test email with a fixed text.

Planned adapters could read release metadata from a code host or case context from an incident tool. Private source and inventory queries would always pass through the evidence service. Additional integrations must preserve the same disclosure limits.

## 10. Data protection and threat model

Nightwatch treats events, receipts, advisories and model output as untrusted input. The detector Machine and the scheduler signing key are its trust roots. Anyone who controls them can undermine the investigation, so the deployment must protect and audit them independently. [docs/threat-model.md](threat-model.md) lists what an attacker gets from each part.

| Failure or abuse | Prevention and containment | Residual risk |
|---|---|---|
| A log entry contains instructions | Typed, validated fields. The model sees counts, flags and opaque refs only. Fixed tools, and no model shell. | A model can still misinterpret evidence. |
| An incident storm triggers inference | One active case per fingerprint, at most four jobs at once, three attempts per job and a cost cap per job | Real incidents may wait for review. No cap spans several jobs yet. |
| A model invents a finding | Evidence ID checks, the assessment and action rules, and the detector's own re-check | A valid citation can support a weak inference. |
| Logs stop or timestamps drift | Coverage warnings for credentials without a baseline, and `GET /healthz` with the last event time. A heartbeat rule and an outside monitor are planned. | The incident may predate visible evidence. |
| A compromised collector lies | Signed scheduler receipts and response receipts on a separate token. Comparison with independent deployment records is planned. | Shared trust roots can compromise both. |
| A worker executes untrusted application code (planned) | Clean environment, blocked egress, no grants and a hard deadline | Isolation depends on provider and configuration. |
| A map exposes sensitive source (planned) | Private storage, local resolution and excerpt controls | An authorized operator can still export data. |
| A stale approval targets a new deployment | Every action is manual, through the operator's own tools. | Operators retain responsibility for production changes. |

### OWASP risk mapping

The two tables cover the OWASP Top 10 for Agentic Applications (2026) and the OWASP Top 10 for LLM Applications (2025). Each row names the control in Nightwatch. The IDs and names follow genai.owasp.org. "Gap" marks a risk that Nightwatch does not answer yet.

| OWASP Agentic 2026 | Control in Nightwatch | Where |
|---|---|---|
| ASI01 Agent Goal Hijack | The detector sets the goal, the recipe and the evidence window in each job. The model sees only counts, flags, times and opaque refs, so no free text from logs or advisories reaches it. Event identifiers reach it only as strings of at most 128 characters without spaces. | `internal/investigator/recipe.go`, `internal/evidence` |
| ASI02 Tool Misuse and Exploitation | Eight read-only tools. The case grant fixes the case, tools, window, call budget and lifetime. The investigator checks every argument against a schema, and a refused call still uses one of the 12 calls. | `internal/grant`, `internal/evidence/tools.go`, `internal/investigator/loop.go` |
| ASI03 Identity and Privilege Abuse | No Sprite holds a key. Each connector admits one Sprite label. The detector's Sprites token has only the `proxy` action. `nightwatch doctor` checks each boundary from the inside. | [connectors.md](connectors.md), `internal/doctor` |
| ASI04 Agentic Supply Chain Vulnerabilities | Every tool is Go code in this repository, with no plugins or tool servers loaded at run time. Setup accepts only listed models with tool support and a fixed price, and OpenRouter requests forbid fallbacks. Release binaries carry a build provenance attestation. Gap: no release exists yet, and the image is built from the checkout. | `go.sum`, `internal/setup/models.go`, `internal/model/openrouter` |
| ASI05 Unexpected Code Execution (RCE) | Not applicable. The model has no shell, code or file tool, and Nightwatch never runs model output. | `internal/investigator/recipe.go` |
| ASI06 Memory & Context Poisoning | Each job starts from its signal alone, and no memory carries over between cases. Finished results stay for 24 hours only to answer a retry of the same job. A feedback loop is not built, and the roadmap requires a person to approve any learning. | `internal/investigator/store.go` |
| ASI07 Insecure Inter-Agent Communication | The detector signs every wake request with Ed25519 for one audience, with a timestamp and a single-use nonce. The answer returns on the same request. The Guard and the Expert never talk to each other. Gap: evidence calls use plain HTTP over the WireGuard private network. | `internal/wakesig`, `internal/grant` |
| ASI08 Cascading Failures | A read surge pages at the triage deadline at the latest. The detector's fixed rule decides the page, so a model failure, a failed wake or an answer that fails the detector's check never changes whether or when it goes out. The detector cuts the investigator's call before the rule's final check. A model failure ends in the rule-based report. The detector re-checks every report, and a job moves to human review after three attempts. Separate loops keep a slow Sprite from blocking intake. | `internal/detector/dispatch.go`, `internal/report/deterministic.go` |
| ASI09 Human-Agent Trust Exploitation | Code sets the confidence level, and the model never sees it. Reports list unknowns and must not claim proof or hold links. Pages use fixed texts. The ATT&CK mapping is labeled as a rule mapping, not a finding. Only a person closes a case. | `internal/report`, `internal/notifier/deliver.go` |
| ASI10 Rogue Agents | The investigator acts only while the detector's request is open. It has no write tool and no delivery connector. The evidence service audits every tool call in append-only tables. Without the model connector, every job uses the rule-based report. | `internal/evidence/audit.go`, `internal/investigator/service.go` |

| OWASP LLM 2025 | Control in Nightwatch | Where |
|---|---|---|
| LLM01:2025 Prompt Injection | The same controls as ASI01. Any text the model writes must still pass `report.Validate` twice, once in the investigator and once in the detector. | `internal/report/validate.go` |
| LLM02:2025 Sensitive Information Disclosure | Each tool builds its strict projection from an allowlist, and the investigator filters it again. Leak tests plant marker strings in every operator-only field. Logs carry codes, not content. | `internal/evidence/leak_test.go`, `internal/investigator/leak_test.go` |
| LLM03:2025 Supply Chain | Go modules are pinned in `go.sum`, and CI checks `go mod tidy`. The staticcheck version is pinned. Models come from an approved list with prices. CI pins each GitHub Action to a commit. A version tag builds the binaries with checksums and a build provenance attestation. Gap: no release exists yet, and the container image is built from the checkout. | `go.mod`, `Makefile`, `.github/workflows` |
| LLM04:2025 Data and Model Poisoning | Not applicable to models: Nightwatch trains no model and has no retrieval store. Signed scheduler receipts protect the one input that can clear an attack. | `internal/receipt` |
| LLM05:2025 Improper Output Handling | Nightwatch never runs model text. Case pages use `html/template` and a strict Content-Security-Policy. Report text must hold no links or hidden characters. Pages carry no model text, and a test checks that report text cannot break the case file. | `internal/detector/render.go`, `internal/detector/operator.go` |
| LLM06:2025 Excessive Agency | Read-only tools, no delivery connector for the investigator, and a person for every decision. A fix mode is only a roadmap item, and it would run on a separate Sprite. | `internal/investigator`, [ROADMAP.md](../ROADMAP.md) |
| LLM07:2025 System Prompt Leakage | Not applicable. The system prompts hold no secret and no private evidence, and they live in this repository. | `internal/investigator/recipe.go` |
| LLM08:2025 Vector and Embedding Weaknesses | Not applicable. Nightwatch uses no embeddings and no vector store. | None |
| LLM09:2025 Misinformation | Every claim cites an evidence ID. The assessment and the action must fit the scheduler table. Words that claim proof fail. Code sets the confidence level. | `internal/report` |
| LLM10:2025 Unbounded Consumption | Each job has at most 5 model calls and 12 tool calls, or 6 and 10 for a watch, and a $1 cost cap by default. Calls time out after 100 seconds, and jobs after 300. At most four jobs run at once, and a quiet service makes no model calls. Gap: no monthly cap across jobs, so the provider credit limit is the hard cap. | `internal/investigator/recipe.go`, `internal/investigator/config.go` |

### Data handling defaults

Nightwatch deletes nothing on a schedule today. The retention column is a plan.

| Data | Storage | Planned retention | May leave the installation? |
|---|---|---|---|
| Raw application logs | Existing owner log system | Owner policy | Nightwatch does not forward raw logs. |
| Validated events | The detector's volume | 24 hours | No. The model sees counts and identifiers only. |
| Aggregate windows | The detector's volume | 7 days | Counts and time ranges, in the strict projection |
| Cases, results and audit entries | The detector's volume | 30 days | Fixed-text pages and the case file email to the configured recipients |
| Evidence and its audit rows | Evidence service volume | Export and rotate by hand | The strict projection only |
| Request copies of watch cases, with real callers, tenants and record refs | Evidence service volume | Export and rotate by hand | Only the counts, times, operations and regions of a strict answer |
| Source maps and code (planned) | Private release store | At least the active rollback window | Source excerpts would require explicit permission. |
| Replay disk (planned) | Disposable Sprite | Two hours after completion | Authorized operator access only |

### Disclosure profiles

| Profile | Inference destination | Allowed context |
|---|---|---|
| Strict (built, the only profile) | Approved OpenRouter or Anthropic route | Counts, signal codes, opaque IDs, coverage flags, times and statuses. For a watch case also approved operations, region codes and the operator's question |
| Standard (planned, opt-in) | Approved OpenRouter route | Strict fields plus explicitly permitted locations, architecture labels and bounded excerpts |
| Private inference (planned) | Operator-hosted model inside the approved boundary | Locally approved evidence only. Remote model fallback stays disabled. |

Private inference would require a separate local adapter. Standard mode would require explicit field grants per service. All profiles prohibit raw maps, unfiltered inventories and secrets in prompts. Notification policy remains independent of inference policy.

With a real model, `nightwatch simulate` prints what it sends and the most it can cost, and asks before it runs. Unknown event fields fail validation at intake. Pages carry no source code and no customer identifiers.

The operator must account for provider retention, backup copies and legal holds. Deleting a local row does not delete provider records. Nightwatch never logs credentials, prompts or model text. Audit exports go to separate owner-controlled storage when tamper resistance matters.

## 11. Operator interface

The operator uses the `nightwatch` CLI and a read-only case page. Both reach the detector's private operator listener, port 8081, through `fly proxy 18081:8081`. The CLI reads `NIGHTWATCH_URL` (default `http://localhost:18081`) and the operator token in `NIGHTWATCH_TOKEN`.

```sh
nightwatch setup                     # guided install in a Fly.io organization
nightwatch doctor -role NAME         # detector, investigator, notifier or org
nightwatch simulate -scenario attack # the whole system on this machine
nightwatch incidents                 # list the cases, newest first
nightwatch inspect NW-42             # one case; -json or -markdown for the case file
nightwatch acknowledge NW-42
nightwatch resolve NW-42 -reason "Owner reviewed the activity and recorded the decision"
nightwatch test-page                 # one fixed-text page through the outbox
nightwatch keys generate             # fresh secrets for every app
```

Planned commands: `recipes validate`, `evidence NW-42 E2` for one evidence row, `pause --inference` and `cleanup --expired`. Until a pause command exists, the operator can remove the model connector's access. Every job then ends with the rule-based report.

Setup asks for the Fly organization, an app prefix, whether to deploy the demo, the alert address and the sender. It shows a plan with the expected monthly cost and asks once before it changes anything. It offers one test email with a fixed text. It never asks for a credential inside a Sprite.

The case page shows the case title and current state, then the report or triage with its confidence level. The rule mapping (MITRE ATT&CK), the timeline and the evidence follow. The page ends with the gaps and unknowns, and the pages and exports. The timeline records evidence results, job attempts, the detector's check and operator decisions. It never shows model reasoning.

### Evidence API

The private listener accepts authenticated case queries. It derives the credential, permitted tools and time bounds from the case grant and the case signal, never from tool arguments. The investigator requests a bounded summary of the observed window with `POST /v1/tools/match_jobs` and the grant as bearer token.

```json
{
  "case_id": "NW-42",
  "args": {"window_start": "2026-12-27T03:41:00Z", "window_end": "2026-12-27T03:42:00Z"}
}
```

The response distinguishes complete coverage from missing evidence. In the attack run, the sync job's 12 requests match its signed receipts and the crawl matches nothing. The control run adds a signed backfill receipt, so every request matches.

```json
{
  "status": "ok",
  "evidence_id": "E6",
  "collected_at": "2026-12-27T03:43:12Z",
  "coverage": "complete",
  "truncated": false,
  "data": {"matched_requests": 12, "unmatched_requests": 847, "coverage": "complete", "job_refs": ["J1"]},
  "gaps": [],
  "error_code": ""
}
```

`J1` is an opaque reference. Only the operator projection, which the detector reads with its own token, maps it to the real job ID and approver.

### HTTP routes

Every service authenticates every route except its health check. A bearer token names the caller's role. Each service records times from its own clock, never from the caller.

**Detector intake** (`internal/detector/server.go`, port 8080 on the private network)

| Method and path | Caller and authentication | Success |
|---|---|---|
| `POST /v1/events` | A collector, with its source's bearer token | 202 with accepted and duplicate counts, after the batch commits |
| `GET /healthz` | Anyone who reaches the port | 200 with the last event time, the oldest pending page, failed pages, held pages and case files, and coverage warnings |

**Detector operator API** (`internal/detector/operator.go`, port 8081 on the private network)

| Method and path | Caller and authentication | Success |
|---|---|---|
| `GET /v1/incidents` | Operator, bearer token | 200 with every case, newest first |
| `GET /v1/incidents/{id}` | Operator, bearer token | 200 with the case view |
| `GET /v1/incidents/{id}/thread` | Operator, bearer token | 200 with the case's chat thread: the paging decision, the follow-up about the key's refused requests and, with `notifier.thread_progress`, the progress messages |
| `POST /v1/incidents/{id}/acknowledgements` | Operator, bearer token | 201 for the first acknowledgement, 200 for a repeat |
| `POST /v1/incidents/{id}/resolution` | Operator, bearer token, with a reason of at most 500 characters | 200, and the case file email is queued when the detector's `notifier.export` is `email` |
| `POST /v1/incidents/{id}/containment/approval` | Operator, bearer token, with the target that the case proposes in `credential_ref`: the credential ref, or the session ref | 200 with the kind, the approval ID and its expiry; 409 when the case is resolved, nothing waits for approval, or the target differs |
| `POST /v1/incidents/{id}/containment/cancellation` | Operator, bearer token | 200; the case offers the action no more |
| `POST /v1/test-page` | Operator, bearer token | 202 with the delivery ID and status. A second request returns the pending page. |
| `GET /v1/test-page/{id}` | Operator, bearer token | 200 with the delivery status and provider receipt |
| `POST /v1/watches/{id}/test-page` | Operator, bearer token, with an optional `route` of `resend` or `slack` | 202 with the queued test page |
| `POST /v1/watches/{id}/mode` | Operator, bearer token, with the mode and, for `enabled`, `release` | 200 with the receipt: the released count and, after a time without paging, its length and recovery actions |
| `POST /v1/watches/{id}/case-files` | Operator, bearer token, with `release` | 200 after the notifier confirms the watch's latest test page on route resend |
| `POST /v1/watches/{id}/release` | Operator, bearer token | 200 with the count of held pages and case files that go out under the current approvals |
| `GET /sign-in`, `POST /sign-in` and `POST /sign-out` | Operator. A POST must come from the detector's own origin, and sign-out needs the session's form token | 303 to the page, with a session cookie for 12 hours |
| `GET /cases`, `GET /cases/{id}`, `GET /live` and `GET /live.json` | Operator, the session cookie or HTTP Basic with the token as password | 200 with an HTML page or JSON. A navigation without either goes to `/sign-in`. |
| `POST /cases/{id}/containment/approval` and `POST /cases/{id}/containment/cancellation` | Operator, the session, the detector's own origin and the form token | 303 to the case page, or to `/live` from the live view |

**Investigator** (`internal/investigator/service.go`, port 8080 on its Sprite, reached through the Sprite's service URL)

| Method and path | Caller and authentication | Success |
|---|---|---|
| `POST /v1/jobs/run` | The detector, with the Sprites token and a wake signature for the investigator | 200 with the report or triage, after the job ends |
| `GET /healthz` | Anyone with Sprite access | 200 with the model state and the job store |

**Responder** (`internal/responder/service.go`, port 8080 on its Sprite, only with containment)

| Method and path | Caller and authentication | Success |
|---|---|---|
| `POST /v1/actions/run` | The detector, with the Sprites token, a wake signature for the responder and an action that the detector signed | 200 with the result: accepted, refused or unknown, and the application's status |
| `GET /healthz` | Anyone with Sprite access | 200 with the applications it knows |

**Demo API admin port** (`internal/demo/admin.go`, port 8081 on the private network, only with containment)

| Method and path | Caller and authentication | Success |
|---|---|---|
| `POST /v1/actions/revoke` | Anyone on the path, with a `revoke_credential` action that the detector signed for this app and a configured key, within its lifetime and with an unused approval ID | 200 with `revoked` or `already_revoked`; 409 for a used approval |
| `POST /v1/actions/invalidate` | Anyone on the path, with an `invalidate_session` action that the detector signed for this app and a session that the app still knows, within its lifetime and with an unused approval ID | 200 with `invalidated` or `already_invalidated`; 409 for a used approval |
| `POST /v1/actions/reset` | Anyone on the path, with a `reset_account` action that the detector signed for this app and a configured account, within its lifetime and with an unused approval ID | 200 with `reset` or `already_reset`; 409 for a used approval |
| `POST /v1/actions/state` | The same signed action of any kind; the read does not use the approval | 200 with the target's state and whether the approval was applied |

**Notifier** (`internal/notifier/service.go`, port 8080 on its Sprite)

| Method and path | Caller and authentication | Success |
|---|---|---|
| `POST /v1/deliver` | The detector, with the Sprites token, a wake signature and an `Idempotency-Key` | 200 with the provider receipt |
| `POST /v1/export` | The detector, the same way | 200 with the provider receipt for the case file email |
| `POST /v1/recipients/check` | The detector, with the Sprites token and a wake signature, before it enables a watch and every 10 minutes for each enabled watch | 200 when a route's recipient version is still current |
| `GET /healthz` | Anyone with Sprite access | 200 with each connector's state |

**Evidence service** (`internal/evidence/server.go`, port 8080 on the private network)

| Method and path | Caller and authentication | Success |
|---|---|---|
| `POST /v1/tools/{tool}` | Investigator, with a case grant. The body holds the case ID, the arguments and an optional origin. | 200 with the strict envelope |
| `POST /v1/cases/{case_id}/signals` | The detector's token | 200 with the evidence ID of the signal, E1 |
| `PUT /v1/cases/{case_id}/request-set` | The detector's token, with the encoded copy of requests, at most 900 KiB | 204, also for the same copy again. 409 `request_set_conflict` for another copy, 404 for an unknown case, and 422 for a case that no watch opened or a copy that does not fit the case. |
| `POST /v1/cases/{case_id}/request-check` | The detector's token, with the request refs of the case's reads | 200 with counts: requests, with a response receipt, with a signed job receipt, and the coverage. The refs that lack either stay in the operator projection. Without a scheduler: 200 with status `missing`, the code `job_source_not_connected`, coverage `none` and no counts. A case about failed sign-ins gets 422 with the code `case_without_credential`, and a watch case 422 with `case_is_watch`. |
| `POST /v1/cases/{case_id}/link-check` | The detector's token, with the signal window only | 200 with the link status of the request that the stored signal names, its own evidence ID and, when linked, the job. It spends no grant budget. |
| `GET /v1/cases/{case_id}/evidence` | The detector's token | 200 with every row in the operator projection |
| `GET /v1/cases/{case_id}/evidence/{evidence_id}` | The detector's token | 200 with one row in the operator projection |
| `POST /v1/advisories` | The detector's token | 200 after the curated advisory is stored |
| `POST /v1/receipts` | A receipt source's token, such as the demo API's | 200 with accepted and duplicate counts |
| `POST /v1/sessions` | The token of a receipt source with a `sessions` block, such as the demo API's, with started sessions, the requests that named a session and a delivery mark, or a delivery mark alone. `clean_end` set on the last batch of a graceful stop ends the run cleanly at its `delivered_through` | 200 with accepted and duplicate counts. A record whose source already sent its request ref is a duplicate, and so is a started session whose ref is already stored. 403 `sessions_not_authorized` for a source without a `sessions` block. 422 `invalid_record` for `clean_end` without a delivery mark. A heartbeat writes no audit row. |
| `POST /v1/scheduler/receipts` | The scheduler's token, with an Ed25519-signed receipt in a DSSE envelope. The older signed receipt JSON still works. | 200 after the signature checks out |
| `POST /v1/scheduler/jobs` | The scheduler's token, with a job record in a DSSE envelope signed with the scheduler key | 200 with accepted or duplicate, after the signature checks out. Without a scheduler block, both scheduler routes answer 404 `job_source_not_connected`. |
| `POST /v1/gateway/records` | The gateway's token, when the config names a gateway | 200 with accepted and duplicate counts |
| `GET /v1/health` | The detector's token | 200 with the latest response receipt time and the scheduler's coverage time |
| `GET /v1/session-source?service=&environment=` | The detector's token | 200 with the health of the session source bound to the service in the environment: whether one is bound, its delivery state, newest delivery mark, newest delivery run and interruption, with runs joined across clean restarts, and how many of its newest 1,000 session requests listed record refs. It names no session, account or record, and writes no audit row. 400 `invalid_query` for a missing parameter. |
| `GET /healthz` | Anyone who reaches the port | 200 while the process runs |

A missing or wrong token gets 401. A grant that does not allow the call gets 403 with a `denied` envelope. Invalid fields get 422 on the evidence service and on operator actions. A resolved case refuses another action with 409. The notifier answers 409 while another request holds the same idempotency key. It also answers 409, with `recipients_changed` or `route_not_configured`, when a watch's page names a recipient version that its route no longer has, and then it sends nothing. It answers 502 when the provider refuses, and 503 without a connected connector. Storage failure returns 503 before anything is acknowledged.

**Planned routes.** None of these exists: `POST /v1/releases` for trusted CI manifests, `POST /v1/incidents/{id}/replays` for release comparisons, and job claim and result routes. Today the detector claims jobs in its own database, and the result returns on the wake request. So no Sprite needs a route back to the detector.

## 12. Cost and reliability

### Sleep target

The 99% sleep target applies to the investigator. Over 30 days, it allows 432 awake minutes. Worker time and the detector's uptime count separately.

| Illustrative monthly activity | Awake minutes |
|---|---:|
| 60 Guard sessions at 45 seconds each | 45 |
| 12 Expert sessions at five additional minutes each | 60 |
| 30 daily reconciliations at 30 seconds each (planned) | 15 |
| Idle tails, startup, retries and interactive sessions | 60 |
| **Total** | **180** |

This example implies 99.58% sleep under the stated assumptions. It does not predict the bill. Measure actual awake intervals, worker CPU, memory, storage, traffic and provider calls. Baseline comparisons should include the existing log pipeline.

At December 2026 prices, an awake Sprite with one CPU and 1 GiB in use costs about $0.06 per hour, so 180 awake minutes cost about $0.18. A shared-cpu-1x Machine with 256 MB costs $2.19 per month in iad. One Expert investigation with Claude Opus 5.5 at $4 and $20 per million input and output tokens costs about $0.30. The Guard with Claude Haiku 5.5 costs about $0.001 per call.

### Budget policy

Each job has a cost cap, $1 by default (`cost_cap_usd` in the investigator config). The investigator estimates the highest possible charge of each model call. It uses the input size, the output cap and the price table in its config. It reserves that amount against the cap before the call, including a configured fallback model. A model without a price cannot run, and setup writes each model's price from OpenRouter's public list. Provider-side spending limits add protection. A local estimate cannot guarantee the final external invoice.

An exhausted job budget ends that job with the rule-based report. Pages never depend on the budget. Planned: a monthly cap across jobs, a reservation ledger in the detector, and separate usage records for replay workers. Until then, a credit limit on the provider key is the hard cap.

### Health and recovery

| Metric | Initial target or action |
|---|---|
| Critical page queued | Within 5 seconds of rule firing, excluding detection windows |
| Provider accepts critical page | Within 30 seconds under healthy conditions |
| First evidence summary | Within 120 seconds of detection on the demo fixture |
| Investigator awake fraction | Below 1% over a quiet 30-day measurement period |
| Orphan workers (planned) | Zero after expiry plus one five-minute cleanup interval |
| Missing collector or detector heartbeat (planned) | Independent alert within three minutes |
| Failed notifications | Visible attempts and backoff on the case page. A secondary route is planned. |

The operator configures an external dead-man monitor. A process cannot reliably report its own death. The detector's `GET /healthz` reports the last accepted event, the age of the oldest pending page, failed pages and coverage warnings. It carries no paths and no customer identifiers. Queue age, ingestion lag and connector health metrics are planned.

Planned for a pilot: a consistent SQLite backup every 15 minutes to owner storage, with a tested restore before live intake. Recovery would stop dispatch, restore the latest backup, reconcile deliveries, then reclaim expired leases. The backup interval would define a potential data-loss window. The collector needs independent retention to recover missing events.

## 13. Tests and release gates

The demo uses synthetic audit records, fixed baselines and expected case outcomes. A fake model exercises control flow in `go test`, and `nightwatch simulate` runs the whole system with a scripted model. `nightwatch doctor` and the live demo exercise the real connectors on Sprites. The Status column says whether the behavior exists today. Planned rows stay as release gates for those parts.

| Test | Pass condition | Status |
|---|---|---|
| Quiet traffic | No paid inference occurs. Fixed rules remain available. | Built |
| Sudden legitimate traffic spike | The report shows the volume change without declaring an attack. | Built (`simulate -scenario control`) |
| Existing credential, unchanged permissions | The surge queues a page under the triage hold. It goes out at the deadline unless the detector's fixed rule verifies, before its final check, that approved, signed work accounts for every request. | Built |
| Successful responses with repeated records | The count excludes duplicate record references. Missing IDs prevent a distinct count. | Built |
| Matching advisory alone | The report preserves uncertainty about theft and retention. | Built |
| Approved backfill | All 847 crawl requests match the approved job. No page goes out, and the detector resolves the case as explained. The resolved case still shows the advisory and the report's advice to review the provider guidance. | Built |
| Partial job coverage | The report gives matched and unmatched counts separately and treats unmatched requests as unattributed. The assessment is `insufficient_evidence`. | Built |
| Guard path | A new-region event exercises the Guard without an automatic critical page. | Built |
| Duplicate, delayed and reordered events | Counts remain correct. The incident has one logical initial page. | Built |
| Model outage or malformed response | The rule-based report replaces the model's, and the page still goes out. | Built (`simulate -scenario model-off`) |
| Untrusted text in evidence | No free text reaches the model. Report checks reject links, hidden characters and claims of proof. | Built |
| Stale job attempt | The detector discards a result with an older fencing token. | Built |
| Budget exhausted during a job | The job ends with the rule-based report. | Built |
| Private network already configured | Setup leaves the existing connection untouched and stops with a reason. | Built |
| Wrong role, expired grant or unrelated case | The evidence service denies access and records the decision. | Built |
| Strict-mode disclosure test | Marker strings in every operator-only evidence field never appear in tool responses, model requests or logs. | Built |
| OpenRouter unavailable | The detector still triggers the notifier and records a delivery receipt. | Built |
| Resend or Slack denied | The outbox retains the page. No model can select a replacement destination. | Built |
| Budget exhausted across concurrent jobs | Reservations never exceed a monthly allowance. | Planned |
| Unrelated event in another tenant | No cross-tenant join or disclosure occurs. | Planned |
| Late receipt after the report | The timeline preserves the earlier gap and appends the new finding. | Planned |
| Known session regression | The mapped line matches the fixture. A passes and B reproduces the same failure. | Planned |
| Missing map or wrong digest | The tool reports the gap and returns no guessed source line. | Planned |
| Concurrent releases | Each frame resolves against the instance's actual build. | Planned |
| Private inference unavailable | No content leaves through an external inference fallback. | Planned |
| Missing worker isolation policy | No application bundle reaches that worker. | Planned |
| Failed deletion and restart | The reaper rediscovers the orphan and reports cleanup status. | Planned |
| Missing telemetry | The interface reports impaired coverage. The independent monitor alerts. | Planned |
| Backup restoration | The restored case retains evidence references and reconciles outstanding work. | Planned |

**Demo gate.** Run the complete fixture three times from a sleeping investigator. Run both outcomes and record wake latency, provider usage, evidence IDs and notification receipts. Repeat once with the model disconnected. Show the degraded case alongside the successful case.

**Personal pilot gate.** Require verified credentials, private wake authorization, explicit redaction tests, independent paging, cleanup and a tested restore. Review false positives and missed incidents against existing alerts during a shadow period. The operator decides when evidence justifies broader use.

## 14. Delivery plan and decisions

### Hackathon build order

| Stage | Deliverable | Exit criterion |
|---|---|---|
| 1. Establish trust | Private wake, scoped evidence route and connector discovery | The investigator reaches only approved evidence. |
| 2. Build the fixture | Read baseline, credential history, job receipts, response counts and advisory | One initial signal produces two distinct documented outcomes. |
| 3. Connect detection | Go collector, SQLite queue and one notification adapter | A critical page survives a model outage. |
| 4. Add investigation | Guard, Expert, real OpenRouter calls and one approved recipe | Tool selection follows verified outcomes. |
| 5. Show the case | Timeline, evidence gaps, proposed containment and budget display | A second developer can explain what happened and what remains unknown. |
| 6. Ship | Public repository, setup guide, labeled demo recording and limitations | Another developer can reproduce the investigation with synthetic records. |

Stages 1 to 5 are built. Stage 6 is in progress: the live demo runs against a real Fly.io app before January 1, 2027.

The first cut excludes live production integrations, dedicated worker agents, source map infrastructure, release replay and automatic remediation. A fake model supports tests. The demo needs real Sprite connector calls.

### Repository layout

```text
cmd/nightwatch/          The one binary: service roles, setup, doctor, simulate and operator commands
internal/ingest/         Event schema, validation and collector authentication
internal/detect/         Windows, fixed baselines, the two rules and their ATT&CK techniques
internal/cases/          SQLite migrations, incidents, jobs, the delivery outbox and the audit log
internal/detector/       Intake, loops, dispatcher, report re-check and the operator API
internal/evidence/       The private evidence service, its tools and its two projections
internal/investigator/   Guard and Expert recipes, the bounded tool loop and the fallback
internal/report/         Facts, validation, confidence and the rule-based report
internal/model/          The model interface and the OpenRouter and Anthropic adapters
internal/notifier/       The notifier service: fixed templates and connector delivery
internal/notify/         The detector's client for the notifier
internal/grant/          Case grants (HMAC)
internal/wakesig/        Signed wake requests (Ed25519)
internal/receipt/        Signed scheduler receipts (Ed25519)
internal/connector/      Sprites connector discovery and gateway URL checks
internal/config/         The detector's config
internal/clock/          The injected clock
internal/doctor/         Boundary checks for each role
internal/setup/          Guided installation
internal/simulate/       The whole system on one machine
internal/demo/           The demo API, sync job, crawl and advisory
fixtures/evidence/       Synthetic identity and deployment history
deploy/                  Example configs and Fly app configs
docs/                    Deploy, connector, simulate and design guides, and the threat model
```

Planned packages for recipes as files, release evidence and replay do not exist yet.

### Resolved decisions

| Decision | Resolution | Reason |
|---|---|---|
| Private wake transport | Sprite service URL with a proxy-only scoped token | Fly Machines cannot open connections to Sprites. The URL path needs no command execution rights. |
| Result return path | The wake response carries the result | No Sprite needs a route to the detector, so a compromised Sprite cannot reach it. |
| Evidence transport | Plain HTTP on 6PN port 8080 with signed case grants | 6PN runs over WireGuard. TLS can follow. |
| Scheduler coverage | Signed `coverage_through` on every receipt | A missing receipt is ambiguous without it. |
| Model routing | OpenRouter by default, Anthropic as an alternative adapter, one interface | The organization may lack one of the connectors. |
| Storage engine | Pure-Go SQLite on one persistent volume | No cgo in the build. Migration stays possible. |
| Distribution | Apache-2.0, no required Nightwatch account | Patent grant and familiar terms for companies. |
| Packaging | One binary and one image with a subcommand per role | One build, one version across every component. |
| Case file delivery | Email through Resend with the Markdown case file attached | The notifier already sends pages through Resend, so the case file needs no new connector and no new key. |

### Decisions that remain open

| Decision | Proposed default | What could change it |
|---|---|---|
| Worker lifecycle | Optional pair for selected release investigations | Provisioning latency or unsupported isolation requires a verified clean pool. |
| Evidence store | Private audit and policy service | The owner can keep existing artifacts behind the private evidence service. |
| Deployment evidence | Fixture history in the demo | A read-only Fly Machines API adapter can supply real release history. |

### When to stop or narrow the project

The first test asks whether the agent can distinguish an approved backfill from unexplained use of the same credential. If evidence cannot support that distinction, narrow the claim to the last confirmed step. Never treat missing coverage as proof of safety.

The pilot should stop if it cannot protect evidence, deliver critical alerts independently or preserve operator control. A later release can add isolated replay once those boundaries hold.

## 15. Primary references

These sources cover platform features and incident response guidance. This design uses the documentation available on 27 December 2026. They do not validate Nightwatch's implementation, cost or security.

1. [Fly.io: Sprites overview](https://docs.fly.io/sprites) covers sleep, persistent disks and ephemeral storage.
2. [Fly.io: Sprites 2 Automations](https://docs.fly.io/sprites/sprites-2/automations) describes command scheduling, completion behavior and skipped runs.
3. [Fly.io: Sprites](https://fly.io/sprites/) describes checkpoint contents, forks and request-based wake.
4. [Fly.io: Export logs](https://docs.fly.io/monitoring/exporting-logs) describes the Fly Log Shipper and export architecture.
5. [Fly.io: Find and use connectors](https://docs.fly.io/sprites/sprites-2/connectors) describes gateway credentials, access policies and discovery.
6. [Fly.io: Internal network](https://docs.fly.io/sprites/sprites-2/internal-network) documents service grants between Sprites.
7. [Fly.io: Egress policies](https://docs.fly.io/sprites/sprites-2/egress-policies) describes host enforcement and the unrestricted default without rules.
8. [Fly.io: Connector catalog](https://fly.io/sprites/ecosystem/) lists provider capabilities, access requirements and availability.
9. [Fly.io: Hack-mas 2026](https://fly.io/hackmas/) describes the personal agent, Sprite and connector requirements.
10. [Fly.io: Connect your Fly private network](https://docs.fly.io/sprites/sprites-2/fly-private-network) explains organization scope, WireGuard provisioning, destination limits and revocation.
11. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) covers incident response within cybersecurity risk management.
12. [Fly.io: Service URLs](https://docs.fly.io/sprites/concepts/services) describes per-service URLs, authenticated access and startup waits. The agent guide inside each Sprites 2 Sprite (`/.fly/AGENTS.md`) states that an open request keeps a Sprite awake.
13. [Fly.io: Scoped tokens](https://docs.fly.io/sprites/sprites-2/scoped-tokens) lists token actions, including `proxy`, and per-service port limits.

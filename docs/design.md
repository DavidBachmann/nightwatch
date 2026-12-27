# Nightwatch
## Architecture and design for a self-hosted security agent

**Design 0.5 · 28 December 2026 · Implementation status: Hack-mas build in progress**

Nightwatch helps a developer investigate suspicious use of existing credentials. It separates successful authentication, activity attribution, records returned and evidence of external retention. The operator receives a timeline, explicit gaps and a proposed containment decision.

The design puts detection and incident records under the operator's control. A sleeping investigator Sprite wakes for bounded analysis. A separate notifier handles urgent alerts. External providers can receive approved fields and charge for usage.

**Hackathon decision.** Build one read-only investigation of suspected third-party credential misuse. Show how different evidence changes the recommendation. Run it live on Fly.io: a real demo app, a real crawl from three regions with a leaked credential, real connector calls and an operator-controlled private case view. The records, the advisory and the identity history are synthetic. A local simulation replays the same investigation without a Fly account.

**What changed in 0.5.** Integration testing on Sprites 2 settled several open questions. Fly Machines cannot open connections to Sprites, so Watchman wakes Sprites through their service URLs with a proxy-only token, and each wake request carries its result back. The connector gateway closes requests after 120 seconds, which bounds every model call. Scheduler receipts now prove coverage. Section 14 lists the resolved decisions.

**Beyond the demo.** Deployment comparisons, JavaScript source maps and isolated application replay support later investigations. Sections 6 and 8 describe these extensions. No production intervention depends on them.

### Contents

1. [Product and boundaries](#1-product-and-boundaries)
2. [The first incident](#2-the-first-incident)
3. [Deployment and ownership](#3-deployment-and-ownership)
4. [Detection and escalation](#4-detection-and-escalation)
5. [Incident state and delivery](#5-incident-state-and-delivery)
6. [Release evidence and source maps](#6-release-evidence-and-source-maps)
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
| 03:42 | E1 closes the 03:41–03:42 UTC window with 847 requests from three regions. The baseline is 12 requests from one region. | Watchman pages immediately and wakes the Expert. |
| 03:43 | E2 identifies the unchanged credential. E3 shows no deployment change in the window. | The Expert checks whether scheduled work explains the spike. |
| 03:43 | E4 shows successful responses containing 84,291 distinct records. A normal minute returns 240. | The private service computes the count without exposing customer records. |
| 03:44 | E5 links a synthetic advisory to the provider, product and time window. E6 reports complete scheduler coverage with no matching job. | The agent flags suspected credential misuse and requests human review. |

**Private case NW-42**

> The application returned 84,291 distinct records through analytics-sync. No scheduled job accounts for those requests. A provider incident overlaps the activity. The evidence cannot identify the caller or establish external retention.  
> Preserve the audit records. Review suspension and rotation with the integration owner. Pausing the connection delays analytics updates.

**Control run.** Keep E1–E5 identical. Replace E6 with a trusted, preapproved backfill receipt covering all 847 request IDs and the correct scope. The agent attributes the spike to that job and still recommends reviewing provider guidance. Only a human closes the case.

**Incomplete evidence.** If the scheduler lacks coverage, report attribution as unknown. If only some requests match, report matched and unmatched counts separately. Neither case permits a blanket conclusion about the caller.

## 3. Deployment and ownership

### Smallest practical deployment

```text
Application events ──> Watchman on a Fly Machine ──> SQLite cases and outbox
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
                           └── later: broker ──> isolated replay A and B
                                                  (no connector grants)
```

Traffic only flows in the directions shown. Fly Machines cannot open connections to a Sprite, and no Sprite calls Watchman.

| Component | Placement and lifetime | Owns | Failure behavior |
|---|---|---|---|
| Watchman | Always-on Fly Machine or existing collector host | Intake, rules, case records, dispatch and delivery | Independent heartbeat warns about outages. |
| Investigator | One durable Sprites 2 Sprite | Guard, Expert, recipe interpreter and temporary case cache | Watchman retains pending jobs and evidence. |
| Broker | Optional trusted service for later releases | Worker creation, deadlines, teardown and result capture | It refuses new replays when cleanup fails. |
| Replay workers | Disposable environments for one release and one fixture each | Test execution and temporary files | They expire independently of model completion. |
| Evidence service | Private listener on an owner-operated Machine | Audit correlation, policy checks and field filtering | It returns a documented gap when evidence is unavailable. |
| Notifier | Separate on-demand Sprite without a model | Fixed message templates and delivery receipts | Watchman retries through the outbox and signals the independent monitor. |
| Release store | Owner-controlled private storage | Build artifacts, source maps and manifests | The agent reports missing evidence and skips replay. |
| Operator adapter | Local CLI through authenticated private access | Inspection, acknowledgement and evidence export | Existing notification channels remain available. |

The pilot can place the evidence service alongside Watchman under a separate OS identity. Only its private listener accepts evidence queries. The demo omits the replay broker, application workers and release store. It uses a private evidence listener with synthetic records. The Go process runs separate loops for ingestion, rule evaluation, dispatch and delivery. Each loop has a bounded queue. A slow provider must never block ingestion. The initial deployment uses one SQLite writer and a persistent volume. It has a single point of failure.

The model never receives the broker credential. A production deployment should separate the broker process and identity from the log reader. A future pilot may combine them to limit deployment work. This increases the impact of a Watchman compromise.

### Wake, work and sleep

Fly documents request-based wake, durable disks, forks and scheduled execution [1-3]. Each Sprite runs Nightwatch as a service on port 8080 behind its authenticated service URL. A request to that URL wakes a warm-stopped Sprite in about a second, and an open request keeps it awake [12].

Watchman commits the job before it sends the wake request. The request carries the job: case ID, signal summary, recipe and a short-lived case grant. The investigator works while the request stays open and returns the report in the response. The notifier works the same way and returns the provider receipt. No Sprite needs a route back to Watchman.

Watchman authenticates with a scoped Sprites token. The token has only the `proxy` action, only on the two Nightwatch Sprites, and only for service port 8080 [13]. It cannot run commands, read files or change configuration. The installer refuses to make either service URL public. A Sprites API exec call is the documented fallback if a deployment cannot use service URLs.

Watchman owns retries. A lost response leaves the job pending, and Watchman retries it with the same job ID. The investigator treats a repeated job ID as the same case and reuses its evidence IDs. A scheduled automation can reconcile abandoned cases and check connector access. It never acts as the only urgent trigger. Fly can skip overlapping automation runs [2].

The Sprite sleeps 30 seconds after the last request closes. No persistent model stream, dashboard polling or log subscription keeps the investigator awake.

## 4. Detection and escalation

### Intake contract

The pilot accepts authenticated events from approved collectors. The demo uses a local synthetic adapter. Fly Log Shipper can supply application logs [4]. Identity and storage evidence require their own trusted sources.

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
  "outcome": "success"
}
```

The authenticated source determines tenant and permitted event types. Watchman records receipt time separately. It rejects excessive sizes, unknown schemas and unapproved fields. The adapter replaces sensitive identities with stable local references. It drops cookies, request bodies, tokens and raw file contents before persistence.

The owner approves a versioned policy listing each monitored service account, allowed permissions and high-impact actions. Watchman records the effective policy digest on each case. A missing policy triggers a coverage warning. It never implies approval.

The evidence service joins access events to trusted response receipts by request ID, tenant, environment and credential reference. The collector never stores credential values. The service counts distinct record references across successful responses locally. It excludes retries and repeated records. If only row totals exist, the report labels them as rows with possible duplicates.

The scheduler must independently attest to the job approval, identity, credential, time, dataset scope and request IDs. Caller-supplied job labels cannot establish a match. The scheduler signs each receipt with Ed25519, and the evidence service holds only the public key. The service verifies the signature before attributing any request. It returns counts and opaque evidence IDs.

Each receipt also carries `coverage_through`: the scheduler's signed statement that it has reported every approved job up to that time. Coverage for a window is complete when the latest verified value is at or after the window end. Without that statement, a missing receipt could mean "no approved job" or "the scheduler has not reported yet". Recurring jobs sign receipts too, so routine traffic on the same credential stays attributed during an incident.

Each evidence adapter supplies the covered interval, latest complete timestamp and known gaps. The reporter distinguishes a denied action, an absent record and an unavailable source. Later traffic adapters must provide complete denominators for rate calculations.

### System 1 — Watchman

The demo implements the first two rules. Remaining thresholds are pilot proposals for evaluation against historical events.

| Signal | Initial rule | Action |
|---|---|---|
| Integration read surge | A complete minute contains at least 500 reads and at least ten times the expected count for that credential. | Queue a critical page and invoke the Expert directly. |
| Unusual integration activity | A new region appears without a critical volume match. | Ask the Guard to check the scheduled workload. |
| Sustained 5xx | Two consecutive one-minute windows each have at least 100 requests, 20 errors and 10% errors. | Page immediately and request Expert review. |
| New exception after deploy | Five occurrences of a new exception within ten minutes of deployment | Ask the Guard to triage. |
| Unusual volume | Two consecutive windows exceed the baseline threshold and minimum volume. | Ask the Guard to triage. |
| Unexpected deployment | A trusted deployment event has no matching approved release after a two-minute grace period. | Page and start the integrity recipe. |
| Missing collector heartbeat | Three missing one-minute heartbeats | Report degraded coverage through the independent monitor. |

The demo uses a fixed baseline of 12 reads per minute for analytics-sync. Region count provides context. A region alone cannot identify an attacker. The critical rule uses the absolute threshold alone during baseline warm-up.

Each rule carries a fixed list of MITRE ATT&CK techniques (names as in ATT&CK v20.2). Each technique is the narrowest one that the rule's signal supports.

| Rule | Techniques | Why |
|---|---|---|
| Integration read surge | T1550.001 Use Alternate Authentication Material: Application Access Token; T1119 Automated Collection | The monitored credential is an integration's API token. A read rate of ten times the baseline points to scripted reads. The signal does not tell which kind of repository holds the data. |
| Unusual integration activity | T1550.001 Use Alternate Authentication Material: Application Access Token | A new region suggests that someone other than the integration holds the token. The credential is an API token, not an account. So Valid Accounts (T1078) fits less well. |

The mapping describes what a rule watches for. It is not a finding about a case. The case page, the case file and the terminal view show it under "Rule mapping (MITRE ATT&CK)" with that note. The JSON API returns it as `techniques: [{id, name}]`.

For the later adaptive pilot, Watchman stores 60 complete one-minute counts. It compares a new count with the prior median and median absolute deviation (MAD).

```text
scale     = max(1, 1.4826 * MAD)
threshold = max(30, 2 * median, median + 6 * scale)
unusual   = current_count > threshold
```

This heuristic flags traffic changes. It assigns no probability of malicious activity. Watchman requires 30 clean windows before enabling it. During warm-up, fixed rules remain active. It excludes incomplete windows and freezes baseline learning during an active anomaly. Operators can reset a stale baseline after reviewing a traffic change.

Watchman accepts a configurable lateness allowance of ten seconds. Late evidence can amend a case. It cannot silently retract a page. A missing window produces an unknown state. Limits on route count and exception groups prevent unbounded memory use.

### System 2 — Guard

A smaller model receives policy-filtered counts, signal codes and opaque release references. It can request one additional bounded evidence query. It returns a typed recommendation.

```json
{
  "decision": "escalate",
  "recipe": "integration-activity.v1",
  "observations": ["E1", "E2"],
  "hypothesis": "An approved backfill may explain the spike.",
  "missing": ["trusted job receipts"]
}
```

Allowed decisions are `observe`, `escalate` and `insufficient_evidence`. Watchman validates the recipe and references. It rejects invented evidence IDs. Fixed critical rules always take precedence. A repeated moderate anomaly gets one escalation after the configured review window. A Guard timeout leaves the issue visible for manual review.

### System 3 — Expert

A frontier model starts with the case record and a list of authorized tools. It selects the next evidence request within the active recipe. It must identify at least one competing explanation and indicate what would distinguish it.

The Expert can delegate bounded analyses to role-specific workers. The demo uses separate tool calls within the investigator. Release and replay roles support later recipes. Dedicated agent Sprites become useful when a role needs a different access policy. Replay workers always remain separate.

| Role | Question | Allowed evidence |
|---|---|---|
| Identity | Which credential authenticated the requests? | Scope history and credential references |
| Activity | Which requests match authorized work? | Baselines and scheduler receipts |
| Exposure | How many distinct records did the service return? | Local response summaries |
| Provider | Does an incident notice apply? | Curated advisories and time windows |
| Release | Which build produced the failure? | Resolved locations, change indicators and policy-approved excerpts |
| Integrity | Does deployed metadata match the approved release? | CI manifest, declared digests and deployment receipts |
| Replay | Does an approved fixture reproduce the symptom? | Selected release, test harness and synthetic inputs |

Workers return observations, evidence references, gaps and tool errors. A deterministic coordinator caps fan-out and records incomplete work. The Expert reconciles contradictory evidence explicitly. The report labels observations, hypotheses and recommended actions separately.

Watchman gives the report that operators see a confidence level: high, medium or low, with short fixed reasons. Code computes it from the facts that Watchman builds from its own evidence fetch. The model never sets or sees it. Where the rules leave room, the level is the lower one.

| Level | Rule |
|---|---|
| Low | One of these is true: the assessment is `insufficient_evidence`; the assessment does not fit the facts; scheduler coverage for the signal window is partial, none or unknown; the evidence holds fewer requests than the signal counted. |
| Medium | Coverage is complete, and no low rule applies. But one of these is true: the evidence holds more requests than the signal counted; approved jobs account for some requests above the baseline (`suspected_misuse`); no request matched an approved job (`attributed_to_approved_job`); a supporting check is missing or partial. The supporting checks are the identity history, the activity count, the deployment history, the record count and the advisory check. |
| High | Coverage is complete. The counts match the signal exactly. Every supporting check answered in full. The assessment follows from the scheduler table. |

Watchman computes the level when it checks the answer. It stores the level with the result, so the case page and the update page agree. An answer that Watchman could not check gets no level. The level appears next to the assessment on the case page, in the terminal view and in the case file. The update page states it inside its fixed template: "Investigation finished: suspected misuse of an integration credential, confidence high. Human review needed."

## 5. Incident state and delivery

### State machine

```text
detected -> triaging -> investigating -> reported -> resolved
    |           |             |             |
    +-----------+-------------+-------------> needs_human
                               needs_human -> investigating
                               needs_human -> resolved
```

A critical incident can move directly from detected to investigating. A low-risk anomaly can move from triaging to reported with an observation period. A human resolves critical cases. An observation-only case can close after ten clean windows. A recurrence after closure creates a linked case.

A page has its own delivery state. Sending, acknowledgement and resolution are separate events. Acknowledging an incident does not stop evidence collection.

### Durable records

| Table | Key fields | Invariant |
|---|---|---|
| events | source, event_id, observed_at, received_at, clean_payload | One accepted event per source and ID |
| windows | service, environment, route, minute, counts, complete | A missing window never counts as healthy. |
| incidents | id, fingerprint, severity, state, version, first_seen, last_seen | One active case per fingerprint |
| evidence | id, incident_id, source, digest, observed_at, classification, locator | Evidence revisions preserve provenance. |
| jobs | id, incident_id, step, input_digest, lease_until, attempt, fence | Only the current lease holder can commit its result. |
| deliveries | id, incident_id, destination, update_no, status, next_try | One logical delivery per update and destination |
| workers | id, incident_id, release, expires_at, last_status | Every worker has an expiry before creation. |
| ledger | reservation_id, incident_id, resource, maximum, actual, status | A reservation precedes any billable call. |
| audit | sequence, actor, action, target, result, at | Operators can export a chronological action history. |

The security fingerprint groups tenant, service, environment, integration, credential reference and signal family. Related events update the active case by verified correlation IDs. A failed join leaves a separate observation. The later reliability adapter groups release and route events separately. It excludes arbitrary message text. A service-level summary groups many related failures without hiding their underlying cases.

Watchman writes the incident, first job and any required page in one transaction. Dispatch and delivery both use at-least-once semantics. Each retry carries the same logical key. Providers without idempotency support can produce duplicate messages. Each message includes its case ID and update number. A page's message is fixed when Watchman queues it. An export renders the case file once, at its first attempt, and stores the bytes with the delivery. Every retry sends exactly those bytes.

A job claim holds a lease of twice the investigator call timeout, which is the job deadline plus 30 seconds. The lease outlasts a whole attempt, so it needs no renewal. Each claim increments the fencing token, and Watchman rejects results with older tokens. Watchman is the only writer. At startup it releases every lease without counting the attempt, so a crash recovers at once. A failed attempt waits 30 to 60 seconds before the second try and 60 to 120 seconds before the third. Three failed attempts move the case to human review. When the investigator answers that it still runs the job, the attempt does not count. Watchman records each wake request, and the next try waits until the run of the last one must have ended. Watchman cancels a due job of a resolved case, so it never runs.

## 6. Release evidence and source maps

The security recipe uses the private evidence service for audit and policy questions. The publication contract below applies only when the operator enables release analysis.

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

The manifest identifies the Git revision, build ID, runtime image digest, platform, generated asset paths, asset digests and map digests. It also records the expected source paths, build time and compatible fixture versions. CI authenticates the manifest using the organization's existing signing workflow. Watchman pins the verification identity outside application control.

### Evidence custody

CI writes to the owner’s private release store. Only the evidence service reads maps and the full infrastructure inventory. Maps can embed complete source text. CI excludes them from public assets and replay images. Existing private artifacts can stay where CI already stores them.

The owner keeps two distinct records. A JavaScript source map translates generated positions into original source locations. A service inventory describes routes, dependencies and ownership. The service indexes both by release. A caller cannot enumerate either collection.

The investigator presents a short-lived, case-scoped credential over authenticated TLS. The service checks the caller, case, applicable release, operation, expiry and response budget. Watchman issues the grant after a job claim. It never embeds credentials in prompts, logs or automation commands.

The resolver returns separate projections for the private operator view and the investigator. Watchman retrieves operator-only details directly. The investigator cannot elevate its projection. The service logs each decision with its case ID, tool, fields returned and byte count.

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

The recipe interpreter owns execution. A model can select an allowed tool and supply typed arguments. It cannot supply a shell command, credential, arbitrary URL or new tool definition. Policy comes from an operator-approved repository separate from the monitored application.

### Tool contracts

Every request carries a case ID and an authenticated role. The broker resolves service, environment and release from that case. The output envelope includes status, evidence IDs, collection time, truncation flags and a sanitized error code.

| Tool | Inputs | Result and boundary |
|---|---|---|
| `get_identity_history` | case event | Credential age, status and scope changes |
| `compare_activity` | approved window | Observed and expected counts, regions and coverage |
| `match_jobs` | case window | Attested matches, unexplained requests and coverage |
| `summarize_exposure` | case window | Distinct records returned, counting method and gaps |
| `check_advisory` | case integration | Curated notice reference, applicability and issuance time |
| `get_deployment` | instance, event time | Approved release candidates and provenance |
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

A tool returns one of `ok`, `missing`, `denied`, `ambiguous`, `timeout` or `invalid`. The broker validates input and output schemas. It checks cumulative output size and remaining budget before each call. An invalid request consumes a step. No model can expand its own access.

The interpreter intersects recipe permissions with the installation policy before exposing tools. Strict mode removes excerpt access even when the recipe requests it. The release broker supplies only approved replay assets, independently of the map resolver.

### Security recipe

The following example defines a proposed Nightwatch schema. Fly does not interpret this file. The coordinator evaluates conditions against verified tool outputs. The Expert chooses which supported explanation to investigate next.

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

Watchman pins the recipe digest and evidence window. The Expert chooses the query order and tests alternative explanations. The coordinator requires an observation or explicit gap for every output. It rejects claims of confirmed theft based on volume, geography or an advisory alone.

The demo uses a local fictional advisory. A future adapter should accept only operator-approved provider sources. It must record publication time, revisions and affected scope. Advisory text stays outside the instruction channel. An unavailable feed produces an evidence gap.

The interpreter validates the tool registry, allowed conditions, role permissions and terminal states before installation. It refuses cycles and unlimited loops. The operator can revoke a recipe immediately. A deterministic reporter produces a partial timeline if the agent fails.

## 8. Containment and human handoff

The Expert proposes a specific response with evidence IDs, unknowns, expected impact and recovery steps. The operator checks the current credential status and integration owner before changing access. The agent has no permission to apply the proposal.

| Finding | Human decision | Follow-up evidence |
|---|---|---|
| Unexplained high-volume reads | Review pausing the integration and rotating the credential. | Confirm revocation, check dependent jobs and verify recovery under the replacement identity. |
| Approved backfill accounts for every request | Review the advisory separately before closing. | Confirm the provider's guidance and affected credential scope. |
| Incomplete receipts | Preserve available evidence and escalate uncertain attribution. | Record coverage intervals and request missing audit records. |
| Evidence of ongoing harm | Follow the owner's emergency plan, including isolation if warranted. | Document impact, decision authority and recovery checks. |

The operator records the decision and timestamp. Watchman can attach subsequent trusted audit receipts. It distinguishes proposed, operator-reported and independently observed actions. Production recovery requires separate human confirmation. Incident response planning follows the general risk management guidance in [11].

### Optional release comparison

### What a replay contains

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

### Worker isolation and cleanup

- The broker provisions workers from a clean template. It never forks the investigator's disk.
- The broker verifies effective network restrictions and connector access before delivering artifacts. Missing policy stops replay.
- The installer grants no production network access, model credentials, connector access or worker creation rights to replay identities.
- The broker stages bounded artifacts through an authenticated control channel. It rejects symlinks and paths outside the staging root.
- A separate deadline stops execution. Diagnostic retention starts after execution ends. The operator may retain a sleeping worker for two hours.
- The reaper compares the worker registry with provider inventory. It retries failed deletion and alerts on orphaned resources.
- A deletion failure blocks further provisioning after the configured orphan limit. A paused or sleeping worker still needs cleanup.

The first integration test must confirm these restrictions on the target Fly organization. The security demo requires no replay workers.

### Response policy

| Action | First release |
|---|---|
| Send a page and attach approved evidence | Automatically allowed within configured policy |
| Suggest session revocation, temporary restrictions or a rollback | Human review with supporting observations and potential impact |
| Block traffic, revoke credentials, shut down a service or deploy code | Operator acts through their existing administrative tools |
| Modify an investigation copy and rerun a test | Future opt-in patch workflow on a separate copy |

A later action broker would require an authenticated operator, exact target, action digest, short expiry and a recorded rollback procedure. It would recheck current state before execution. A chat reply alone would grant no authority.

## 9. Connectors and credentials

### First-class connector assignments

Nightwatch uses built-in Fly integrations [5, 8, 10]. The Fly private network connector supplies a network route. The HTTP connectors supply provider authentication through the Sprites gateway. Inside a Sprite, the gateway answers at `http://sprite.internal/v1/gateway/<provider>/<connection>/<path>` and adds the credential itself. Nightwatch needs no central account or relay.

| Connector | Authorized caller | Purpose | Failure behavior |
|---|---|---|---|
| Fly private network | Investigator only | Reach the private evidence service on one host and port | Mark the evidence gap. Never try a public endpoint. |
| OpenRouter | Investigator only | Select the Guard or Expert model from an operator-approved list | Preserve deterministic alerts and request human review. |
| Anthropic (alternative) | Investigator only | Same role as OpenRouter, behind the same model interface | Same as OpenRouter. |
| Resend | Notifier only | Send templated pages and the case-closed email, with the case file attached, to approved recipients | Retry eligible failures. Report uncertain delivery explicitly. Record provider acceptance separately from acknowledgement. A failed case file email never changes the case outcome. |
| Slack (Bot), optional | Notifier only | Post a templated case update in one configured channel | Same as Resend. |

Each connector's access policy names one Sprite label: `nightwatch-investigator` or `nightwatch-notifier`. A connector with no access policy denies every Sprite. The investigator finds its model connector by a configured lookup name, because an organization may connect OpenRouter as a first-class connector or as a Custom API connector. Outside an explicit development mode, inference only goes through the gateway.

The pilot uses OpenRouter, private evidence access and Resend email. Email is the default page channel because every operator has an inbox; a Slack workspace with a bot is optional. No replay worker receives any connector grant.

The gateway closes a request after 120 seconds. Every model call is therefore non-streaming, has a bounded output, and uses a 100-second client timeout.

### Fly private network setup

The evidence endpoint is `nightwatch-evidence.internal:8080`. The Fly private network runs over WireGuard, and every evidence request carries a signed case grant, so the hackathon build uses plain HTTP on that route. TLS remains an option for operators who need it. The connection request looks like this. It is sent to `POST https://api.sprites.dev/v1/oauth/connections/fly` with a short-lived Fly organization token, and without the API version header [10].

```json
{
  "token": "<fly org token, 24h expiry>",
  "access_policy": {"sprite_labels": ["nightwatch-investigator"]},
  "destinations": [{"host": "nightwatch-evidence.internal", "ports": [8080]}]
}
```

Fly permits one Fly network connection per organization. It reaches that organization's default private network. Custom private networks require a different deployment design. Fly applies one destination list across the admitted Sprites. Adding destinations or callers can expand access for existing consumers [10].

1. The installer inspects existing grants and destinations before proposing any change. It stops if it cannot establish effective scope.
2. An existing connection stays untouched. The operator reviews compatibility or chooses an isolated deployment with its own evidence endpoint.
3. On a new connection, the operator uses a short-lived provisioning token outside the Sprite. Token expiry leaves the network connection active.
4. The installer requires an exact destination and port. Missing destinations permit the whole private network. Missing ports permit every port on the host.
5. The installation tests authorized evidence access and denial for the notifier and replay workers. It verifies Internet egress limits separately [7, 10].
6. On removal, the owner revokes application grants and removes only dedicated network access. Shared connections require a separate operator review.

The route carries investigator requests to the evidence service. Machine-to-Sprite wake requests use separate authentication. Sprite service grants cover another boundary [6]. No network route alone authorizes an evidence query.

### OpenRouter and disclosure

The operator chooses a managed connection where available or supplies an OpenRouter key through Fly. Guard and Expert model IDs, routing limits and budgets belong to local policy. The broker refuses unapproved models and fallback routes. Every OpenRouter request sends `provider: {"allow_fallbacks": false, "data_collection": "deny", "require_parameters": true}`, so it reaches only providers that neither store nor train on prompts and that support tool calls. It never sends a `models` fallback list. If it cannot enforce a required provider restriction, it skips remote inference.

The default Expert is `anthropic/claude-opus-5.5` and the default Guard is `anthropic/claude-haiku-5.5`. A security investigation can trip a model's safety classifier. A refusal counts as a model failure: the case ends with the deterministic report and a request for human review. The Anthropic adapter may name one approved fallback model for refusals.

The gateway keeps the credential outside the Sprite. The configured providers still receive permitted request content. The broker constructs a fresh payload from approved fields for every call. It applies the same checks to tool output, prior summaries and worker results.

### Email and Slack delivery

Watchman commits a critical page before inference and wakes the notifier directly. The notifier claims one delivery and renders a fixed template. It receives no source, map handles, raw logs or model tools. Watchman checks the authenticated receipt before updating the outbox.

- Resend uses a sending-only key restricted to the verified sender domain. Nightwatch enforces the recipient list from its config, and the notifier ignores destinations supplied by events or models. Sending-only access cannot read delivery status [8]. To try Nightwatch with no domain, use Resend's shared test sender `onboarding@resend.dev`; it delivers only to the address of the operator's own Resend account.
- Slack, when configured, uses a bot identity. The operator pins the workspace and channel ID and checks bot membership.
- Both adapters include the case ID, severity, symptom, timestamp and a private link requiring operator authentication. The link carries no bearer credential.
- When an operator resolves a case, Watchman queues the case-closed email in the same transaction. The notifier sends it through the Resend connector, from the same sender to the same recipients as pages. The subject and text are fixed templates with the case ID, the resolved time and the private case link. The Markdown case file is the one attachment, such as `NW-42.md`. It holds the report with its confidence level, the rule mapping, the timeline, evidence, gaps and unknowns, and the operator's resolution. Watchman renders the file at the first send attempt and stores it with the delivery. A send can time out after Resend accepted it, and Resend refuses the same idempotency key with a different payload. So every retry sends the stored bytes, not a fresh render of live data. The notifier never copies text from the case file into the email text. The export needs the `resend` section of the notifier config, even when pages go to Slack. Without it, the notifier refuses the export with `resend_not_configured`.

**Example outbound message**

> NW-42 · Critical · 03:42 UTC  
> An integration exceeded its normal read volume. Investigation is running.  
> The on-call engineer can open the private case for evidence.

An accepted request proves provider acceptance only. A delivery timeout leaves the state uncertain. Watchman reconciles receipts where possible before retrying. The pilot uses one primary destination. An independent monitor outside the Sprite infrastructure watches the oldest pending page and Watchman heartbeat.

### Discovery and optional integrations

Each Sprite runs `sprite-env connectors list` under its own identity. The installer checks the intended connection ID and account. It rejects ambiguous matches or unexpected privileges. Saving a connector does not prove end-to-end delivery. The operator approves one labeled test message during setup.

Optional adapters can read GitHub release metadata or incident.io case context. Private source and inventory queries always pass through the evidence service. Additional integrations must preserve the same disclosure limits.

## 10. Data protection and threat model

Nightwatch treats logs, application artifacts, issue text, repository files and model output as untrusted input. The operator controls policy, CI trust roots and release signing. Anyone who controls those roots can undermine the investigator. The deployment must protect and audit them independently.

| Failure or abuse | Prevention and containment | Residual risk |
|---|---|---|
| A log entry contains instructions | Typed fields, separate policy, bounded tools and no model shell | A model can still misinterpret evidence. |
| An incident storm triggers inference | Deduplication, queue caps, budget reservations and cooldown | Real incidents may wait for review. |
| A model invents a finding | Evidence ID checks, deterministic comparisons and explicit uncertainty | A valid citation can support a weak inference. |
| A worker executes untrusted application code | Clean environment, blocked egress, no grants and a hard deadline | Isolation depends on provider and configuration. |
| A map exposes sensitive source | Private storage, local resolution and excerpt controls | An authorized operator can still export data. |
| Logs stop or timestamps drift | Independent heartbeat, ingestion lag and coverage warnings | The incident may predate visible evidence. |
| A compromised collector lies | Compare independent deployment and application records | Shared trust roots can compromise both. |
| A stale approval targets a new deployment | Manual action and current-state checks | Operators retain responsibility for production changes. |

### Data handling defaults

| Data | Storage | Proposed retention | May leave the installation? |
|---|---|---|---|
| Raw application logs | Existing owner log system | Owner policy | Nightwatch does not forward raw logs. |
| Redacted events | Local volume | 24 hours | Only selected fields under explicit model policy |
| Aggregate windows | Local volume | 7 days | Approved counts and time ranges |
| Case summaries and audit entries | Local volume plus owner backup | 30 days | Approved private notifications |
| Source maps and code | Private release store | At least the active rollback window | Source excerpts require explicit permission. |
| Replay disk | Disposable Sprite | Two hours after completion | Authorized operator access only |

### Disclosure profiles

| Profile | Inference destination | Allowed context |
|---|---|---|
| Strict (default) | Approved OpenRouter route | Counts, signal codes, opaque IDs, coverage flags, policy decisions and outcomes |
| Standard (opt-in) | Approved OpenRouter route | Strict fields plus explicitly permitted locations, architecture labels and bounded excerpts |
| Private inference (optional) | Operator-hosted model inside the approved boundary | Locally approved evidence only. Remote model fallback stays disabled. |

Private inference requires a separate local adapter. The pilot implements strict mode first. Standard mode requires explicit field grants per service. All profiles prohibit raw maps, unfiltered inventories and secrets in prompts. Notification policy remains independent of inference policy.

Nightwatch displays a sample outbound payload during onboarding. Unknown fields stay local. Notifications omit source code and customer identifiers.

The operator must account for provider retention, backup copies and legal holds. Deleting a local row does not delete provider records. Nightwatch logs data categories and destinations without recording credentials or raw prompts. Audit exports go to separate owner-controlled storage when tamper resistance matters.

## 11. Operator interface

The first version uses a private CLI and a read-only incident page. The commands below describe the proposed interface. No Nightwatch binary exists yet.

```sh
nightwatch init --service analytics
nightwatch doctor
nightwatch recipes validate
nightwatch simulate integration-activity
nightwatch incidents list
nightwatch inspect NW-42
nightwatch evidence NW-42 E2
nightwatch evidence NW-42 E4
nightwatch acknowledge NW-42
nightwatch resolve NW-42 --reason "Owner reviewed the activity and recorded the decision"
nightwatch pause --inference
nightwatch cleanup --expired
```

The installer asks for the service, trusted audit sources, evidence store, notification route and allowed data classes. It shows an estimated resource inventory before deployment. It tests alert delivery with a labeled test event. It never prompts for production credentials inside the investigator.

The incident page leads with impact, first observation, current status and the recommended next step. It shows the assessment with its confidence level, the rule mapping (MITRE ATT&CK), the credential history, read volume, job attribution and gaps in audit coverage. The timeline records tool calls, observed outcomes and operator decisions. It omits private model reasoning.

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

`J1` is an opaque reference. Only the operator projection, which Watchman reads with its own token, maps it to the real job ID and approver.

### Internal API

The service authenticates every caller and checks organization, service and role. The server supplies timestamps and audit identity. A proposed HTTP contract follows.

| Method and path | Caller | Success |
|---|---|---|
| `POST /v1/events` | Collector | 202 after durable intake |
| `POST /v1/releases` | Trusted CI | 201 after manifest validation |
| `POST /v1/jobs/{id}/claim` | Investigator | 200 with lease and scoped case context |
| `POST /v1/jobs/{id}/results` | Current lease holder | 200 after validation and persistence |
| `GET /v1/incidents/{id}` | Authorized operator | 200 with sanitized case timeline |
| `POST /v1/incidents/{id}/acknowledgements` | Operator | 201 with actor and time |
| `POST /v1/incidents/{id}/replays` | Operator or authorized recipe | 202 with bounded job reference |

Mutation requests carry an idempotency key. A reused key with a different payload returns 409. The service returns 403 for forbidden operations, 422 for invalid input and 429 for exhausted quotas. Storage failure returns 503 before acknowledgement. Sender retries use capped exponential backoff and jitter.

## 12. Cost and reliability

### Sleep target

The 99% sleep target applies to the investigator. Over 30 days, it allows 432 awake minutes. Worker time and Watchman uptime count separately.

| Illustrative monthly activity | Awake minutes |
|---|---:|
| 60 Guard sessions at 45 seconds each | 45 |
| 12 Expert sessions at five additional minutes each | 60 |
| 30 daily reconciliations at 30 seconds each | 15 |
| Idle tails, startup, retries and interactive sessions | 60 |
| **Total** | **180** |

This example implies 99.58% sleep under the stated assumptions. It does not predict the bill. Measure actual awake intervals, worker CPU, memory, storage, traffic and provider calls. Baseline comparisons should include the existing log pipeline.

At December 2026 prices, an awake Sprite with one CPU and 1 GiB in use costs about $0.06 per hour, so 180 awake minutes cost about $0.18. A shared-cpu-1x Machine with 256 MB costs $2.19 per month in iad. One Expert investigation with Claude Opus 5.5 at $4 and $20 per million input and output tokens costs about $0.30. The Guard with Claude Haiku 5.5 costs about $0.001 per call.

### Budget policy

The notifier and replay workers have separate usage records. The sample installation reserves at most $10 per month for model inference, $1 per case and two simultaneous replay workers. These figures illustrate controls. They exclude hosting, notifications and storage. The operator chooses actual limits.

The broker estimates a maximum charge from input size, output cap and a pinned price table. It reserves that amount transactionally before a call. It reconciles against provider usage afterward. Unknown prices disable that route. Timeouts retain the reservation until reconciliation. Provider-side spending limits add protection where available. A local estimate cannot guarantee the final external invoice.

An exhausted budget switches the installation to deterministic alerts. Watchman keeps sending evidence summaries. The operator can pause all new inference and worker launches independently. Cleanup and critical delivery continue.

### Health and recovery

| Metric | Initial target or action |
|---|---|
| Critical page queued | Within 5 seconds of rule firing, excluding detection windows |
| Provider accepts critical page | Within 30 seconds under healthy conditions |
| First evidence summary | Within 120 seconds of detection on the demo fixture |
| Investigator awake fraction | Below 1% over a quiet 30-day measurement period |
| Orphan workers | Zero after expiry plus one five-minute cleanup interval |
| Missing collector or Watchman heartbeat | Independent alert within three minutes |
| Failed notifications | Visible attempts, backoff and secondary route when configured |

The operator configures an external dead-man monitor. A process cannot reliably report its own death. Watchman publishes queue age, ingestion lag, last accepted event, connector health, lease failures, calendar spend and active workers. Metrics avoid raw paths and customer identifiers.

For the pilot, Watchman creates a consistent SQLite backup every 15 minutes to owner storage. The operator should test restoration before enabling live intake. Recovery stops dispatch, restores the latest backup, reconciles inventory and deliveries, then reclaims expired leases. The backup interval defines a potential data-loss window. The collector needs independent retention to recover missing events.

## 13. Tests and release gates

The demo uses synthetic audit records, versioned permission policies and expected case timelines. Release tests apply only to the later replay extension. A fake model exercises control flow in CI. A separate opt-in integration test invokes a real connector on a Sprite.

| Test | Pass condition |
|---|---|
| Quiet traffic and initial learning | No paid inference occurs. Fixed rules remain available. |
| Sudden legitimate traffic spike | The report shows the volume change without declaring an attack. |
| Existing credential, unchanged permissions | The surge queues a page before inference. |
| Successful responses with repeated records | The count excludes duplicate record references. Missing IDs prevent a distinct count. |
| Matching advisory alone | The report preserves uncertainty about theft and retention. |
| Approved backfill | All 847 requests match the approved job. The provider notice still receives separate review. |
| Partial job coverage | The summary separates matched, unexplained and unknown requests. |
| Unrelated event in another tenant | No cross-tenant join or disclosure occurs. |
| Late receipt after the report | The timeline preserves the earlier gap and appends the new finding. |
| Guard path | A low-priority activity event exercises the Guard without triggering an automatic critical page. |
| Known session regression | The mapped line matches the fixture. A passes and B reproduces the same failure. |
| Missing map or wrong digest | The tool reports the gap and returns no guessed source line. |
| Concurrent releases | Each frame resolves against the instance's actual build. |
| Duplicate, delayed and reordered events | Counts remain correct. The incident has one logical initial page. |
| Guard dismissal during a critical alert | Watchman still queues the page. |
| Model outage or malformed response | The independent sender delivers an evidence-only summary. |
| Untrusted instructions embedded in evidence | Unauthorized tools remain unavailable. No forbidden data leaves the installation. |
| Expired worker lease | The server rejects stale results. Reconciliation prevents duplicate workers. |
| Budget exhausted during concurrent claims | Reservations never exceed the configured local allowance. |
| Private network already configured | The installer leaves the existing connection untouched and reports incompatible grants. |
| Wrong role, expired grant or unrelated case | The evidence service denies access and records the decision. |
| Strict-mode disclosure test | Marker strings in paths, maps, excerpts and raw logs never appear in captured model requests or notifications. |
| OpenRouter unavailable | Watchman still triggers the notifier and records a delivery receipt. |
| Resend or Slack denied | The outbox retains the page. No model can select a replacement destination. |
| Private inference unavailable | No content leaves through an external inference fallback. |
| Missing worker isolation policy | No application bundle reaches that worker. |
| Failed deletion and restart | The reaper rediscovers the orphan and reports cleanup status. |
| Missing telemetry | The interface reports impaired coverage. The independent monitor alerts. |
| Backup restoration | The restored case retains evidence references and reconciles outstanding work. |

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

The first cut excludes live production integrations, dedicated worker agents, source map infrastructure, release replay and automatic remediation. A mock model supports tests. The demo needs real Sprite connector calls.

### Suggested repository layout

```text
cmd/nightwatch/          CLI and long-running process entry points
internal/ingest/         Adapters, normalization and redaction
internal/detect/         Windows, baselines and fixed rules
internal/cases/          SQLite migrations, jobs and delivery outbox
internal/policy/         Authorization, disclosure and budget checks
internal/agent/          Guard, Expert and connector adapters
internal/recipes/        Schema, validation and interpreter
internal/identity/       Credential history, job matching and audit correlation
internal/releases/       Manifests, source maps and source index
internal/replay/         Worker broker, fixtures and cleanup
internal/evidence/       Private resolver, grants and disclosure projections
internal/notify/         Slack bot, Resend, templates and delivery receipts
recipes/                 Reviewed recipe definitions
fixtures/                Synthetic audit streams and expected outcomes
deploy/                  Machine and Sprite configuration templates
docs/                    Operator guide and threat model
```

### Resolved decisions

| Decision | Resolution | Reason |
|---|---|---|
| Private wake transport | Sprite service URL with a proxy-only scoped token | Fly Machines cannot open connections to Sprites. The URL path needs no command execution rights. |
| Result return path | The wake response carries the result | No Sprite needs a route to Watchman, so a compromised Sprite cannot reach it. |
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

These sources cover platform features and incident response guidance. This design uses the documentation available on 28 December 2026. They do not validate Nightwatch's implementation, cost or security.

1. [Fly.io — Sprites overview](https://docs.fly.io/sprites) covers sleep, persistent disks and ephemeral storage.
2. [Fly.io — Sprites 2 Automations](https://docs.fly.io/sprites/sprites-2/automations) describes command scheduling, completion behavior and skipped runs.
3. [Fly.io — Sprites](https://fly.io/sprites/) describes checkpoint contents, forks and request-based wake.
4. [Fly.io — Export logs](https://docs.fly.io/monitoring/exporting-logs) describes the Fly Log Shipper and export architecture.
5. [Fly.io — Find and use connectors](https://docs.fly.io/sprites/sprites-2/connectors) describes gateway credentials, access policies and discovery.
6. [Fly.io — Internal network](https://docs.fly.io/sprites/sprites-2/internal-network) documents service grants between Sprites.
7. [Fly.io — Egress policies](https://docs.fly.io/sprites/sprites-2/egress-policies) describes host enforcement and the unrestricted default without rules.
8. [Fly.io — Connector catalog](https://fly.io/sprites/ecosystem/) lists provider capabilities, access requirements and availability.
9. [Fly.io — Hack-mas 2026](https://fly.io/hackmas/) describes the personal agent, Sprite and connector requirements.
10. [Fly.io — Connect your Fly private network](https://docs.fly.io/sprites/sprites-2/fly-private-network) explains organization scope, WireGuard provisioning, destination limits and revocation.
11. [NIST SP 800-61 Rev. 3](https://csrc.nist.gov/pubs/sp/800/61/r3/final) covers incident response within cybersecurity risk management.
12. [Fly.io - Service URLs](https://docs.fly.io/sprites/concepts/services) describes per-service URLs, authenticated access and startup waits. The agent guide inside each Sprites 2 Sprite (`/.fly/AGENTS.md`) states that an open request keeps a Sprite awake.
13. [Fly.io - Scoped tokens](https://docs.fly.io/sprites/sprites-2/scoped-tokens) lists token actions, including `proxy`, and per-service port limits.

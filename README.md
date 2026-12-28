# Nightwatch

**Nightwatch is an open-source security agent that investigates unusual API activity.** When an API key suddenly reads thousands of records, Nightwatch checks which requests belong to approved jobs and pages you unless signed receipts account for every one of them. A [watch](#watch-for-a-repeat) pages when a credential calls a route you name. It needs only the request logs your app already writes and an [installation](docs/deploy.md) in your Fly.io organization. To let an approved job pass without a page, Nightwatch also needs [read events from your app](docs/design.md#intake-contract) and signed receipts from your scheduler. To count how many distinct records left, your app also logs an opaque reference for each record it returns.

Host it in your own Fly.io organization or [investigate a log file offline](#find-one-unusual-request). There’s no Nightwatch account or hosted service.

## Should you suspend this API key?

An analytics integration normally makes 12 requests a minute. In one minute it makes **859 requests and reads 84,291 records**. We ran that scenario twice on Fly.io with the same key and the same synthetic data.

![Nightwatch pages on both surges. In NW-42, signed receipts cover 12 of 859 requests. In NW-43, they cover all 859.](docs/images/incident-timelines.svg)

Both runs, on December 27, triggered a page before the investigation began. To find out what happened, Nightwatch compared the API's request IDs with signed receipts from the scheduler. The scheduler confirmed it had reported every approved job for the minute.

Nightwatch now holds a critical page for up to two minutes while it checks. It drops the page only when its own check finds a signed receipt for every request in the case. Anything else pages you: unexplained requests, an unsure investigator, a model outage or the deadline. In the [simulation](docs/simulate.md), the approved backfill now pages nobody.

- **NW-42** - Only the 12 routine requests matched. Nightwatch recommended preserving the evidence and escalating the 847 unexplained requests to the integration owner.
- **NW-43** - A scheduled backfill accounted for all 847 extra requests. The team could leave the key active and review the vendor’s advisory.

You decide whether to suspend or rotate the key. Nightwatch never changes access on your behalf.

### Run it locally

From a checkout with Go 1.26.1 or later, run the [simulation](docs/simulate.md).

```sh
go run ./cmd/nightwatch simulate
```

The simulation runs both scenarios, a model outage, an investigator that cannot be woken, and a receipt that arrives late, once with the investigator and once with the fixed rule alone. Follow the page, the evidence queries and the final report in your terminal. A script plays the model and a local receiver collects the emails. No Fly account or API keys required.

Browse sample case files for [suspected misuse](internal/watchman/testdata/case_attack.md) and [an approved job](internal/watchman/testdata/case_control.md).

## Find one unusual request

Request volume can stay flat while access changes. In this [sample log](fixtures/guest-api.jsonl), a hotel’s API handles the same three requests every night. On the eighth night, the thumbnail worker’s key makes a successful request for the guest list.

![Requests in time order. The first two callers stay the same. At 03:41:15 on December 28, the thumbnail worker’s key replaces the booking app’s key on GET /v1/guests.](docs/images/guest-api.svg)

Run the comparison without telling Nightwatch which route or credential to check.

```sh
go run ./cmd/nightwatch investigate fixtures/guest-api.jsonl \
  -date 2026-12-28 -from 03:30 -to 04:00 \
  -ids yes -trust credential_ref -yes
```

> 1 successful request for GET /v1/guests comes from credential thumbnail-worker, which is new to this operation.

Press Enter to keep the finding. Type `s` to save the private request list, or `w` to preview a watch. The list contains one request ID, `req-28-15`. Check it against the worker’s job history. These logs alone can’t tell you who used the key or which records the response contained.

### Bring your own logs

```sh
go run ./cmd/nightwatch investigate ./api.jsonl
```

The command runs offline without a model. It reads structured application logs, Fly log streams, `fly logs --json` output and Loki exports. Nightwatch proposes a field mapping and compares your chosen time window with the same hours on seven earlier days. It marks gaps in the history.

Start with a timestamp, method, route and status for each completed request. To identify callers, log a credential identifier your server sets after authentication. Keep the key itself out of your logs. Confirm that request IDs are unique across workers and restarts before relying on an exact list. The [investigation guide](docs/investigate.md) explains the sample flags and how to handle partial logs.

## Watch for a repeat

Say you want a page the next time the thumbnail worker successfully calls `GET /v1/guests` in production. One matching request is enough. This watch works without a model.

1. **Save the watch.** In a case from your own logs, press `w` and confirm. Nightwatch saves the rule and field mapping together.
2. **Connect your app.** [Deploy Nightwatch](#deploy-on-flyio) and [pair the live log stream](docs/deploy.md#pair-a-live-feed) using that mapping. Check `nightwatch coverage` for a verified request and any gaps.
3. **Observe matches.** [Add the watch](docs/deploy.md#watch-for-this-again) for your app and environment. The first match opens a case without paging anyone.
4. **Enable alerts.** For watch `W-1`, run `nightwatch watch test W-1`. After delivery succeeds, run `nightwatch watch enable W-1`. If recipients change, pages wait until you test and enable again.

Nightwatch pages once per case. Later matches update the case. After you approve new recipients, an open case pages them once, about the matches since then. Use `nightwatch watch pause W-1` to stop matching.

## How Nightwatch checks a surge

A live watch needs request logs. The investigation in the first example also needs [read events from your app](docs/design.md#intake-contract), opaque identifiers for the records returned and signed job receipts from your scheduler.

Watchman counts successful read requests per credential each minute. A surge requires at least 500 reads and at least ten times the configured baseline. Without a baseline, only the 500-read threshold applies.

<details>
<summary>Follow a critical case from the first alert to the checked report</summary>

```mermaid
sequenceDiagram
    participant W as Watchman
    participant N as Notifier
    participant I as Investigator
    participant E as Evidence service
    W->>N: Page the on-call person
    N-->>W: First delivery attempt recorded
    W->>I: Investigate this case
    I->>E: Which requests match approved jobs?
    E-->>I: Match counts and coverage
    I->>E: How many records did the API return?
    E-->>I: Distinct record count
    I-->>W: Assessment with evidence IDs
    W->>E: Fetch the cited evidence
    E-->>W: Independent copy of the facts
    W->>W: Verify claims and set confidence
    W->>N: Send the checked report
```

The investigator and notifier run on separate Fly Sprites. The investigator uses a model to query evidence and draft a report. Watchman checks the report against evidence it retrieves independently. Each investigation has a deadline, a spending cap and a limit of five model calls and twelve tool calls. If the model fails, a rule-based report takes over.

</details>

## Deploy on Fly.io

You’ll need a Fly.io organization, the Fly CLI, a Sprites organization token, Resend for email and OpenRouter for the model. Review the [prerequisites](docs/deploy.md#before-you-start) and [cost estimate](docs/deploy.md#cost).

```sh
go install ./cmd/nightwatch
nightwatch setup
```

Setup shows a plan and its monthly cost before creating resources, runs `nightwatch doctor` and asks before sending a test email. We aim for less than $3 a month to watch one small application. Today's layout costs about $4.86 before model calls, and the [roadmap](ROADMAP.md) says how we close the gap. To try Nightwatch on a public demo API with synthetic data, run `nightwatch setup -demo`. The demo adds two always-on Machines.

**Data and permissions.** Watchman and the evidence service run in your Fly organization. The read-only log token covers the organization, even though Watchman subscribes only to the paired app. The model sees counts, coverage flags and opaque references. The delivery provider handles alerts and emailed case files. [Sprites connectors](docs/connectors.md) keep provider keys out of the Sprites.

## What’s next

Watchman compares each paired app with its own history after every window. A new operation or a volume surge is critical and enters the same held page and investigation as a built-in rule. A jump in distinct records or a new caller is moderate: it pages after a triage, unless Watchman's check of that triage finds approved work. A watch for one credential also warns you when 10 of its last 20 successful requests lack caller identity (the default counts), so a quiet night does not hide a blind watch. Before that, `nightwatch coverage` shows a gap from the first request without caller identity, and the gap sends no email. For [Fly.io Hack-mas](https://fly.io/hackmas/), we're testing whether a real model chooses a better next check than a fixed rule, with the expected results fixed before the runs.

The [roadmap](ROADMAP.md) also covers access after file uploads, the scraping check and sensitive data in logs.

Read more in the [architecture](docs/design.md), the [threat model](docs/threat-model.md), the [security policy](SECURITY.md) and the [contributing guide](CONTRIBUTING.md). Nightwatch is licensed under [Apache 2.0](LICENSE).

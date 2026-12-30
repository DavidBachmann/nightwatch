# Nightwatch

**Nightwatch is an open-source, self-hosted security agent that investigates unusual activity in your application.**

Connect your existing logs. Nightwatch learns how your application is used, investigates suspicious changes and alerts you with the evidence it found. It also tells you when your logs can no longer support an investigation.

An AI investigator runs on a Fly Sprite. It chooses its own next check from what it finds, and Watchman checks every number in its report before anyone sees it. A fixed rule decides when to page you, so a slow or failed model never delays an alert. Connect more evidence to investigate further: [signed job receipts](docs/receipts.md) let an independent scheduler verify approved work.

Host it in your own Fly.io organization or [investigate a log file offline](#find-one-unusual-request). There's no Nightwatch account or hosted service.

## Should you suspend this API key?

A vendor's analytics integration reads your API with a key you issued. It usually makes 12 reads a minute, each returning 20 records. In one minute the same key makes 512 successful reads on the same route. You can't see the vendor's jobs. Is it a backfill?

Nightwatch pages you at detection. No job history is connected, so approval is unknown, and the alert says so. An AI investigator wakes on a Fly Sprite and works the case at the same time. Its first check shows the surge. The job check answers that no job history is connected. So the investigator chooses a follow-up: did the usual reads stop, or did a second pattern appear beside them?

It compares how many records each response returned, second by second, with the minute before. The 12 usual 20-record reads went on through the minute. Beside them, 500 single-record reads arrived within ten seconds, and 2 of the usual reads fell inside that burst. Watchman checks every number in the report against the stored evidence. A report that subtracts 12 from 512 to claim 500 unauthorized reads fails that check: the logs show what happened, not who approved it.

The vendor may have started a second job. Someone else may be using the same key. You decide whether to suspend it. With [containment](docs/deploy.md#contain-a-case) turned on, the case offers to revoke the key. You approve it, a responder on a third Fly Sprite carries it out, and Watchman checks the logs until the key gets refused. Nightwatch never changes access without your approval.

### Run it locally

From a checkout with Go 1.26.1 or later, replay that case with the [simulation](docs/simulate.md).

```sh
go run ./cmd/nightwatch simulate -scenario vendor-no-receipts -activity-prompt expert.v7
```

It runs the real services on your laptop. A script plays the model and a local receiver collects the emails. No Fly account or API keys required. Run `go run ./cmd/nightwatch simulate` for every scenario, including a model outage, an investigator that cannot be woken and the [signed receipt](docs/receipts.md) cases.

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

A live watch needs request logs. The investigation in the first example also needs [read events from your app](docs/design.md#intake-contract) with the number of records each response returned.

Watchman counts successful read requests per credential each minute. A surge requires at least 500 reads and at least ten times the configured baseline. Without a baseline, only the 500-read threshold applies.

When no job scheduler is connected, Watchman pages a critical surge at detection. It wakes the investigator at the same time, and the checked report follows as an update. When a scheduler signs receipts for approved jobs, Watchman holds the page for up to two minutes, in case a late receipt explains every request. The [receipts guide](docs/receipts.md) describes that rule. In both cases the investigator's answer never changes whether or when the page goes out.

<details>
<summary>Follow a critical case from the first alert to the checked report</summary>

```mermaid
sequenceDiagram
    participant W as Watchman
    participant N as Notifier
    participant I as Investigator
    participant E as Evidence service
    W->>E: Do approved jobs account for these requests?
    E-->>W: No job history is connected
    W->>N: Page the on-call person: approval unknown
    W->>I: Investigate this case
    I->>E: How does this minute compare with usual activity?
    E-->>I: 512 reads, usually 12
    I->>E: Which requests match approved jobs?
    E-->>I: No job history is connected
    I->>E: Did the usual responses go on beside new ones?
    E-->>I: Counts per response size, second by second
    I-->>W: Report with evidence IDs
    W->>E: Fetch the cited evidence
    E-->>W: Independent copy of the facts
    W->>W: Check every number and claim
    W->>N: Update the case with the checked findings
```

The investigator and notifier run on separate Fly Sprites, and each reaches its providers only through [Sprites connectors](docs/connectors.md). The investigator uses a model to query evidence and draft a report. Each investigation has a deadline, a spending cap and a limit of five model calls and twelve tool calls. Watchman checks the report against evidence it retrieves independently, and it rejects any number the evidence does not hold. If the model fails, a rule-based report takes over.

</details>

## Deploy on Fly.io

You’ll need a Fly.io organization, the Fly CLI, a Sprites organization token, Resend for email and OpenRouter for the model. Review the [prerequisites](docs/deploy.md#before-you-start) and [cost estimate](docs/deploy.md#cost).

```sh
go install ./cmd/nightwatch
nightwatch setup
```

Setup shows a plan and its monthly cost before creating resources, runs `nightwatch doctor` and asks before sending a test email. We aim for less than $3 a month to watch one small application. Today's layout costs about $4.86 before model calls, and the [roadmap](ROADMAP.md) says how we close the gap. To try Nightwatch on a private demo API with synthetic data, run `nightwatch setup -demo`. The demo adds two always-on Machines. Without the demo, setup deploys no job scheduler; with it, `-job-receipts=false` leaves the scheduler out.

**Data and permissions.** Watchman and the evidence service run in your Fly organization. The read-only log token covers the organization, even though Watchman subscribes only to the paired app. The model sees counts, coverage flags and opaque references. The delivery provider handles alerts and emailed case files. [Sprites connectors](docs/connectors.md) keep provider keys out of the Sprites.

## What’s next

Watchman compares each paired app with its own history after every window. A new operation or a volume surge is critical and enters the same held page and investigation as a built-in rule. A jump in distinct records or a new caller is moderate: it pages after a triage, unless Watchman's check of that triage finds approved work. A watch for one credential also warns you when 10 of its last 20 successful requests lack caller identity (the default counts), so a quiet night does not hide a blind watch. Before that, `nightwatch coverage` shows a gap from the first request without caller identity, and the gap sends no email. For [Fly.io Hack-mas](https://fly.io/hackmas/), we're testing whether a real model chooses a better next check than a fixed rule, with the expected results fixed before the runs.

The [Protection page](docs/deploy.md#protection) shows what each check does for your app, what it needs and where Nightwatch cannot see. Next for Hack-mas: the first live run of containment. The [roadmap](ROADMAP.md) also covers access after file uploads, the scraping check and sensitive data in logs.

Read more in the [architecture](docs/design.md), the [threat model](docs/threat-model.md), the [public replay guide](docs/public-replay.md), the [security policy](SECURITY.md) and the [contributing guide](CONTRIBUTING.md). Nightwatch is licensed under [Apache 2.0](LICENSE).

# Nightwatch

**Nightwatch is an open-source, self-hosted security agent that investigates suspicious activity in your app while you sleep.**

Its AI investigator wakes on a Fly Sprite, chooses which leads to follow and shows you what it found. You decide whether to end a session, revoke a vendor's key or keep watching.

<!-- Once public, add "Replay the investigation" and "Watch the demo" links here. -->
Follow [a sign-in investigation](#which-session-would-you-end) or [a vendor key investigation](#would-you-revoke-this-key), [try it on your own logs](#try-it-on-your-own-logs-first) or [deploy on Fly.io](#deploy-on-flyio).

## Which session would you end?

When failed sign-ins spike, Nightwatch pages you and investigates the ones that worked.

A fictional hotel booking app on Fly.io usually sees one failed sign-in a minute. In our live test, **2,845 sign-ins failed** in a minute. Sixteen succeeded.

The investigator could follow four sessions. One had already done something new for its account. The investigator chose that session and three others.

| What the investigator checked | What it found |
| --- | --- |
| Sessions 16, 6 and 10 | Each called `GET /v1/account`, as usual. |
| Session 11 | It also called `GET /v1/customers/export` and received **120 distinct records**. Nightwatch had never seen that account use this endpoint. |

The investigator flagged Session 11 for possible account takeover. The logs couldn't tell us whether the person who signed in also made the failed attempts.

An operator approved ending Session 11. The app refused its next two requests. Other sessions and keys kept working.

We generated the traffic for both examples. [How the replay was captured](docs/public-replay.md)

## Would you revoke this key?

The same booking app gave an analytics vendor a read-only API key. It usually made 12 requests a minute. Suddenly it made 512. Was the vendor running a backfill?

The investigator checked how many records each request returned, second by second. **The usual traffic continued.** Two familiar 20-record responses fell inside a burst of 500 single-record reads on the same key.

The team had no [job history](docs/receipts.md) to confirm whether the extra reads were approved. The team revoked the key. The app refused two retries. A guest could still book a room.

## What should wake you up?

Suppose your thumbnail worker reads the guest list. Once is enough. [Save a watch](docs/deploy.md#watch-for-this-again) for the next time that key successfully calls that route.

Start in observe-only mode. Nightwatch opens a case quietly. If it's worth waking up for, test the alert and enable paging. You'll get one page per case. Setup uses email by default. You can [connect Telegram](docs/connectors.md#telegram) with one command, or use [Slack](docs/connectors.md#slack-bot-optional) or [your own channel](docs/connectors.md#your-own-channel) and keep case files in email.

[Write your own scenario](docs/scenarios.md) in one JSON file, and check it offline. A watch can [count refusals or errors](docs/scenarios.md#refusals-within-a-time), such as five denied exports in ten minutes.

You can also [give the watch a question](docs/scenarios.md#the-investigation), such as "Why did the thumbnail worker read guest data?". A match then wakes the investigator, which looks for an answer in your request logs. The page doesn't wait for it.

## What can Nightwatch see?

| Connect | Nightwatch can answer |
| --- | --- |
| Sign-in logs with reliable outcomes | Did failed sign-ins spike? |
| Session starts and subsequent requests | What did a successful session do next? |
| Response counts and opaque record IDs | How many distinct records did it read? |
| A server-assigned credential ID | Has this key called this route before? |

[Protection](docs/deploy.md#sign-in-protection) shows which checks have enough evidence to work. If a credential watch starts losing too many caller IDs, [Nightwatch warns you](docs/deploy.md#check-that-a-watch-can-still-see-a-match). Keep raw keys and session tokens out of logs.

## How the agent works

The detector runs continuously on a Fly Machine. It spots unusual activity, handles paging and gives the investigator temporary, read-only access to evidence for one case. The investigator queries the evidence and recommends what to do. The detector checks the reported counts independently.

The investigator calls OpenRouter and a separate notifier sends email through Resend. [Sprites connectors](docs/connectors.md) keep both provider keys off the Sprites.

[Ending sessions or revoking a key](docs/deploy.md#contain-a-case) requires your approval and a private integration with your app. Setup wires this up for the demo API. A separate responder Sprite sends the approved instruction. The detector checks subsequent requests to see whether it worked.

Ending one session leaves the password working, so whoever signed in can sign in again. If your app supports it, Nightwatch offers a stronger action instead: end every session of the account and require a password reset. The detector then checks that the old password is refused.

## Try it on your own logs first

Before you deploy anything, run the offline investigator. It needs no account, model or network, and nothing leaves your computer. Start with the small sample log in this repository:

```sh
go run ./cmd/nightwatch investigate fixtures/guest-api.jsonl \
  -date 2026-12-28 -from 03:30 -to 04:00 -trust credential_ref -ids yes -yes
```

In a terminal, press Enter at its two questions. It finds one read of `GET /v1/guests` by `thumbnail-worker`, a key that did not call that route in the same half hour of the seven days before. Then use a log export from your app:

```sh
go run ./cmd/nightwatch investigate ./api.jsonl
```

It proposes a field mapping, compares your chosen time window with the same hours on seven earlier days and marks gaps in the history. The [investigation guide](docs/investigate.md) explains each question it asks.

## Deploy on Fly.io

You host Nightwatch in your own Fly organization. You'll need the Fly CLI, a Sprites organization token, a Resend account for email and an OpenRouter account for the model. Review the [prerequisites](docs/deploy.md#before-you-start) and [cost estimate](docs/deploy.md#cost) first. The standard setup estimates about $4.86 for 30 days before model calls. The read-only log token covers the whole organization, even when you pair one app.

From a checkout with Go 1.26.1 or later, run

```sh
go install ./cmd/nightwatch
nightwatch setup
```

Review the plan before applying it. Then [pair your app](docs/deploy.md#pair-a-live-feed) and run `nightwatch coverage` to verify that requests are arriving. To try Nightwatch on a private demo API with synthetic data first, run `nightwatch setup -demo`.

### Run it locally

<details>
<summary>Try the vendor case on your laptop</summary>

```sh
go run ./cmd/nightwatch simulate -scenario vendor-no-receipts
```

The [simulator](docs/simulate.md) uses a scripted model and collects email locally. Look for the two ordinary reads inside the burst.

</details>

Read more in the [architecture](docs/design.md), the [threat model](docs/threat-model.md), the [security policy](SECURITY.md), the [contributing guide](CONTRIBUTING.md) and the [roadmap](ROADMAP.md). Nightwatch is licensed under [Apache 2.0](LICENSE).

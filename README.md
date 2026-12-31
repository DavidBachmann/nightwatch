# Nightwatch

**Nightwatch is an open-source, self-hosted security agent that investigates suspicious activity in your app while you sleep.**

I launch a lot of projects, and most of them are run by very small teams. Quite a few of those teams consist entirely of me. When I go to sleep, so does the security team.

Nightwatch is the night shift I wanted for them. You tell it what's worth waking up for. When that happens, it pages you, and an AI investigator wakes up on a [Fly Sprite](https://sprites.dev) to follow the leads. By the time you've found your glasses, someone is already working the case.

**[Replay a real investigation in your browser](https://public-replay-catcq.sprites.app)**, [try it on your own logs](#try-it-on-your-own-logs) or [put it on your team](#an-example-setup).

## What happens while you're asleep?

Here's a small hotel API, eight nights in a row. Have a look at the last request.

![On the eighth night the thumbnail worker's key replaces the booking app's key on the last GET /v1/guests request.](docs/images/guest-api.svg)

Every response is a `200 OK`. The traffic is exactly what it was the night before. Your uptime check is happy, your rate alert is happy, and the thumbnail worker has just read your guest list.

Why would a thumbnail worker need a guest list? That's a question for a person, and at 03:41 there isn't one. Even if you'd thought to write that alert, you'd be the one opening a laptop in the dark to work out what it meant.

## A night shift for a team of one

```mermaid
flowchart LR
    app[Your app's logs] --> detector[Detector<br/>always on, no AI]
    detector -- "pages you" --> notifier[Notifier Sprite]
    notifier --> you[You]
    detector -- "wakes" --> investigator[Investigator Sprite<br/>asleep until needed]
    investigator -- "reports back" --> detector
```

A small detector stays awake and compares every request with your rules. It's plain code, so a quiet night makes zero model calls. The agents spend most of their time asleep. When there's work to do, they wake up in isolated environments, with only the access their job requires.

I also wanted to know when *not* to trust the silence. If a release stops logging who made each request, Nightwatch [tells you that your watch has gone blind](docs/deploy.md#check-that-a-watch-can-still-see-a-match). A quiet pager is only reassuring if somebody can still see.

[How it all fits together](docs/design.md)

## Tell it what's worth waking up for

This is a **watch**. It's one JSON file, and it says "if five customer exports are refused within ten minutes, find out what's going on".

```json
{
  "version": 1,
  "name": "Refused customer exports",
  "investigate": "Is somebody trying to export the customer list without permission?",
  "mapping_version": 1,
  "scope": {"source": "my-api", "service": "my-api", "environment": "production"},
  "rule": {
    "match": "exact_operation",
    "operation": "GET /v1/customers/export",
    "route_only": true,
    "outcome": "denied",
    "count": 5,
    "within": "10m",
    "mode": "observe_only"
  }
}
```

My favourite line is `investigate`. It's the question you'd ask a colleague, in the words you'd use, and it's what the investigator sets out to answer.

I ran this one live on Fly.io with test traffic. The page was on its way about a second after the fifth refusal, and the answer followed about a minute later. The page never waits for the AI.

New watches start out quiet. They open cases without waking anyone until you've sent yourself a test page and decided that it's worth it.

**Some things you shouldn't have to think of in advance.** Nightwatch also learns what's usual for your app, from the same time of day on up to seven earlier days, and opens a case when:

- a key or a route is suddenly ten times busier than usual, with at least 500 requests in ten minutes (you can [lower that](docs/deploy.md#compare-a-feed-with-its-own-history) for a small app)
- failed sign-ins surge
- someone new calls a familiar route, like our thumbnail worker
- an operation appears that nobody has used before
- a key keeps its normal pace but starts reading far more distinct records

"Usual" is worked out again for every window, so it grows along with your app. Most of these need about three days of history, and you can import that from a log export.

[Write your own watch](docs/scenarios.md) or [see how it learns](docs/deploy.md#compare-a-feed-with-its-own-history)

## Would you have made the same call?

In a live test against a fictional hotel booking app, 2,845 sign-ins failed in one minute. Usually it's one. The interesting part is that **sixteen succeeded**.

The investigator could follow four of those sessions. Which four would you pick?

<details>
<summary>See what the investigator did</summary>

It picked sessions 16, 11, 6 and 10. Three of them looked at their own account, as usual. Session 11 also called `GET /v1/customers/export` and walked away with **120 distinct records**, on an account that Nightwatch had never seen use that endpoint.

It flagged Session 11 as a possible account takeover, and it was upfront that the logs couldn't tell whether the person who signed in had also made the failed attempts. An operator approved ending the session. The app refused its next two requests, and every other session and key kept working.

The traffic was synthetic. The investigation was real, and you can [replay it](https://public-replay-catcq.sprites.app).

</details>

Letting an AI loose on production should make you a little nervous. It makes me nervous too, so:

- **It can't act on its own.** Ending a session or revoking a key takes [your approval](docs/deploy.md#contain-a-case). It also takes an integration with your app, and today only the demo app comes with one.
- **It has to show its work.** The detector runs every query again and throws out a report whose numbers don't match. It can't judge every sentence, so each finding comes with its evidence.
- **It can't wander off.** Its Sprite has no route to the public internet, only to its model and the evidence for the case.
- **It doesn't need to know names.** When it answers your question, callers are `C1` and `C2` to the model. You see who they are.
- **It has an allowance.** Every run has a [spending cap](docs/scenarios.md#what-it-costs). With a small model, a typical investigation costs less than a cent.

If the model has a bad night, you still get your page. I restarted the detector in the middle of a live investigation to see what would happen, and got exactly one page and one update.

[What the investigator can see](docs/scenarios.md#what-the-investigator-sees) and [what could go wrong](docs/threat-model.md)

## Reach me where I'll notice

The agent that emails you doesn't have your email key. The agent that thinks doesn't have your model key. [Sprites connectors](docs/connectors.md) hold on to the credentials and add them to requests on the way out, so there's no key on the Sprite to steal.

If you'd rather hear about it on Telegram, create a bot, run this and follow the link:

```sh
nightwatch channel add telegram
```

For anything else that accepts JSON, describe the message and name a connector. This is what push notifications through [ntfy](https://ntfy.sh) look like:

```json
"channels": {
  "push": {
    "type": "http",
    "connector": "ntfy",
    "path": "/",
    "body": {"topic": "my-alerts", "title": "{title}", "message": "{text}"}
  }
}
```

Every watch can have its own channel. Failing payments can go to one place and suspicious exports to another. So far I've had real alerts arrive by email and Telegram. Slack is built in, but I haven't tried it in a real workspace yet.

[Connect your own channel](docs/connectors.md#your-own-channel)

## A few watches to steal

These show only the lines you'd change.

**A worker reads something it has no business reading.** Once is enough.

```json
"name": "Thumbnail worker reads guests",
"investigate": "Why did the thumbnail worker read guest data?",
"rule": {"operation": "GET /v1/guests", "credential_ref": "key_thumbnails"}
```

**Customers are being deleted in bulk.** One is a support ticket. Twenty in ten minutes is a phone call.

```json
"name": "Bulk customer deletion",
"investigate": "Did one caller make these deletions, and has it deleted customers before?",
"rule": {"operation": "DELETE /v1/customers/:id", "route_only": true, "count": 20, "within": "10m"}
```

**A key you retired is back.** Even a refused attempt is worth knowing about, if your app logs whose key it was.

```json
"name": "Old reports key is in use",
"investigate": "What else did this key do in the last hour?",
"rule": {"operation": "GET /v1/customers/export", "credential_ref": "key_reports", "outcome": "any"}
```

**Payments are failing.** Not every bad night is an attack.

```json
"name": "Payments failing",
"investigate": "Do the errors come from one caller or from many?",
"rule": {"operation": "POST /v1/payments", "route_only": true, "outcome": "server_error", "count": 10, "within": "5m"}
```

[More recipes](docs/scenarios.md#recipes), and [what a watch can't do](docs/scenarios.md#what-a-watch-cannot-do)

## Try it on your own logs

You can find that thumbnail worker yourself, without an account, a model or an API key. Nothing leaves your computer. From a checkout with Go 1.26.1 or later:

```sh
go run ./cmd/nightwatch investigate fixtures/guest-api.jsonl \
  -date 2026-12-28 -from 03:30 -to 04:00 -trust credential_ref -ids yes -yes
```

> 1 successful request for GET /v1/guests comes from credential thumbnail-worker, which is new to this operation.

Nobody told it which route or key to look for. Now hand it a log export from something you've launched:

```sh
go run ./cmd/nightwatch investigate ./api.jsonl
```

[What it reads and what it asks](docs/investigate.md), or [run the whole night shift on your laptop](docs/simulate.md)

## An example setup

This is the whole team. Two small Machines stay up all night, and two Sprites sleep until they're needed.

| Name | Runs on | Its job | |
| --- | --- | --- | --- |
| `nightwatch-detector` | Fly Machine | Reads your logs, applies the rules, keeps the cases and decides when to page | Required |
| `nightwatch-evidence` | Fly Machine | Answers the investigator's queries, one case at a time | Required |
| `nightwatch-investigator` | Fly Sprite | Works the case | Required |
| `nightwatch-notifier` | Fly Sprite | Delivers pages and updates, without any AI | Required |

It comes to about [$4.86 for 30 days](docs/deploy.md#cost), plus the investigations you actually need.

If you'd like to see an attack before you connect an app of your own, the demo brings a few extras:

| Name | Runs on | Its job | |
| --- | --- | --- | --- |
| `nightwatch-demo` | Fly Machine | A private API with synthetic data, waiting to be attacked | Optional |
| `nightwatch-demo-sync` | Fly Machine | A vendor going about its ordinary business | Optional |
| `nightwatch-demo-crawl` | Short-lived Fly Machines | The attack | Optional |
| `nightwatch-responder` | Fly Sprite | Ends a session or revokes a key once you've approved it, in the demo API only | Optional |

You'll need the Fly CLI, a Sprites organization token, an OpenRouter account for the model and a Resend account for email.

```sh
go install ./cmd/nightwatch
nightwatch setup
```

Setup shows you the plan and the price, and asks before it changes anything. Add `-demo` for the extras. Then [connect your app's logs](docs/deploy.md#pair-a-live-feed), because until you do, Nightwatch is guarding an empty building. The log token it uses can read every app in your Fly organization, although Nightwatch only reads the one you connect.

[The full deployment guide](docs/deploy.md)

## Where to next

- [Let approved jobs explain themselves](docs/receipts.md), so that your own backfill doesn't wake you
- [See what's coming](ROADMAP.md), or [help build it](CONTRIBUTING.md)
- [Report a vulnerability](SECURITY.md)

Nightwatch is licensed under [Apache 2.0](LICENSE).

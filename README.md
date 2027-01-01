# Nightwatch

**Nightwatch is a personal security agent for your apps on Fly.io. It's open source and self-hosted, and it investigates suspicious activity around the clock.**

A small monitor in your own Fly organization watches your app's logs, for under $3 a month plus OpenRouter credits for the investigations. When something looks suspicious, it pages you and wakes the **Investigator**, an AI agent asleep on a [Fly Sprite](https://sprites.dev). The agent picks its own leads, queries the evidence and tells you what it found.

[![Watch the video: an API key suddenly makes 512 reads a minute, and its usual 12 never stopped.](docs/images/video.jpg)](https://www.youtube.com/watch?v=GwlI9BJL5_c)

- **Your raw logs never leave your Fly organization.** The agent sees how many requests there were, when, and to which routes. When it answers your questions, it sees aliases in place of your callers' names. Its [Sprite](#why-does-the-agent-live-on-a-sprite) holds no API keys and can't reach the public internet.
- **Very cheap models are good enough.** We built our own harness around the agent. It gives the agent a few safe queries, and rejects an answer to your question if the evidence doesn't hold its numbers. In it, DeepSeek V4.1 Flash got [18 of 18 test investigations right](docs/experiments.md#a-very-cheap-model), for about a tenth of a cent each. The same model did both live investigations on this page.
- **You ask the questions.** Write "Why did the thumbnail worker read guest data?" in a rule, and the agent investigates it the next time it happens.

**[Replay a real investigation](https://public-replay-catcq.sprites.app)**, [try it on your own logs](#can-i-try-it-without-deploying) or [deploy it](#what-do-i-need-to-run).

## What does it catch that my alerts don't?

![On the eighth night the thumbnail worker's key replaces the booking app's key on the last GET /v1/guests request.](docs/images/guest-api.svg)

Every response is `200 OK` and the traffic is normal, but a thumbnail worker just read the guest list. Uptime checks and rate alerts miss it. Nightwatch sees that this key has never called this route.

Then it does what an alert can't: it investigates. In one live test, 2,845 sign-ins failed in a minute and **16 succeeded**. The agent [chose which of those to follow](#what-does-the-ai-decide).

## How does it work?

```mermaid
flowchart LR
    app[Your app's logs] --> detector[Detector<br/>always on, no AI]
    detector -- "pages you" --> notifier[Notifier Sprite]
    notifier --> you[You]
    detector -- "wakes" --> investigator[Investigator Sprite<br/>AI, asleep until needed]
    investigator -- "reports back" --> detector
```

A small detector checks every request against your rules. It's plain code, so a quiet night makes **zero model calls**. When a case opens, a signed request wakes the agent's Sprite within seconds. About 30 seconds after the work is done, it's asleep again. You pay for its compute only while it investigates.

[Architecture](docs/design.md)

## Why does the agent live on a Sprite?

Because an agent that reads evidence of attacks may become a target itself. If someone took it over, they'd find very little:

- **No keys.** [Connectors](docs/connectors.md) add the credentials outside the Sprite: OpenRouter for the model, and Resend, Telegram or Slack for alerts. On a Machine, the agent would normally hold its own model key.
- **No internet.** Fly enforces the network rules on the host, so nothing inside the Sprite can switch them off. One more connector, to Fly's private network, leads to the evidence and nothing else.
- **No voice.** Alerts go out from a second Sprite, so the agent can't email or message anyone.
- **No way back.** The Sprite can't open a connection to the detector, and the detector's token can wake a Sprite but not run a command on it.

`nightwatch doctor` [tests the keys and the network rules](docs/connectors.md#check-it) on your own deployment.

## How do I tell it what to watch?

Tell your coding agent what worries you. Give it your app's code and a Nightwatch checkout:

```text
Read AGENTS.md in the Nightwatch checkout. Write a watch that tells me when
somebody tries to export our customer list without permission. Find the route
in our code, and check the file before you show it to me.
```

It writes a **watch**, one JSON file. This one fires when 5 customer exports are refused within 10 minutes:

```json
{
  "version": 1,
  "name": "Refused customer exports",
  "investigate": "Is somebody trying to export the customer list without permission?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/customers/export",
    "route_only": true,
    "outcome": "denied",
    "count": 5,
    "within": "10m"
  }
}
```

You don't have to review the JSON. Nightwatch reads it back in plain words:

```sh
go run ./cmd/nightwatch watch check watch.json
```

> any caller (route only) calls GET /v1/customers/export and is denied, 5 times within 10 minutes

If you have a log export, the same check shows when the watch would have fired:

```sh
go run ./cmd/nightwatch watch check fixtures/guest-list-watch.json -log fixtures/guest-api.jsonl
```

> A case could open on 8 of the 8 days.

This route is in daily use, so the watch needs a higher count or one caller. [Try your own export](docs/scenarios.md#try-it-on-a-log-export)

**`investigate` is your own question, in plain words. The AI answers it from your logs, and says so when they can't tell.**

In a live test, the page went out about a second after the fifth refusal. About a minute later, the investigator had chosen 8 queries and answered:

> In the minute of the match, 5 denied requests to GET /v1/customers/export named no caller, all status 401 from region iad, and no export succeeded.

It added that it couldn't tell whether this was new, because the app had only just been connected. The detector ran all 8 queries again, and the results agreed. The model cost was $0.0006.

A new watch only observes until you send a test page and enable it.

[The guide for your agent](AGENTS.md), or [write a watch yourself](docs/scenarios.md)

## Do I have to think of every rule myself?

No. Nightwatch learns what's usual for your app and opens a case when:

- a new caller appears on a familiar route
- an operation is used for the first time, on a route that you approved
- a key or a route is 10 times busier than usual, with at least 500 requests in 10 minutes (you can lower that)
- failed sign-ins surge, once you name your sign-in route
- a key starts reading far more distinct records at the same pace, if your logs list record IDs

"Usual" comes from the same time of day on up to 7 earlier days. It's recomputed for every window, so it follows your app as it grows. Surges of requests count from the first day. The other checks first need 3 days of history. [`nightwatch connect`](docs/deploy.md#connect-your-app) gets it from the logs that Fly stores.

These checks page you from logs alone. For the agent to investigate them as well, your app must [send a little more](docs/design.md#limits-that-you-should-know). A watch with a question needs only logs.

[How it learns, and the limits you can change](docs/usual.md)

## What does the AI decide?

Where to look. Take those 16 sign-ins. Most were ordinary customers. The app sent session records, so the investigator could look at what people did after they signed in, and it chose which sessions to follow.

One of them had just exported 120 customer records, from an account that had never used the export before. It flagged a possible account takeover. After an operator approved, the app refused that session's next requests. The traffic was synthetic, and the investigation was real.

For your own questions, the agent chooses every query, up to 10 per run. The harness checks its report and gives it one chance to fix a rejected one. If that fails too, you get a report from fixed rules instead.

[Replay it, and approve the action yourself](https://public-replay-catcq.sprites.app)

## Can I trust it in production?

| Can the AI... | |
| --- | --- |
| revoke a key or end a session? | No. [You approve every action](docs/contain.md), and your app needs an integration for it. The demo app has one. |
| make up a number? | The detector checks every report against the evidence, and for your own watches it reruns every query. It can't check that a sentence uses a real number correctly, so each finding links to its evidence. |
| send my data somewhere? | Only to the model provider: your question, and case facts such as times, counts and statuses. Requests [skip providers that keep your data and may train on it](docs/connectors.md#openrouter). Case files that you get by email, or keep in an [archive](docs/archive.md), do hold real names. |
| see who my callers are? | Not in your own watches: each caller gets an alias, such as "caller C1". In the built-in checks it can see [the ID of the one key in question, or session and account references](docs/design.md#what-the-model-provider-receives). It never sees a key. |
| be tricked by text in my logs? | Free text from your logs [never reaches it](docs/design.md#owasp-risk-mapping). |
| run up a bill? | Every run has a [spending cap](docs/scenarios.md#what-it-costs). An investigation of your own watch costs about a tenth of a cent with the default model, DeepSeek V4.1 Flash. With Claude Opus 5.5, setup's estimate is about $0.30. There's no monthly cap, so set a credit limit on your OpenRouter key. |
| stop my page by failing? | No. Your watches page without it. A new-caller alert can wait for a quick AI check first, and goes out if that fails. A report from fixed rules takes over. |

Nightwatch also watches itself. If a release stops logging caller IDs, it [warns you that your watch has gone blind](docs/operate.md#check-that-a-watch-can-still-see-a-match).

[What the AI sees](docs/scenarios.md#what-the-investigator-sees) and the [threat model](docs/threat-model.md)

## How does it reach me?

Through **channels**. A channel is a message template plus a Sprites connector, so a new service needs a few lines of configuration and no code. Fly's [list of connectors](https://fly.io/sprites/ecosystem/) keeps growing, and our channels grow with it. We're aiming for a ready-made channel for most of the services that people talk on.

| Channel | Today |
| --- | --- |
| Email, through Resend | Ready, and tested live |
| Telegram | Ready with one command, and tested live: `nightwatch channel add telegram` |
| Slack | Ready, and tested live. It can also show a [copy of each alert](docs/connectors.md#a-copy-for-your-team) that you get by email. |
| Discord, SMS, WhatsApp and others | Fly has connectors for these. Describe the message yourself, as below. We haven't tested them yet. |

This channel sends push messages through [ntfy](https://ntfy.sh):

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

There's no key in that file, because the connector `ntfy` holds it. Each watch can use its own channel.

[Connect a channel](docs/connectors.md#your-own-channel)

### Can I ask it a question?

Yes, in the Slack thread of the alert. This is from a live test:

> **@Sprites Bot is it still going on?**
>
> Yes. The extra requests continued after the alert: 28 came between 18:42:00 and 18:44:23, with the last at 18:44:18, near the end of the logs at 18:44:23.

The agent looks at fresh logs for each question, and code checks the numbers in its answer. If the logs can't tell, it says so. An answer never changes the case. It works for surges by one key, and it's off until you turn it on.

[Ask in Slack](docs/connectors.md#questions-in-the-slack-thread)

### Can I read a case away from my computer?

The case page is private and opens only on your computer, with `nightwatch open`. The alert tells you the findings anywhere. If you want the whole case too, turn on the optional archive:

```sh
nightwatch archive add box -folder 123456789
```

Nightwatch then keeps a PDF of each case in your own [Box](https://www.box.com) folder, and every alert links to it. The file follows the case, at the same link. There's a weekly report too. Another document storage works if you describe its upload in the config.

[Set up the archive](docs/archive.md)

## What can I use it for?

Take the file above and replace its `name`, `investigate` and `rule`:

**A worker reads data it shouldn't need**

```json
"name": "Thumbnail worker reads guests",
"investigate": "Why did the thumbnail worker read guest data?",
"rule": {"operation": "GET /v1/guests", "credential_ref": "key_thumbnails"}
```

**Someone deletes customers in bulk**

```json
"name": "Bulk customer deletion",
"investigate": "Did one caller make these deletions, and has it deleted customers before?",
"rule": {"operation": "DELETE /v1/customers/:id", "route_only": true, "count": 20, "within": "10m"}
```

**A retired key is used again**

```json
"name": "Old reports key is in use",
"investigate": "What else did this key do in the last hour?",
"rule": {"operation": "GET /v1/customers/export", "credential_ref": "key_reports", "outcome": "any"}
```

[Find your own worry in the cookbook](docs/cookbook.md), and see [what a watch can't do](docs/scenarios.md#what-a-watch-cannot-do)

## Can I try it without deploying?

Yes. This needs Go 1.26.1 or later and a checkout. There's no account, no model and no API key, and nothing leaves your computer.

```sh
go run ./cmd/nightwatch investigate fixtures/guest-api.jsonl \
  -date 2026-12-28 -from 03:30 -to 04:00 -trust credential_ref -ids yes -yes
```

> 1 successful request for GET /v1/guests comes from credential thumbnail-worker, which is new to this operation.

You didn't name the route or the key. Add `-save-watch watch.json`, and it writes the watch for you. Now try a log export from your own app. It needs one JSON line per finished request, like this one. The caller is optional:

```text
{"event":"request.completed","time":"2026-12-28T03:01:01Z","method":"GET","route":"/v1/items/:id","status":200,"credential_ref":"key_a"}
```

```sh
go run ./cmd/nightwatch investigate ./api.jsonl
```

[Investigate a log export](docs/investigate.md) or [simulate an attack on your laptop](docs/simulate.md)

## What do I need to run?

One small Machine that stays on. One more Machine and 2 Sprites sleep until something needs them:

| Name | Runs on | What it does | |
| --- | --- | --- | --- |
| `nightwatch-detector` | Fly Machine | Reads your logs, applies the rules, keeps the cases and decides when to page | Required |
| `nightwatch-evidence` | Fly Machine | Answers the investigator's queries, one case at a time | Required |
| `nightwatch-investigator` | Fly Sprite | Runs the AI investigator | Required |
| `nightwatch-notifier` | Fly Sprite | Sends pages and updates, without AI | Required |

You need the Fly CLI, a Sprites organization token, and accounts with OpenRouter (the model) and Resend (email).

```sh
go install ./cmd/nightwatch
nightwatch setup
nightwatch connect my-api
```

Setup shows the plan and [the cost](docs/deploy.md#cost), and asks before it changes anything. [`connect`](docs/deploy.md#connect-your-app) reads up to 7 days of your app's logs and asks which fields to trust. Then it tells you what it can catch now. Nightwatch watches nothing until you run it. Its read-only log token covers your whole Fly organization, but it reads only the apps you connect. [Your coding agent can do all of this too](docs/agent-setup.md).

To watch an attack first, run `nightwatch setup -demo`. It adds an app to attack:

| Name | Runs on | What it does | |
| --- | --- | --- | --- |
| `nightwatch-demo` | Fly Machine | A private API with synthetic data | Optional |
| `nightwatch-demo-sync` | Fly Machine | A vendor's ordinary traffic | Optional |
| `nightwatch-demo-crawl` | Short-lived Fly Machines | The attack | Optional |
| `nightwatch-responder` | Fly Sprite | Ends a session or revokes a key after you approve it, in the demo API only | Optional |

[Deployment guide](docs/deploy.md)

## FAQ

**Does it need its own database?**

There's no database for you to run. Nightwatch is one Go binary, and it keeps its data in SQLite on 2 small Fly volumes. They [grow when they fill up](docs/deploy.md#cost).

**Do I have to change my app?**

Not if it already logs one line of JSON for each request, with the method, the route, the status and an ID for the caller. If something is missing, it's a small change to your logger.

**Can it slow my app down?**

No. It reads the logs that Fly.io already collects, and never sits between your app and your customers.

**What leaves my Fly organization?**

Your raw logs stay. The model provider gets your question and the facts of the case. Alerts, and reports if you turn them on, go to the services that you choose, and they can hold real names from your app. [What the model provider receives](docs/design.md#what-the-model-provider-receives)

**Will it wake me for nothing?**

It compares your app with its own usual traffic. A watch of your own starts quietly: you see what it catches, and then decide whether it may page you. You can also [try it on old logs](docs/scenarios.md#try-it-on-a-log-export) first.

**What if the AI fails?**

You still get your alert, because the detector sends it and not the agent.

**Can it act on its own?**

No. It investigates and recommends, and a person approves every action. Revoking a key or ending a session also needs [an integration in your app](docs/contain.md).

**What if Nightwatch itself goes down?**

It can't report its own death, so let another monitor [read its health check](docs/design.md#limits-that-you-should-know). After a restart, it continues its open cases and sends any page that was waiting.

**How do I remove it?**

[Destroy its apps and Sprites](docs/deploy.md#remove-nightwatch). Your own app doesn't notice, because nothing was installed in it.

## Where can I read more?

[Signed job receipts](docs/receipts.md), so an approved backfill doesn't wake you. The [roadmap](ROADMAP.md), the [contributing guide](CONTRIBUTING.md) and the [security policy](SECURITY.md).

Nightwatch is licensed under [Apache 2.0](LICENSE).

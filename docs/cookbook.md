# Watch cookbook

Find your worry, copy the file, and change the app name and the route. Our tests run every file on this page against a sample log. A watch tells you. It blocks nothing.

| Your worry | When it happens | Opens a case at |
| --- | --- | --- |
| A key leaked | [A retired key is used again](#a-retired-key-is-used-again) | 03:14:22 |
|  | [Somebody uses a decoy key](#somebody-uses-a-decoy-key) | 04:02:38 |
| Somebody copies my customers | [The customer list is exported once too often](#the-customer-list-is-exported-once-too-often) | 02:51:07 |
|  | [A partner reads customers one by one](#a-partner-reads-customers-one-by-one) | 05:25:11 |
| A worker does too much | [A worker reads data it doesn't need](#a-worker-reads-data-it-doesnt-need) | 03:41:15 |
|  | [Somebody runs up my text message bill](#somebody-runs-up-my-text-message-bill) | 06:06:16 |
| Somebody tries doors | [Somebody tries the admin pages](#somebody-tries-the-admin-pages) | 07:15:01 |
|  | [Somebody guesses invoice numbers](#somebody-guesses-invoice-numbers) | 08:07:11 |
| Money or access changes hands | [Somebody creates an API key](#somebody-creates-an-api-key) | 16:31:26 |
|  | [Somebody makes many refunds](#somebody-makes-many-refunds) | 17:21:35 |
| It broke and nobody noticed | [Payments fail](#payments-fail) | 18:24:49 |

The times are UTC, on the last day of the [sample log](../examples/watches/sample-log.jsonl). It holds eight days of invented traffic, and the first seven open no case.

Try one from a fresh checkout. It needs no account and no network:

```sh
go run ./cmd/nightwatch watch check examples/watches/refused-admin.json \
  -log examples/watches/sample-log.jsonl -mapping examples/watches/sample-mapping.json
```

```text
Matches    9 denied requests.
Busiest    6 within 10 minutes, at 2026-12-28 07:15:32 UTC. Your count is 5.
Case       The first would open at 2026-12-28 07:15:01 UTC. Later matches join it until you resolve it.
Days       A case could open on 1 of the 8 days.
```

Put another file name in the command to try another one. The mapping says which fields of a log line to read. A watch for one caller needs it.

## Make it yours

1. Copy the file. Set `source` to the name of your Fly app, and `environment` to the one of its feed.
2. Set `operation` to the method and the route template, exactly as your app logs them. If the file has a `credential_ref`, set it to the caller's ID in your logs. Never put the key itself there.
3. Check it on [your own log export](scenarios.md#try-it-on-a-log-export). If your logs need a mapping of their own, the check prints the command that makes one. `Busiest` shows how close your normal traffic comes to the count.
4. [Add it](scenarios.md#check-add-test-and-enable). It only observes until you send a test page and enable it.

`investigate` is the question for the AI investigator. "Who" gets you a caller from your logs, never a person. Remove the line if you want no investigation.

## What needs no watch

Nightwatch [compares each ten minutes](usual.md) with the same ten minutes on the seven days before. It opens a case by itself when:

- [a caller uses a route](usual.md#what-opens-a-case) that it didn't use then
- [an approved route](usual.md#what-opens-a-case) is used that nobody used then
- [a key or a route gets ten times busier](usual.md#the-comparison), with at least 500 successful requests
- [failed sign-ins get ten times more frequent](usual.md#failed-sign-ins), with at least 500 failures, once you name your sign-in route
- [a key reads five times more distinct records](usual.md#far-more-records-at-the-same-pace), at least 50, if your logs list record IDs

A surge of requests counts from the first day. The others need three days of history. If you also write a watch, one request can open two cases.

## A key leaked

### A retired key is used again

Revoke the key first. Then use this to hear about anyone who still has it. It counts every outcome, so an attempt that your app refuses also opens a case.

It misses the key on every other route, so write one file for each route that the key could use. It sees a refused attempt only if your app logs the key's ID when it refuses the key. Apps often don't, so check yours.

[`examples/watches/retired-key.json`](../examples/watches/retired-key.json)

```json
{
  "version": 1,
  "name": "Old reports key is in use",
  "investigate": "What else did this key do in the last hour?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/customers/export",
    "credential_ref": "key_reports",
    "outcome": "any"
  }
}
```

### Somebody uses a decoy key

A decoy is a key without permissions that you leave where only a thief would look. Your app never uses it, so one request is enough. It works only if your app logs the key's ID, also when it refuses the key.

Pick the route that a thief would try first, such as the one that says whose key it is. The watch misses the key on every other route.

[`examples/watches/decoy-key.json`](../examples/watches/decoy-key.json)

```json
{
  "version": 1,
  "name": "Decoy key is in use",
  "investigate": "Which other routes did this key call in the last hour, and did any of those requests succeed?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/me",
    "credential_ref": "key_decoy",
    "outcome": "any"
  }
}
```

## Somebody copies my customers

### The customer list is exported once too often

Use this when a job exports the list on a schedule. In the sample log it runs once a night, so the second export within an hour opens a case.

It misses a single export at another hour.

[`examples/watches/extra-export.json`](../examples/watches/extra-export.json)

```json
{
  "version": 1,
  "name": "Extra customer export",
  "investigate": "Who exported the customer list, and did each caller do it at this hour on earlier days?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/customers/export",
    "route_only": true,
    "count": 2,
    "within": "60m"
  }
}
```

**The count:** Use one more than your jobs make in an hour. If no job uses the route, remove `count`, `within` and the comma before them. Then one export is enough.

### A partner reads customers one by one

Use this for a key that may read single customers, but not all of them. It misses a copy that is slow enough to stay below the count.

[`examples/watches/partner-copies-customers.json`](../examples/watches/partner-copies-customers.json)

```json
{
  "version": 1,
  "name": "Partner reads many customers",
  "investigate": "Has the partner key read this many customers at this hour before?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/customers/:id",
    "credential_ref": "key_partner",
    "count": 50,
    "within": "10m"
  }
}
```

**The count:** Find the key's busiest ten minutes in a normal week, and double it.

## A worker does too much

### A worker reads data it doesn't need

Use this for a worker with one narrow job. A thumbnail worker has no reason to read guests, so one request is enough.

It misses refused attempts, and the same worker on any other route. Nightwatch also [learns who calls what](#what-needs-no-watch), but this file works from the first day and asks your question.

[`examples/watches/worker-reads-guests.json`](../examples/watches/worker-reads-guests.json)

```json
{
  "version": 1,
  "name": "Thumbnail worker reads guests",
  "investigate": "Is this read of guest data new for the thumbnail worker, and what else did it do in the last hour?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/guests",
    "credential_ref": "key_thumbnails"
  }
}
```

### Somebody runs up my text message bill

Use this for a route where each request costs you money. Sign-up codes are one example, and calls to a paid AI model are another.

It can't tell an attack from a busy launch day, because all callers count together.

[`examples/watches/text-message-bill.json`](../examples/watches/text-message-bill.json)

```json
{
  "version": 1,
  "name": "Many sign-up codes",
  "investigate": "How many sign-up codes did the app send at this hour on each earlier day?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "POST /v1/sign-up-codes",
    "route_only": true,
    "count": 30,
    "within": "10m"
  }
}
```

**The count:** Stay above your busiest ten minutes, and below the number that you'd hate to pay for.

## Somebody tries doors

### Somebody tries the admin pages

This counts answers with status 401 or 403. It watches every caller, because apps often log no caller for a request that they refuse.

It misses refusals that your app logs [without the real route](scenarios.md#refusals). Point a copy at your webhook route, and it tells you when your app answers your payment provider with 401 or 403.

[`examples/watches/refused-admin.json`](../examples/watches/refused-admin.json)

```json
{
  "version": 1,
  "name": "Refused admin requests",
  "investigate": "Did any request for the admin user list succeed in the last hour, and were there this many refusals at this hour before?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/admin/users",
    "route_only": true,
    "outcome": "denied",
    "count": 5,
    "within": "10m"
  }
}
```

**The count:** Five leaves room for a colleague whose login expired.

### Somebody guesses invoice numbers

Somebody who tries one number after another gets many 404s. `client_error` counts those, and every other 4xx except 401 and 403.

It misses guesses that your app answers with 403. Add a second file with `denied` for those. It also misses right guesses that your app allows, because those answers are successful.

[`examples/watches/guessed-invoices.json`](../examples/watches/guessed-invoices.json)

```json
{
  "version": 1,
  "name": "Guessed invoice numbers",
  "investigate": "Who asked for these invoices, and did that caller get any?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/invoices/:id",
    "route_only": true,
    "outcome": "client_error",
    "count": 20,
    "within": "5m"
  }
}
```

**The count:** Old links give 404s too. Stay above your busiest five minutes.

## Money or access changes hands

### Somebody creates an API key

Use this for rare actions that give access: a new key, a new admin, a changed payout account. The first one opens a case, also when you do it yourself.

Later ones join that case and send no new page until you resolve it. So resolve your own at once.

It misses a change that somebody makes directly in the database.

[`examples/watches/new-api-key.json`](../examples/watches/new-api-key.json)

```json
{
  "version": 1,
  "name": "API key created",
  "investigate": "Which caller created this API key, and what else did it do in the hour before?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "POST /v1/api-keys",
    "route_only": true
  }
}
```

### Somebody makes many refunds

Use this for something that your team does a few times a day. For deletions, change the operation to `DELETE /v1/customers/:id`, and the name and the question with it.

It misses one very large refund, because a watch reads no amounts.

[`examples/watches/many-refunds.json`](../examples/watches/many-refunds.json)

```json
{
  "version": 1,
  "name": "Many refunds",
  "investigate": "Who made these refunds, and did that caller make refunds at this hour on earlier days?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "POST /v1/payments/:id/refund",
    "route_only": true,
    "count": 10,
    "within": "60m"
  }
}
```

**The count:** Stay above the most refunds that your team makes in an hour.

## It broke and nobody noticed

### Payments fail

This counts answers with a 5xx status. A declined card usually gives a 4xx, so it doesn't count.

It misses an outage in which your app logs no requests at all.

[`examples/watches/payments-fail.json`](../examples/watches/payments-fail.json)

```json
{
  "version": 1,
  "name": "Payments fail",
  "investigate": "Did any payment succeed in the last hour, and did payments fail at this hour on earlier days?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "POST /v1/payments",
    "route_only": true,
    "outcome": "server_error",
    "count": 10,
    "within": "5m"
  }
}
```

**The count:** Ten in five minutes suits a busy shop. With few payments, use 3 within `60m`.

## What no recipe catches

- **Another route.** Each file watches one method and one route. Write one file for each.
- **A count for each caller.** With `route_only`, all callers count together. To count one caller alone, give it its own file.
- **The time of day.** A watch works the same at noon and at night.
- **Redirects.** A 3xx answer never counts. If your app redirects after a form, or sends a refused visitor to the sign-in page, these watches stay silent.
- **Silence.** A watch counts requests that happen. It can't tell you that a nightly job never ran.

[Every field](scenarios.md#every-field) and [every limit](scenarios.md#what-a-watch-cannot-do)

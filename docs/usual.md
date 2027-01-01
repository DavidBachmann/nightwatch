# How Nightwatch learns what is usual

Nightwatch compares your app's traffic with the same time on earlier days. It opens a case when something is new or far busier than usual. This page explains the comparison, what opens a case and which limits you can change.

It works for every [connected app](deploy.md#connect-your-app), without a rule from you and without AI. To watch for one exact request instead, [write a watch](scenarios.md).

## The comparison

The Detector cuts time into windows of 10 minutes. When a window closes, it waits one minute for late log lines. Then it compares the window with the same 10 minutes on each of the seven days before.

"Usual" is the **median** of those earlier counts: sort them, and take the one in the middle. One very busy day moves an average a lot, but it hardly moves the median. With an even number of counts, Nightwatch takes the lower of the two in the middle.

A key is far busier than usual when it makes 10 times the median, and at least 500 successful requests.

### An example with invented numbers

The key `reports` reads `GET /v1/records`. The Detector looks at the window from 02:00 to 02:10. These are the counts of the seven days before:

| 1 day ago | 2 days | 3 days | 4 days | 5 days | 6 days | 7 days |
| --- | --- | --- | --- | --- | --- | --- |
| 121 | 118 | 2,400 | 126 | 110 | 125 | 120 |

1. Three days ago, the 2,400 requests opened a case. The Detector leaves that day out.
2. The other six counts in order are 110, 118, 120, 121, 125 and 126. The lower of the two in the middle is 120, so the usual count is 120.
3. Ten times 120 is 1,200. That is more than 500, so the limit is 1,200.

Tonight, 900 requests open no case, and 1,350 requests open one. For a key that usually makes 12 requests, ten times the median is only 120. The limit is then 500.

### Which earlier windows count

An earlier window sets the usual count only when both of these are true:

- **The Detector saw all of it.** A window is incomplete when it overlaps a gap in the feed, a hole in imported history or the time before pairing. A window in which the whole app logged no accepted request also does not count. Missing data never counts as zero.
- **No case of this comparison holds its requests.** So an attack never becomes the usual traffic. A large job that repeats every day does not either, and it opens a case each time.

Nightwatch needs three such windows. With the default settings, a new feed gets them after three days, or at once from [its history](#the-history-of-a-new-app). Until then:

| Check | While fewer than three earlier windows count |
| --- | --- |
| Far more requests | The limit is 500 requests |
| New operation, new caller, more records, failed sign-ins | Opens no case |

For a new operation or a new caller, only the first condition matters: the Detector must have seen all of the window.

`nightwatch coverage` shows how many earlier windows count, and what is still learning. An app without traffic at night may keep learning for those hours.

## What opens a case

| What happened | Limit | Severity |
| --- | --- | --- |
| A key, or a whole operation, makes far more successful requests | 10 times the median, and at least 500 | Critical |
| An operation succeeds that no earlier window shows | One request | Critical |
| [Failed sign-ins](#failed-sign-ins) rise far above the usual number | 10 times the median, and at least 500 | Critical |
| A caller succeeds on an operation where no earlier window shows it | One request | Moderate |
| A key reads far more distinct records | 5 times the median, and at least 50 records | Moderate |

An operation is a method and a route, such as `GET /v1/guests`. Nightwatch notices a new operation only on a route that you accepted, unless you paired the feed with [`-detect-new-routes`](deploy.md#routes-that-the-feed-leaves-out).

When the logs name no caller, those requests count as a group of their own. The case says how many they are and never assigns them to a known key.

One window can open several cases, at most 10. Beyond that, the Detector keeps cases in this order: far more requests, new operations, far more records, new callers. Coverage then says how many it dropped. When the high traffic goes on, it joins the open case if that case's last window ended at most three windows earlier.

### Far more records at the same pace

This check finds a key that reads many different records without making more requests. It needs a field in your logs that lists the IDs of the returned records. It compares only when every successful request of the compared windows lists them. Otherwise it opens no case, and coverage can say that the comparison was not possible.

An approved job, such as a search indexer, can open such a case too. There is no list of exceptions. The case asks for a review and does not call the reads misuse.

### Which cases page

- A critical case pages. With a scheduler that signs [job receipts](receipts.md), the page can [wait for a late receipt](deploy.md#how-long-a-page-waits). Without one, it goes out at once.
- A moderate case first goes to the AI for triage, and pages when the triage needs a person. A moderate case about a single request always pages.
- A case that names no single key, such as a new operation, pages at once and gets no investigation. Failed sign-ins are the exception: they get one.

Only the Detector can drop a page, and only when signed receipts cover every request of the case. The AI's report never drops a page. For receipts to count, the evidence service must know the key: list it under `credentials` in `deploy/evidence.json`, with its `dataset_scope`. Also give its usual `expected_per_minute` and its `expected_regions`. Without them, the investigator takes 0 requests a minute as usual, and every region as new. Your logs also need a unique request ID on every line.

If the Detector could not check a window fully, you get one notice through the primary route. It names the feed, the window and the reason.

## Settings

The `baseline` section of `deploy/detector.json` changes the limits. These are the defaults:

```json
"baseline": {"window": "10m", "period": "24h", "allowance": "1m", "surge_factor": 10, "surge_floor": 500,
             "breadth_factor": 5, "breadth_floor": 50, "max_rows": 20000}
```

| Setting | Meaning | Allowed |
| --- | --- | --- |
| `window` | The length of each compared window | At least `1m` |
| `period` | The time between the compared windows. `168h` compares with the same weekday. | A whole number of windows, at most `168h` |
| `allowance` | The wait for late lines after a window closes | `0s` to `1h` |
| `surge_factor` | How many times the median is far more requests or failed sign-ins | 1 to 1000 |
| `surge_floor` | The lowest count that opens such a case | At least 1 |
| `breadth_factor` | How many times the median is far more records | 1 to 1000 |
| `breadth_floor` | The lowest number of records that opens such a case | At least 1 |
| `max_rows` | The most stored requests that one full comparison reads, over all eight windows | 100 to 50000 |

Run `nightwatch setup` to deploy a change. For a small app, lower `surge_floor`: with 500, a jump from 5 to 60 requests opens nothing. A low value opens more cases, and each case can cost a model call.

### Busy apps

With the defaults, `max_rows` allows about 2,500 requests per window, or 4 a second. Above that, the Detector still counts surges, new operations and records, but it does not look for new callers. Its cases hold counts without the usual second check, so they always page. Coverage then shows the comparison as impaired.

For a busier app, shorten `window` or raise `max_rows`. A comparison needs about 1.3 KB of memory per row. The default needs about 30 MB of the Machine's 256 MB.

## The history of a new app

`nightwatch connect` sends the requests of up to seven earlier days to your Detector. So the comparison can start at once. The command says for how many of the next 24 hours it can already compare.

- It sends only the fields that your mapping names, and only requests on routes that you accepted.
- The minutes between the fetch and the first live request are missing. The windows in that gap do not count later.
- A busy app gets fewer days. Hours without three earlier days keep learning.
- When Fly stores no logs, or its API fails, the app learns from the first live day on. Run the command again within seven days, and it offers to load the earlier days.

### Import earlier logs

Import a log export yourself after you paired a feed by hand. You can also import older days from your own log store:

```sh
nightwatch history import api-export.jsonl -feed my-api \
  -config deploy/detector.json -mapping mapping.json
```

The export stays on your computer. The preview shows the period, the number of requests to send and the lines that it leaves out. After you confirm, the command sends only the fields that your mapping approves.

- One import holds at most 100,000 requests. Split a larger export by date.
- The Detector keeps only the time before the feed's first live request. It refuses an export that overlaps history it already has.
- A stretch without a line that is longer than one window counts as not seen. This is also true between two imports.
- History serves only the comparison. It never opens a case, matches a watch or proves that the feed works.

If your request IDs are not unique, a log line that arrives live after the import can count twice.

### What starts the learning again

A new pairing that only adds routes keeps the history of the old routes. Each added route learns from then on. Any other change to the pairing starts the comparison again: another app, environment or mapping, or a removed route. `nightwatch connect` explains this and asks before such a change, except with `-yes`. It then sends the history again.

With unique request IDs, a request from an earlier pairing does not count again. The command then says how many requests the Detector did not store, and that it still learns.

A restart of the Detector loses nothing: it continues with the next window.

## Failed sign-ins

Name your sign-in route, and Nightwatch also compares the number of failed sign-ins. Add a `sign_in` section to the feed in `deploy/detector.json`:

```json
"sign_in": {"operation": "POST /auth/login", "session_prefix": "sess-"}
```

- `operation` is the method and the route. The feed must accept the route. Status 401 or 403 is a failed sign-in, and a 2xx status is a successful one.
- `session_prefix` is how your app's session references start, if it logs one as the caller after a sign-in. It has 2 to 16 lowercase letters and digits, starts with a letter and ends with `-`. Every sign-in creates a new session, so Nightwatch does not report these as new callers. **Log a reference, never the session token itself.**

Each part is optional. The limit is the one for requests: 10 times the median, and at least 500 failures. This check opens no case before three earlier windows count. It misses an attack in the first days of a feed. To hear about fewer failures, lower `surge_floor` or write [a watch for refusals](cookbook.md#somebody-tries-the-admin-pages).

The case is critical and pages at once, with the number of failed and successful sign-ins. Job receipts cannot explain a failed sign-in, so the page never waits.

### Follow the sessions

The investigator can also look at what the successful sign-ins did next. For that, your app must send its started sessions and their requests to the evidence service. The demo API does this. The [reference](reference.md#session-records) has the format. The source of the records needs a `sessions` block in `deploy/evidence.json`:

```json
"receipt_sources": [{"name": "demo-app", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN",
                     "sessions": {"service": "nightwatch-demo", "environment": "production"}}]
```

`service` and `environment` must match the `fly_app` and `environment` of the paired feed. One app in one environment has at most one source. Setup writes the block for the demo.

The investigator lists the sessions of the window and follows up to four. It names a session for review when that session got records through an operation that its account had never used. The checked report goes out as a second message, and you can then [end the session](contain.md).

The report calls the sessions ordinary only when every session record arrived and the investigator followed every session. Otherwise it says that the activity is unknown, and how many sessions it examined. When session records are missing, the case names [the reason](reference.md#sign-in-tools).

## See the numbers of a case

```sh
nightwatch incidents
nightwatch inspect NW-42
```

The first command lists the cases with what changed. The second shows the count of every earlier window, and which ones set the usual count. A comparison shows that traffic is unusual. It does not show who used a key, or why.

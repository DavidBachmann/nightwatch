# Write your own scenario

A scenario is one kind of request that you want to hear about, such as "someone deleted a customer". You describe it in a JSON file, and Nightwatch runs it as a **watch**. When the request happens, the watch opens a case. It can also page you and have the AI investigator answer a question about it.

A watch covers one operation of one app, in the HTTP request logs of a [paired feed](deploy.md#pair-a-live-feed). An operation is a method and a route template.

## A complete file

This file is complete. Its watch opens a case when anyone deletes a customer:

```json
{
  "version": 1,
  "name": "Customer deleted",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {"operation": "DELETE /v1/customers/:id", "route_only": true}
}
```

`"route_only": true` says that every caller counts. To watch one caller, name it in `credential_ref` instead. Nightwatch refuses a file with neither. So if an edit loses the caller, the watch never widens to every caller.

This watch opens a case when the key `key_partner` lists guests 100 times within ten minutes. The investigator then answers the question.

```json
{
  "version": 1,
  "name": "Partner reads many guests",
  "investigate": "Does the partner key usually read this many guest lists at this hour?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/hotels/:hotelId/guests",
    "credential_ref": "key_partner",
    "count": 100,
    "within": "10m"
  }
}
```

Copy one of them, or a [recipe](#recipes), and change `scope`, `operation` and the caller. You can also let `nightwatch investigate -save-watch watch.json` write a file from your [log export](investigate.md).

## Every field

Leave out a field to get its default. "Required" means that the field has no default. Nightwatch refuses a file with any other field, or with the same field twice. A name in the wrong case, such as `Count`, is another field. The error names the field and suggests a valid name when one is close.

| Field | Meaning | Valid values | Default |
| --- | --- | --- | --- |
| `version` | The format of this file | `1` | Required |
| `name` | A name for the case and the messages | One line, at most 60 characters | None |
| `investigate` | The question for the AI investigator. **It goes to the model provider.** | One line, at most 500 characters | None: no investigation starts |
| `notify` | The route of the test page, when `watch test` names no other | `resend`, `slack` or the name of [your own channel](connectors.md#your-own-channel) | The notifier's primary route |
| `mapping_version` | A record of the log mapping's format. Nightwatch stores and shows the number, and it changes no match. | `1` or more | `1` |
| `scope.source` | The Fly app of the paired feed | The name of the Fly app. `-app` replaces it. | Required |
| `scope.service` | The same name again. Nightwatch refuses two different names, because such a watch never matches. | The name of the Fly app | The same as `scope.source` |
| `scope.environment` | The environment of the paired feed | The name that you gave to `pair-feed`, such as `production` | Required, here or as `-environment` |
| `rule.match` | How the rule compares the operation | `exact_operation` | `exact_operation` |
| `rule.operation` | The method in capitals, one space and the route template | The template as your app logs it, with the same placeholder names, such as `GET /v1/items/:id` | Required |
| `rule.route_only` | Whether every caller counts | `true` without `credential_ref`, `false` with it | Required without `credential_ref`, otherwise `false` |
| `rule.credential_ref` | The one caller that counts | The credential ID as your app logs it. Never the key itself. | None: the file needs `route_only` |
| `rule.outcome` | Which answers count | `success` (2xx), `denied` (401 or 403), `client_error` (any other 4xx), `server_error` (5xx) or `any` of these | `success` |
| `rule.count` | How many such requests open a case | 1 to 1000 | 1 |
| `rule.within` | The time in which they complete | Whole minutes from `1m` to `60m` | None. A count of more than 1 needs it, and a count of 1 refuses it. |
| `rule.mode` | How the watch starts | `observe_only`. You [enable paging](#check-add-test-and-enable) later. | `observe_only` |

`-app` and `-environment` of `watch add` replace `scope`, so a file from `-save-watch` needs no edit there. Redirects and other 3xx answers never count, also not with `any`.

## Recipes

### One successful call, with a question

A thumbnail worker should never read guest data, so one request is enough.

```json
{
  "version": 1,
  "name": "Thumbnail worker reads guests",
  "investigate": "Why did the thumbnail worker read guest data?",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/hotels/:hotelId/guests",
    "credential_ref": "key_thumbnails"
  }
}
```

### Refusals within a time

This file opens a case when the app denies the export five times within ten minutes. The requests of all callers count together.

```json
{
  "version": 1,
  "name": "Refused exports",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/items/:id/export.csv",
    "route_only": true,
    "outcome": "denied",
    "count": 5,
    "within": "10m"
  }
}
```

An app often logs no caller for a request that it denied. A watch for one `credential_ref` then misses the request, so use `route_only` for refusals. Check the route too: an app that refuses a request before its router runs can log no route, or a name such as `unmatched`. No watch on the real route sees that request. The preview of `watch add` warns you when most of the stored requests that count and did not succeed name no caller.

Refused sign-ins overlap a built-in check. When the feed has a `sign_in` section, the detector also looks for a surge of [failed sign-ins](usual.md#failed-sign-ins). That check needs at least 500 failures in a window by default. One attack can open two cases, one from your watch and one from that check.

### Server errors

```json
{
  "version": 1,
  "name": "Payments failing",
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

### One API key, whatever the outcome

Use this for a key that nobody should use on this route. A refused attempt counts too, if the app logs its caller.

```json
{
  "version": 1,
  "name": "Old reports key is in use",
  "scope": {"source": "my-api", "environment": "production"},
  "rule": {
    "operation": "GET /v1/customers/export",
    "credential_ref": "key_reports",
    "outcome": "any"
  }
}
```

### How requests count

The detector counts by completion time, so neither late log lines nor a restart change which requests the case holds. The case holds every request of the span that reached the count and every later match. A request belongs to at most one case of a watch: after you resolve the case, the count starts again. It also starts again when you enable or pause the watch, or set it to observe only. An enabled watch pages when the requests since the enabling reach the count.

One app can have several watches on the same operation and caller when their outcomes differ. `any` covers every outcome, so it stands alone. The detector refuses a second watch on the same operation and caller when their outcomes overlap. A different count does not change that.

It does not compare a watch for every caller with a watch for one caller. Both can exist on the same operation, and one request of that caller can match both. With a count of 1, such a request opens two cases. It also sends two pages when both watches are enabled.

## Check, add, test and enable

1. **Check the file.** This needs no token, no detector and no network:

   ```sh
   nightwatch watch check watch.json
   ```

   It says in one sentence what the watch matches, what opens a case and what a question may cost. An invalid file gives an error that names the field, and exit code 1. To check that `notify` names a route that exists, add `-notifier-config deploy/notifier.json`, or `deploy/notifier.example.json` while you have no file of your own. A file from `-save-watch` also needs `-app` and `-environment`.

   The check cannot know which routes your feed approved. It knows what your logs hold only when you [give it a log export](#try-it-on-a-log-export).

2. **Approve the route.** The paired feed must have approved the route template. It never stores a request on another route in a form that a watch can match, and `watch add` refuses such a watch. To approve one more route, [pair the feed again](deploy.md#pair-a-live-feed) with the complete list of templates in `-routes`.

3. **Add the watch.** On the computer that ran setup, run

   ```sh
   nightwatch watch add watch.json
   ```

   The preview says how often the rule would have matched so far. Read its Feed line: "No observation of ... yet" can mean a wrong name in `scope`. The detector does not know which routes the notifier has, so `watch add` accepts an unknown name in `notify`. Step 5 finds it.

4. **Send a request that matches.** The watch starts in observe-only mode: a match opens a case, and nothing pages. Requests from before the watch never match. For another test, resolve the case first, because later matches join an open case and start no second investigation.

5. **Send a test page, then enable the watch.**

   ```sh
   nightwatch watch test W-1
   nightwatch watch enable W-1
   ```

   The first command goes to the route in `notify`, or to the one that you pass with `-route`. The name in `notify` approves nothing: only an accepted test page lets you enable the watch.

[Run Nightwatch day to day](operate.md#watches) explains the rest: who gets the pages, held pages, case files, pause and disconnect. It also shows how Nightwatch [checks that a watch can still see a match](operate.md#check-that-a-watch-can-still-see-a-match).

### Try it on a log export

With `-log`, the check also runs the rule over a log export, before any deployment. It shows when a case would have opened, and how your count compares with your traffic. Everything stays on your computer. This example runs in a fresh checkout:

```sh
go run ./cmd/nightwatch watch check fixtures/guest-list-watch.json -log fixtures/guest-api.jsonl
```

```text
Export     24 requests on 8 days, 2026-12-21 03:41:05 UTC to 2026-12-28 03:41:15 UTC.
Matches    16 successful requests.
Busiest    2 within 10 minutes, at 2026-12-21 03:41:15 UTC. Your count is 1.
Case       The first would open at 2026-12-21 03:41:10 UTC. Later matches join it until you resolve it.
Days       A case could open on 8 of the 8 days.
```

Compare `Busiest` with your count. It is the largest number of matches within the time of the rule. With a count of 1, the trial uses 10 minutes. `Days` counts UTC days and not cases, because later matches join an open case.

When nothing matches, the trial says why, if the export shows it. For a route that does not occur, it lists the nearest ones. It never names another caller. Without approved routes, a nearest route can hold a customer name if your app logs one.

A valid file gives exit code 0, also when nothing matches. An export or a mapping that Nightwatch cannot use gives exit code 1.

The trial needs to know which fields of your log lines to read. It finds them itself when every caller counts and your app logs the route template. For one caller, or for raw URLs, you approve a mapping first. The check then stops and prints the command that makes one. Run it, and pass the file:

```sh
nightwatch watch check watch.json -log api.jsonl -mapping mapping.json
```

If Nightwatch finds no caller field, name it in the mapping yourself: in `credential_ref` and in `trusted_fields`.

The trial knows only what the export holds. `fly logs` returns about 100 recent lines, so a rare request is probably not among them. Use an export of several days from your log store if you have one. [Investigate a log export](investigate.md#what-it-reads) lists the formats. If the lines name no app, the trial takes them as the logs of the app in `scope`.

## The investigation

When a watch with a question opens a case, the AI investigator answers the question from the request logs. The detector checks every number in the answer. Put no secret and no customer data in the question, because it goes to the model provider with bounded facts from the logs.

To change the question of a watch that you already have, or to take it away:

```sh
nightwatch watch question W-1 "Is this read new for the thumbnail worker?"
nightwatch watch question W-1 -remove
```

A case that is open keeps the question that it opened with.

### When the answer comes

The investigation starts when the minute of the match is over (with a count, the match that reached it) and the detector's `lateness` has passed, which is 10 seconds by default. The case page then shows the question, the queries that the investigator chose, its answer with links to the evidence, and what the detector checked.

The page never waits for the answer. An enabled watch pages at the match. After the investigation, the same recipients get one update with the watch's name, a fixed sentence and the detector's count. With a count, the update says instead that the watch reached it, such as "The watch reached its count of 5 denied requests within 10 minutes." Only the page gives the number of requests at that time, which can be higher. The update waits while the page can still go out, and it goes out when the page has failed for good. It holds no text of the model. The update follows the approval of the case's page, so a change of recipients holds it too.

An observe-only watch stores the answer in the case and sends nothing. If the detector restarts while the investigator still works, the answer can come later by up to the job deadline plus 30 seconds. The case then shows that the next attempt is due, and nothing hangs.

### What the investigator sees

The investigator works from a copy of at most 2,000 requests, which the detector takes once per case:

- The periods are the minute of the first match (with a count, of the match that reached it), the hour before it, and the 61 minutes that end at the same clock time on each of the 7 days before.
- As far as the limit allows, the copy holds every request for the watched operation, and every other request of the callers that matched (with a count, of every caller whose requests reached it). An operation that you did not approve shows only as "other".
- The copy takes the requests for the watched operation first: those of the minute, and then those of the other periods. Other requests of the callers fill what is left, so a busy caller does not hide whether the match is new.
- The model sees times, counts, approved operations, outcomes, statuses and regions. It sees callers and tenants as refs such as C1 and T1, and it never sees a record ID. The case page shows you the real names.
- Beside each finding, the case page and the case file show the query that it cites and the largest groups of its answer. Compare the two: the detector can check that a number is real, but not that the sentence uses it for the right thing.
- A period with a gap in the feed counts as partial. The investigator calls something new only when at least 3 earlier periods are complete, so a feed that you paired today cannot say much yet.

The answer is one of three: the match needs attention, it fits the earlier use, or the logs cannot tell. The logs show requests, not reasons, so expect facts that narrow the question down. Before you see an answer, the detector computes each query again from its own copy. If one number differs, it rejects the report and shows a rule-based one. No answer closes a case.

### What it costs

One watch starts at most 10 investigations in one UTC day, and all watches together at most 20. After that, cases open and page as before, and each one says which limit stopped its investigation.

One run of an investigation spends at most `cost_cap_usd` of the investigator's config, which is $1.00 by default. A run that fails or is lost can start again, up to 3 runs. So the worst case with the default is $30.00 per watch and $60.00 for all watches in one day. In rules-only mode, a question starts nothing.

## What a watch cannot do

| You want | What to do instead |
| --- | --- |
| A wildcard, such as every `DELETE` or `/v1/customers/*` | Write one file for each operation. A `*` in a path is plain text: `watch check` accepts `GET /v1/customers/*` with a warning and exit code 0. `DELETE *` has no path, so it is an error. |
| A count for each caller on its own | Write one file for each `credential_ref`. With `route_only`, all callers count together. |
| Only callers that are new to the operation | The [learned baseline](usual.md) opens a case when a new caller succeeds on a familiar operation. It needs three earlier windows that the feed fully observed. Nothing does this for refusals or errors. |
| "Far more than usual" in place of a fixed number | The learned baseline opens a case for a surge of successful requests: 10 times the usual number, and at least 500 in a window of 10 minutes. A jump from 5 to 60 opens nothing. You can lower that floor, `surge_floor`, in the feed's [`baseline` section](usual.md#settings). Nothing does this for refusals or errors, except for failed sign-ins. |
| A number of rows or records in one answer | A watch reads no row counts. The baseline compares how many distinct records one caller reads in a window, not in one answer. It needs record refs in your logs, and at least 50 records by default. |
| A time of day, such as only at night | No rule does this. A watch works at every hour. |
| A database query, a background job or a file access | A watch sees only what the app logs as a request. |
| More than 1000 requests, or a time over 60 minutes | Nothing does this. For successful requests, the surge check of the baseline may help. For refusals and errors, use the longest time and a lower count. |

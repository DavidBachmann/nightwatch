# Reference

Look up the record formats, the evidence tools, the limits, the HTTP routes and the case states of Nightwatch here. [How Nightwatch works](design.md) explains the ideas behind them.

- [Intake contract](#intake-contract): what an app, a gateway or a scheduler can send
- [Evidence tools](#evidence-tools): what the AI can query
- [Recipes](#recipes): the limits of each investigation
- [HTTP routes](#http-routes)
- [States](#states): cases, held pages and actions
- [Confidence levels](#confidence-levels) and [rule mapping](#rule-mapping)
- [Egress policies of the Sprites](#egress-policies-of-the-sprites): how setup writes them and how the doctor checks them

A **ref** is a short name for one thing, such as a credential, a request or a record. Choose refs that hold no secret and no personal data.

## Intake contract

A [paired log feed](deploy.md#pair-a-live-feed) needs none of this. These formats are for an app that posts records itself.

Every intake route takes JSON with a bearer token and refuses unknown fields. A body holds at most 1 MiB, a text field at most 256 bytes. A time is RFC 3339 and may run at most 5 minutes ahead of the server. One bad record refuses the whole batch.

### Request events

`POST /v1/events` on the Detector takes 1 to 1,000 events. The token decides the source and the kinds that it may send.

```json
{
  "events": [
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
  ]
}
```

| Field | Rule |
| --- | --- |
| `schema` | `1` |
| `source` | The name that belongs to the token |
| `event_id` | Unique for the source. A repeat counts as a duplicate. |
| `kind` | `read.completed` or `heartbeat`. A heartbeat needs only the fields above `integration_ref`. |
| `outcome` | Only `success` counts as a read |
| `operation` | Optional. A case with one read that names it gets the access investigation. |

The answer is 202 with `accepted` and `duplicates`, after the batch is stored. The Detector counts reads by credential and UTC minute. It waits 10 seconds for late events (`lateness`) before it applies the rules.

### Response receipts

`POST /v1/receipts` on the evidence service takes `{"receipts": [...]}` with 1 to 1,000 receipts. A receipt says what the app returned for one request.

| Field | Rule |
| --- | --- |
| `request_ref`, `credential_ref`, `integration_ref`, `region_ref`, `outcome`, `observed_at` | Required |
| `record_refs` | The records that the app returned, at most 10,000. `null` when the app cannot list them. |
| `row_count` | Optional. The number of rows. It must match `record_refs` when both are set. |

Without record refs, Nightwatch can count rows but not distinct records. It says so in the report.

### Session records

`POST /v1/sessions` on the evidence service takes the sessions that sign-ins started and the requests that they made. The source needs a `sessions` block in the evidence config, which binds it to one service and environment.

| Field | Content |
| --- | --- |
| `sessions[]` | `session_ref`, `account_ref`, `request_ref` of the sign-in, `region_ref`, `started_at` |
| `requests[]` | `session_ref`, `request_ref`, `operation`, `status`, `outcome`, `observed_at`, `row_count`, `record_refs` |
| `delivered_from`, `delivered_through` | The app has sent every session record between these times. Set both or neither. |
| `clean_end` | `true` on the last batch of a planned stop. The app took no request after `delivered_through`. |

A `session_ref` is `sess-` and 16 lowercase hex characters. It must not be the session's secret token.

The two delivery times let Nightwatch tell "no sessions" from "records are missing". Send them also when nothing happened, as a heartbeat. The demo app does so after 30 quiet seconds. Start a new `delivered_from` when the app starts or loses a record. Nightwatch joins two runs when the first has a clean end and the next starts at most 10 minutes later. Any other break makes the coverage partial.

### Signed records

These records go to the evidence service in a DSSE envelope with an Ed25519 signature. The evidence service holds only the public key. The [receipt package](../internal/receipt/doc.go) defines the exact bytes.

| Record | Route | It states | Signed by |
| --- | --- | --- | --- |
| Job receipt | `POST /v1/scheduler/receipts` | One approved job, its credential and data scope, and the exact requests it made. `coverage_through` says up to when every approved job is reported. | Scheduler key |
| Job record | `POST /v1/scheduler/jobs` | One worker job, the identity it runs as and the upload that created it | Scheduler key |
| Change record | `POST /v1/changes` | A handover of a credential to a new owner, a release or a checkpoint, with a sequence number | A separate key for changes |

The payload types are `application/vnd.nightwatch.job-receipt+json`, `application/vnd.nightwatch.job-record+json` and `application/vnd.nightwatch.change-record+json`.

An API gateway can also post its own request records, without a signature, to `POST /v1/gateway/records`. Each has the installation, environment, service, request, credential, identity, operation and time, and the job that the gateway attached. A batch holds at most 1,000.

## Evidence tools

The Investigator calls `POST /v1/tools/{tool}` on the evidence service with its case grant as the bearer token. The credential, the allowed tools and the outer time window come from the grant and the case. An argument cannot widen them. A window that is too long is cut to the grant's window, with the gap `window_clamped`.

```json
{
  "case_id": "NW-42",
  "args": {"window_start": "2026-12-27T03:41:00Z", "window_end": "2026-12-27T03:42:00Z"}
}
```

Every answer has the same frame. This is an answer of `match_jobs`:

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

| Field | Values |
| --- | --- |
| `status` | `ok`, `missing` (no such evidence), `denied`, `ambiguous`, `timeout` or `invalid` |
| `coverage` | `complete`, `partial`, `none` or `not_applicable` |
| `truncated` | `true` when a list was cut. A list of refs holds at most 20. |
| `gaps` | What the answer lacks, each with a fixed code and text |

The refs in an answer belong to one case. `J1` is a job, `R1` a region, `A1` an advisory, `D1` a release, `Q1` a request, `W1` a worker job, `U1` an upload, `O1` an operation, `H1` a handover and `P1` an owner. Only the Detector can read the real values, with its own token.

A grant allows 20 calls by default (`grant_call_budget`). The evidence service refuses a grant with more than an hour left (`max_grant_lifetime`). A query may take 10 seconds.

### Surge, access and triage tools

A "window" is `window_start` and `window_end`.

| Tool | Arguments | Answer |
| --- | --- | --- |
| `match_jobs` | Window | How many requests signed job receipts cover, how many they do not, and up to when the scheduler has reported |
| `compare_activity` | Window | Requests and regions, observed and expected, and the first request from a new region |
| `summarize_exposure` | Window | Distinct records, rows, duplicate rows and how they were counted |
| `check_advisory` | Window | Whether a provider notice that you stored covers the window, and whether it came before it. Never its text. |
| `compare_response_shape` | Window | Successful responses by the number of rows they returned, against the window before. It covers every route of the credential. |
| `get_deployment` | `at`, a time | Releases in the grant window, and the age of the release that was live |
| `get_identity_history` | None | Age and status of the credential, its scope changes and its last rotation |
| `link_request` | Window | The job and the upload behind the one request of the case, or why there is no link |
| `job_activity` | `job_ref` of the linked job | What that job accessed, by operation. It checks the link again first. |
| `ownership_history` | Window | Signed handovers of the credential |

`get_deployment` and `get_identity_history` read the demo's sample files today. Without a source, a tool answers `missing` with `source_not_configured`, and `match_jobs` with `job_source_not_connected`.

`link_request` needs exactly one gateway record and one job record that agree on the request, the credential, the operation and the identity. The gateway's time must be within 60 seconds of the response receipt. The scheduler must have created the job no later than 5 seconds after the request. A name or a similar time never makes a link.

The first `ownership_history` call never waits. A repeated call after a partial answer waits up to 30 seconds for missing records. The setting is `history_wait`: at most `60s`, and `0s` turns it off.

### Sign-in tools

Only a case about failed sign-ins can use these. They read the sessions of one source, the one that the config binds to the case's app.

| Tool | Arguments | Answer |
| --- | --- | --- |
| `sessions_started` | Optional `filter`: `all`, `new_operation` or `new_or_unknown` | How many sessions started in the case window, and the first 20. For each: the account, its number of earlier sessions, the requests so far, and whether it used an operation that is new for the account. |
| `session_activity` | `session_ref` from that list | Every request of the session so far, by operation: outcomes, rows, distinct records, and whether the operation is new for the account |

"New for the account" is `yes` only when the records cover the account's whole earlier history. Otherwise it is `unknown`.

| Gap | Meaning |
| --- | --- |
| `session_source_not_bound` | No source is configured for this app |
| `session_source_silent` | No delivery time reaches the window |
| `session_records_behind` | The records end inside the window |
| `session_delivery_interrupted` | The app restarted without a clean end, or lost records |
| `new_operation_unknown` | The history cannot say whether an operation is new |

### Watch tools

Only a case that a watch opened can use these, and it can use no other tool. They answer from the case's copy of at most 2,000 requests.

| Tool | Arguments | Answer |
| --- | --- | --- |
| `compare_periods` | `group_by`, optional `filter` | The requests of each group in every period, and whether the group is new |
| `summarize_requests` | `period`, `group_by`, optional `filter` | The 20 largest groups of one period, with requests, distinct records, rows, and first and last time |

- `period` is `P0` to `P8`. P0 is the minute of the match, and P1 is the hour before it. P2 to P8 are the same time on the seven days before.
- `group_by` is `operation`, `caller`, `outcome`, `status`, `region` or `tenant`.
- `filter` takes an `operation`, a `caller` such as `C1`, and an `outcome` of `success`, `denied`, `client_error` or `server_error`.
- A group is new when P0 has it, no earlier period does and at least three earlier periods are complete.
- `none` means that the logs do not hold the value. `other` hides a value, such as a route that you did not approve.

## Recipes

| Recipe | Tools that it offers | Model calls | Queries | Must answer before a report |
| --- | --- | --- | --- | --- |
| `integration-activity.v1` | `match_jobs`, `compare_activity`, `summarize_exposure`, `check_advisory`, `get_deployment`, `get_identity_history`, `compare_response_shape` | 5 | 12 | The first four. The first two come before any other query. |
| `access.v1` | `link_request`, `job_activity`, `compare_activity`, `ownership_history` | 5 | 8 | `link_request`, before any other query |
| `sign-in.v1` | `sessions_started`, `session_activity` | 5 | 7, with at most 4 of `session_activity` | `sessions_started`, before any other query |
| `watch.v1` | `compare_periods`, `summarize_requests` | 6 | 10 | `compare_periods` |
| `integration-triage.v1` | `compare_activity`, `match_jobs` | 2 | 1 | None |

| Limit | Value |
| --- | --- |
| Time for one job | 300 seconds at most (`investigator.deadline`). During a hold, the time until 10 seconds before the last receipt check. |
| Cost of one run | $1.00 by default (`cost_cap_usd`) |
| One model call | 100 seconds, with two retries when the provider is overloaded |
| Rejected reports | One repair, except for the triage |
| Tries of one job | 3 |
| Jobs at once | 4, of which at most 2 for watches |
| Investigations of watches in a UTC day | 10 for one watch, 20 for all |

### Assessments

| Recipe | A report says one of these |
| --- | --- |
| Surge | `suspected_misuse`, `attributed_to_approved_job`, `insufficient_evidence`, `no_issue_observed` |
| Access | `linked_unexpected_access`, `unlinked_unexpected_access` |
| Sign-in | `possible_account_takeover`, `no_unusual_session_activity`, `session_activity_unknown` |
| Watch | `needs_attention`, `matches_history`, `cannot_tell` |
| Triage | `observe`, `escalate`, `insufficient_evidence` |

## HTTP routes

No service has a public port except the Sprites, whose URLs need a Sprites token. Every route except a health check authenticates its caller.

### Detector intake, port 8080

| Route | Caller | Success |
| --- | --- | --- |
| `POST /v1/events` | An event source, with its token | 202 with `accepted` and `duplicates` |
| `GET /healthz` | Anyone on the private network | 200 with the last posted event, the oldest waiting page, failed and held deliveries, and credentials without a baseline |

### Detector operator API, port 8081

Reach it through [`fly proxy`](operate.md#open-the-case-page). The API takes the operator token as a bearer token. A body holds at most 4 KiB, except for a history import. The optional `actor` in a body goes into the audit log.

| Route | Purpose | Success |
| --- | --- | --- |
| `GET /v1/incidents` | List the cases, newest first | 200 |
| `GET /v1/incidents/{id}` | Read one case | 200 |
| `POST /v1/incidents/{id}/acknowledgements` | Record that you saw it | 201, or 200 for a repeat |
| `POST /v1/incidents/{id}/resolution` | Close it, with a `reason` of at most 500 characters | 200 |
| `POST /v1/incidents/{id}/containment/approval` | Approve the offered action. `credential_ref` must name the target that you reviewed. | 200 with the approval ID and its expiry |
| `POST /v1/incidents/{id}/containment/cancellation` | Withdraw the offer | 200 |
| `POST /v1/test-page`, `GET /v1/test-page/{id}` | Send a test page and read its receipt | 202, 200 |
| `GET /v1/watches`, `POST /v1/watches` | List the watches, or add one | 200, 201 |
| `POST /v1/watches/preview` | Show how often a rule would have matched | 200 |
| `POST /v1/watches/{id}/test-page` | Send a test page to a `route` | 202 |
| `POST /v1/watches/{id}/mode` | Set `observe_only`, `enabled` or `paused` | 200 |
| `POST /v1/watches/{id}/question` | Change the question, or remove it with an empty one | 200 |
| `POST /v1/watches/{id}/case-files` | Approve the email recipients of its case files | 200 |
| `POST /v1/watches/{id}/release` | Send held `pages`, `case_files` or `notices` | 200 |
| `POST /v1/watches/{id}/disconnection` | Remove the watch | 200 |
| `GET /v1/coverage` | Read the state and the gaps of each feed | 200 |
| `POST /v1/feeds/{name}/history` | Import a feed's history | 201 |

The browser pages are `/`, `/cases`, `/cases/{id}`, `/live`, `/coverage` and `/protection`. They need a session from `/sign-in`, which lasts 12 hours, or HTTP Basic with the token as the password. A form on a page works only with a session, from the Detector's own origin and with a form token.

### Sprites, port 8080

Each request needs the Sprites token and the Detector's signature. `GET /healthz` needs only access to the Sprite.

| Sprite | Route | Purpose |
| --- | --- | --- |
| Investigator | `POST /v1/jobs/run` | Run one job. The answer is the result. |
| Notifier | `POST /v1/deliver` | Send one message, with an `Idempotency-Key` |
| Notifier | `POST /v1/export` | Email one case file, with an `Idempotency-Key` |
| Notifier | `POST /v1/archive` | Store the PDF of a case or the weekly report in the [archive](archive.md), with an `Idempotency-Key` |
| Notifier | `POST /v1/questions` | Read the new questions in the Slack thread of a case. Only with [questions](connectors.md#questions-in-the-slack-thread) on. |
| Notifier | `POST /v1/answers` | Post an answer in that thread, with an `Idempotency-Key`. Only with questions on. |
| Notifier | `POST /v1/recipients/check` | Check that a watch's approved recipients are still current |
| Responder | `POST /v1/actions/run` | Forward one signed action. The answer is accepted, refused or unknown. |

### Admin port of an app, port 8081

The demo app has this port when containment is on. Each body is an action that the Detector signed for this app. An app of your own needs the same routes to support actions.

| Route | Action | Success |
| --- | --- | --- |
| `POST /v1/actions/revoke` | `revoke_credential` | 200 with `revoked` or `already_revoked` |
| `POST /v1/actions/invalidate` | `invalidate_session` | 200 with `invalidated` or `already_invalidated` |
| `POST /v1/actions/reset` | `reset_account` | 200 with `reset` or `already_reset` |
| `POST /v1/actions/state` | Any of the three | 200 with the state of the target. It does not use up the approval. |

### Evidence service, port 8080

Call it at `http://<prefix>-evidence.flycast:8080`. Its Machine sleeps when nobody calls it, and only this address starts it. The first answer can take a few seconds.

| Route | Caller | Purpose |
| --- | --- | --- |
| `POST /v1/tools/{tool}` | Investigator, with a case grant | [Query evidence](#evidence-tools) |
| `POST /v1/cases/{case_id}/signals` | Detector | Register a case. The answer names its first evidence, E1. |
| `PUT /v1/cases/{case_id}/request-set` | Detector | Store the request copy of a watch case, at most 900 KiB. 204, and 409 for a different copy. |
| `POST /v1/cases/{case_id}/request-check` | Detector | Count how many of the given requests have a response receipt and a signed job receipt |
| `POST /v1/cases/{case_id}/link-check` | Detector | Decide the link of the case's request again |
| `GET /v1/cases/{case_id}/evidence` | Detector | Read all evidence of a case, with the real values |
| `GET /v1/cases/{case_id}/evidence/{evidence_id}` | Detector | Read one piece of evidence |
| `POST /v1/advisories` | Detector | Store a provider notice |
| `GET /v1/health` | Detector | Read the time of the newest receipt and of the scheduler's coverage |
| `GET /v1/session-source` | Detector | Read the state of an app's session records, by `service` and `environment` |
| `POST /v1/receipts`, `POST /v1/sessions` | A receipt source | [Send receipts](#response-receipts) or [session records](#session-records) |
| `POST /v1/scheduler/receipts`, `POST /v1/scheduler/jobs` | Scheduler | [Send signed records](#signed-records) |
| `POST /v1/gateway/records` | Gateway | Send request records |
| `POST /v1/changes` | Change source | Send signed change records |
| `GET /healthz` | Anyone on the private network | 200 while the database answers |

### Error codes

| Status | Meaning |
| --- | --- |
| 400 | The body is not valid JSON |
| 401 | The token or the signature is missing or wrong |
| 403 | The caller may not do this. A refused case grant gets 403 too. |
| 404 | No such case, watch, tool or target. The scheduler routes answer `job_source_not_connected` without a scheduler. |
| 409 | A conflict: the case is already resolved, the approval is used, another copy exists or the same request is still running |
| 413 | The body or the batch is too large |
| 422 | A field is missing, unknown or invalid |
| 502 | The mail or chat provider refused the message |
| 503 | The database or a connector is not available. Nothing was accepted. |

## States

### Case

| State | Meaning |
| --- | --- |
| `detected` | A watch matched. No investigation runs. |
| `triaging` | The quick triage is due or runs |
| `investigating` | An investigation is due or runs |
| `reported` | A checked answer is there, and nothing in it demands a person |
| `needs_human` | A person must look: misuse is suspected, the evidence is not enough, the job failed or no investigation can run |
| `resolved` | A person closed the case, or the Detector dropped its page as approved work |

A case moves from `triaging` or `investigating` to `reported` or `needs_human`. Any open case can go to `resolved`, and a resolved case never opens again. An access or sign-in case always ends in `needs_human`. An acknowledgement is recorded beside the state and does not change it.

### First page of a surge

| State | Meaning |
| --- | --- |
| `held` | It waits for a job receipt, until `triage_deadline` (`2m` by default, at most `10m`) |
| `released` | It goes out like any other page |
| `dropped` | Approved, signed work explains every request. It never goes out. |

With a deadline under 40 seconds, the last check comes an eighth of the deadline before the end instead of 5 seconds. `triage_mode` set to `rules_only` keeps the same times and runs no investigation for a held page.

### Message

A message is `pending`, `accepted` by the provider, or `failed` after its last attempt. The defaults are 10 attempts with waits from `2s` to `60s` (`max_attempts`, `retry_base`, `retry_cap`).

### Approved action

| State | Meaning |
| --- | --- |
| `proposed` | The case offers it. Nobody has approved it. |
| `approved` | It waits to run, for at most 5 minutes |
| `running` | The Responder has it |
| `done` | The app accepted it. This is not proof of the effect. |
| `failed` | The app refused it, or the outcome is unknown |
| `cancelled` | A person withdrew it |

The effect has its own state: `pending`, `verified`, `unverified` or `failed`, from the Detector's count in the logs.

## Confidence levels

Code gives a surge report one level. When two rules apply, the lower level wins.

| Level | Rule |
| --- | --- |
| Low | The report cannot settle the case, or the scheduler has not reported the whole window, or the evidence holds fewer requests than the signal counted |
| Medium | None of the above, but a supporting check is missing or partial, or the evidence holds more requests than the signal counted. Also when approved jobs explain only a part of the extra traffic. |
| High | The scheduler has reported the whole window, the counts match and every supporting check answered in full. Today, only the demo has the sources for this level. |

Without a scheduler, the level is always low.

## Rule mapping

The rules for posted events name the MITRE ATT&CK techniques that they look for. The case page shows them. They describe the rule, not a finding about the case.

| Rule | Techniques |
| --- | --- |
| Read surge | T1550.001 Use Alternate Authentication Material: Application Access Token, T1119 Automated Collection |
| New region | T1550.001 Use Alternate Authentication Material: Application Access Token |

## Egress policies of the Sprites

[The connectors guide](connectors.md#egress-policy) shows the rules of each Sprite.

**How setup writes them.** The first rules restart the Sprite. After each write, setup wakes the Sprite and waits up to 90 seconds until it runs. It then reads the policy back, and stops if the Sprites API holds other rules. `deploy/generated/setup-state.json` records the rules that setup wrote, so that a later run knows them as its own. On a host that cannot suspend a Sprite with a policy, the Sprite stops when it sleeps, and its services start again at the next wake.

**How a refused request looks.** A domain that the policy does not allow does not resolve inside the Sprite. An allowed domain that a method or path rule denies gets HTTP 403 with the header `x-sprite-egress-error: policy_denied`.

**What the doctor checks:**

| Check | Where it runs | Passes when | Fails when |
| --- | --- | --- | --- |
| `egress policy of <sprite>` | Your computer | The Sprites API shows exactly the rules of that Sprite | The Sprite has no rules or other rules, or the API gives no policy |
| `no public egress` | Inside each Sprite | `example.com` does not resolve, and `GET https://1.1.1.1/` fails or gets the egress proxy's refusal | `example.com` resolves, or `https://1.1.1.1/` answers without the proxy's header |
| `gateway through egress policy` | Inside the investigator and the notifier | Each of the Sprite's own connectors answers through the gateway | The request does not get out, or the egress proxy refuses it |

A timeout or a temporary DNS error proves nothing, so `no public egress` then warns. The check `egress policy of <sprite>` reads the stored policy and settles it. A gateway answer of HTTP 500 or more also warns, because the request got out and the gateway or the provider failed.

## Where data stays

Nightwatch deletes nothing on a schedule.

| Data | Stored on | Leaves your Fly organization? |
| --- | --- | --- |
| Request records and posted events | Detector volume | No. The model gets counts and [the fields listed here](design.md#what-the-model-provider-receives). |
| Cases, reports and the audit log | Detector volume | Messages with fixed texts, and the case file when you resolve a case. With an archive, also a PDF of every case |
| Evidence and its audit log | Evidence service volume | Only the version without private values |
| Request copies of watch cases, with real callers and record refs | Detector and evidence service volumes | Only counts, times, operations and regions |
| Finished results, for 24 hours | Investigator Sprite | No |

Triggers in both databases refuse a change or a deletion in the audit log. The evidence tables have the same protection. Whoever controls the volume can still replace the file.

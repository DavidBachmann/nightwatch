# Simulate Nightwatch on one machine

`nightwatch simulate` runs the whole system on your laptop. You need Go and a clone of this repository. You do not need a Fly.io account, Sprites or an internet connection.

```sh
go run ./cmd/nightwatch simulate
```

The command runs eight scenarios and takes about a minute, most of it waiting for a late receipt. It prints each case as the on-call person would see it, closes the case, and then prints a scorecard.

## What runs

Each scenario starts a fresh installation in a temporary directory, with new keys and tokens that exist only in memory:

- the evidence service, with the demo credential, its baseline and its identity and deployment history, and the upload worker's credential with a gateway;
- Watchman, with intake, the rules, the page outbox, the dispatcher and the operator API;
- the investigator, which calls the evidence service with the case grant that Watchman mints;
- the notifier, which sends every email to a local stand-in for Resend. The stand-in answers as Resend does and keeps each email, so the output can show it. Nothing is sent.

Every service listens on a loopback address and checks the same signatures and tokens as in production. The command removes the directory when the scenario ends.

The traffic is one minute of the live demo, three minutes in the past, so Watchman closes the window at once. The approved sync job makes 12 requests and the scheduler signs a receipt for them. A crawl from fly-fra, fly-sin and fly-sjc makes 847 requests: it reads all 84,291 records and reads 4 pages twice. The fictional provider advisory overlaps the minute. The events reach Watchman, and the response receipts and scheduler receipts reach the evidence service, through their real HTTP APIs.

## Checks on every run

The first six scenarios open a critical case. Watchman holds its first page for triage, for the 2-minute triage deadline at most, and the investigator starts at once. Watchman drops the page only when its check accepts the model's report, the report attributes the activity to an approved job, and Watchman's own check finds a response receipt and a signed job receipt for every request of the case, by request ref. Anything else releases the page at once, with the checked finding when there is one. So every run must either page within the deadline or send no page for a checked explanation. The command checks this on every run.

Watchman also records what a fixed rule would have done, twice: at detection, and at the decision after the same wait as the investigator. A rule that waits gets the same receipts as the agent, so a benefit from waiting alone counts for the rule.

When Watchman explained the activity, it has resolved the case itself and sent no email, so the command closes nothing. Otherwise, after the report, the command resolves the case through the operator API, as an operator would, with a fixed reason. Watchman queues the case file, and the notifier emails it. The command waits up to 30 seconds for this case-closed email. The email must carry exactly one attachment, `NW-42.md`. The file must start with the case heading and hold the reason.

A run that fails either check is wrong, whatever its outcome.

## The scenarios

| Scenario | Traffic | Expected outcome |
| --- | --- | --- |
| `attack` | The crawl, with no approved job behind it. | `suspected_misuse`, human review. 12 requests match the sync job, 847 match nothing. The page goes out at once with the finding. |
| `control` | The same crawl, with a signed backfill receipt that lists every crawl request. | `attributed_to_approved_job`, reported. No page: Watchman explains the activity and resolves the case, which says why. |
| `model-off` | The attack, while every model call fails. | `suspected_misuse`, human review, from the rule-based report. The page goes out at once with that finding. |
| `investigator-down` | The attack, while the investigator Sprite answers 503 and never wakes. | No report. The page goes out at once with its first text. |
| `late-receipt` | The control, but the backfill receipt reaches the evidence service only after Watchman recorded the investigator's answer, and 30 seconds after detection at the earliest. | The investigator answers without the receipt: `suspected_misuse`, and the page goes out. A fixed rule pages at detection and at the decision too. |
| `late-receipt-rules-only` | The same traffic, with Watchman in rules-only mode: its own check decides, and no Expert runs. The receipt arrives after the rule's check at detection, and 30 seconds after detection at the earliest. | No page. The rule checks again at the larger of 5 seconds and the deadline divided by 12, so every 10 seconds with the 2-minute deadline, and drops the page at the first check after the receipt. |
| `upload-worker` | One guest read by the thumbnail worker's credential, from a region outside its baseline. The read event names its operation. The gateway attaches job 2 to the read, and signed job records say that upload 1 and upload 2 created job 1 and job 2 in the same second. | `linked_unexpected_access`, human review. The investigator calls `link_request`, then `job_activity`. Watchman's own link check finds the same job, and the page goes out with the linked finding: the cause stays unknown. |
| `upload-worker-unlinked` | The same read after the gateway lost its record of it. No change source is connected. | `unlinked_unexpected_access`, human review. The investigator calls `link_request`, `compare_activity` over the approved interval, then `ownership_history`, which answers `source_not_configured`. The focus stays `missing_evidence`, and the page names the missing evidence, `link_missing`. |

The late receipt waits for an event in the case, not for the clock alone, so a slow run gets the same order of events as a fast one. The two late-receipt scenarios show what waiting alone buys. The rule that waits sends no page, and the agent that decided early pages approved work: a false alarm. The rule wins this scenario, and the scorecard says so.

The two upload-worker scenarios open a moderate case with one read. Today Watchman's region rule opens it; a later baseline will open it from a new caller on the route. A case with exactly one read that names its operation gets the access investigation, and an access report never explains a case away, so its page always goes out. No fixed rule decides these cases, so their rule columns stay empty.

Choose one with `-scenario` and its name. The variants of the handover experiment below run with `-scenario variants`, or one at a time by name.

## The handover experiment

The experiment asks one question: does the investigator make a choice that depends on the evidence and changes what Jón must do? Each variant changes one fact of the unlinked upload-worker story. In the base story the read comes from fly-ams, outside the baseline, and the gateway lost its record of it. In the hour before, the worker's jobs ran from fly-iad until minute -22 and from fly-ams from minute -18. A change source signs the credential's handovers and checkpoints.

Two policies play the investigator. With `-model scripted`, the owner's flowchart plays the model: `link_request`; with a link, `job_activity`; without one, `compare_activity` over the approved interval; when that shows a region change, `ownership_history` over the same interval; when the history is not complete, a wait and one more `ownership_history`; then stop. The flowchart is `report.FlowchartNext`. Nothing in production calls it. With `-model off`, every model call fails, and the shipped fallback answers: `link_request`, then `job_activity` or `compare_activity` for the signal minute. With `-model anthropic` or `-model openrouter`, a real model chooses its own calls.

The focus is the part of the report that says what Jón reviews and from when. Code derives it from the evidence, and Watchman checks it. A run settles a manual check when Watchman's checked report answers it: the link lookup when the report cites a `link_request` result, the job scope with a `job_scope` focus, and the hour timeline and the identity lookup with a `handover` or `unexplained` focus. Review minutes are the length of the focus interval. The owner is the owner at the read, from a complete history; the skipped owner is the owner before the handover, whom Jón need not contact.

This table is the expected outcome of every variant. The same table is data in `internal/simulate/variants_test.go`, so a test fails when an outcome changes.

| Variant | Scenario | One change | Flowchart (`scripted`) | Fallback (`off`) |
| --- | --- | --- | --- | --- |
| V0 | `v0-no-handover` | No handover in the hour. | link, compare, history; `unexplained`, 61 min; 3 checks | link, compare; `missing_evidence`, 61 min; 1 check |
| V1 | `v1-handover-before` | A handover at minute -20, before the region change. | link, compare, history; `handover`, 21 min; 3 checks; owner P2, skip P1 | as V0 |
| V2 | `v2-handover-after` | A handover at minute -10, after the region change. | link, compare, history; `unexplained`, 61 min; 3 checks; owner P2 | as V0 |
| V3 | `v3-history-off` | No change source is connected. | link, compare, history (`source_not_configured`); `missing_evidence`, 61 min; 1 check | as V0 |
| V4 | `v4-no-new-region` | The evidence service's baseline already lists fly-ams. | link, compare; `missing_evidence`, 61 min; 1 check | as V0 |
| V5 | `upload-worker` | The gateway keeps its record: the read is linked. | link, job; `job_scope`, 61 min; 2 checks | the same |
| V6 | `v6-checkpoint-first` | The last checkpoint arrives before a handover at minute -20, which arrives only after the first history answer. | link, compare, history (partial), history; `handover`, 21 min; 3 checks; owner P2, skip P1 | as V0 |

Every variant pages with the same text and urgency. V0 to V4 and V6 assess `unlinked_unexpected_access` and recommend `investigate_credential_use`; V5 assesses `linked_unexpected_access`. Watchman's region rule opens every case, so in V4 Watchman's baseline differs from the evidence service's on purpose.

In V6 the first history answer has partial coverage, because a record before the checkpoint is missing. The flowchart does not rule a handover out. It waits, and the run sends the late handover once that answer is on record. Its next query finds a complete history, and the focus narrows to the handover. A report that claims no transfer before the handover arrives fails Watchman's check.

Where the flowchart ties a good model, the rule gets the credit. Today the flowchart settles more checks than the fallback in V0, V1, V2 and V6, and the same in V3, V4 and V5.

A later variant needs only a new entry in `accessVariants` and a row in this table: the hour's regions, the change records with their times and whether each arrives late, and the expected outcome.

After the main scorecard, a second table lists each access scenario: the calls, tool and model calls, cost, focus, review minutes, settled checks, owners, wasted calls, repeated refusals, the report's source and Watchman's verification, and whether the run was correct. A wasted call is an evidence call that no checked part of the report uses. A call counts as used when it is the first `link_request`, a cited or first `job_activity`, a call that the focus cites, the latest `compare_activity` or `ownership_history` over the approved interval, an earlier `ownership_history` over that interval with partial coverage when a later one completed it, or the first refused call of a tool. So in V6 the first, partial history answer counts as used: it is why the investigator asked again instead of ruling out a handover. A repeated refusal is a refused call that repeats an earlier refusal of the same tool.

For the scripted and off policies, a run must make exactly the calls in the table. A real model may choose other calls: its run is correct when the assessment, the recommendation, the focus, the settled checks, the page and Watchman's verification match.

## Optional: connect a change source

The experiment needs signed change records, and the integration that signs them is optional. Without it, `ownership_history` answers `source_not_configured`, the focus stays `missing_evidence`, and the page and the report still go out. Simulate creates the source on its own, with a fresh key in memory. To connect one in an installation:

1. Generate an Ed25519 key pair for the change source. Do not reuse the scheduler key: the evidence service refuses it.
2. Give the evidence service a token for the source and the public key, and add the block `"changes": {"token_env": "...", "public_key_env": "..."}` to its config. The `installation` field must be set.
3. Let the issuer number each credential's records from 1, sign each one in a DSSE envelope with the payload type `application/vnd.nightwatch.change-record+json`, and post it to `POST /v1/changes`. A checkpoint record says that the records so far cover every change up to its time; send one when nothing changes.

The evidence service counts a record's coverage only when every record before it has arrived. Watchman reads the result through the evidence service; it does not hold the source's key.

## Reading the output

For each scenario the command prints, in time order:

1. the moment the investigator woke, each model call, and each tool call with its evidence ID;
2. the report, the name of its author and Watchman's check of it;
3. Watchman's decision about the first page, and the late receipt when there is one;
4. each email, as it would appear;
5. the time to the page, or to the explanation without a page, against the triage deadline;
6. the fixed rule at detection and after the same wait, next to what Watchman did;
7. the case, as `nightwatch inspect` shows it;
8. one line for the case-closed email: how long after the resolution it arrived, and its attachment.

Times count from the moment Watchman accepted the events. With `-repeat`, each run is one line with the time to the page or to the explanation, both rule outcomes and the time to the case-closed email.

By default a fixed script plays the investigator's model, and the output says so. The script calls the scope tools, then the investigation tools, and writes its report from the tool results it gets back. It must pass the same checks as a model's report. No language model runs.

## Flags

| Flag | Meaning |
| --- | --- |
| `-scenario NAME` | One scenario from the tables, `variants` for V0 to V6, or `all` (default): the eight scenarios. With `-model off`, the default is the variants. |
| `-repeat N` | Run each scenario N times and print one line per run. |
| `-json` | Print the scorecard as JSON on standard output, and the rest on standard error. |
| `-out DIR` | Write the Markdown case file of every run to DIR: the attachment of the case-closed email, or the case view when the run did not get that far. |
| `-v` | Print the logs of every service on standard error. |
| `-model NAME` | `scripted` (default), `off`, `openrouter` or `anthropic`. `off` runs only the access scenarios. |
| `-expert-model ID`, `-guard-model ID` | The models for a real provider. |
| `-investigator-config PATH` | The config that holds the model prices (default `deploy/investigator.example.json`). |
| `-yes` | Do not ask before a real provider runs. |

The command exits with status 1 when a run does not reach its expected outcome or fails a check.

## The scorecard

The scorecard has one row per scenario: the runs, the expected outcome, how many runs reached it, and how often the rule-based report took over. A false alarm is a page on approved, signed work, in the control or the late-receipt scenarios. The summary line counts them over the control and late-receipt runs for Watchman with the investigator, for a fixed rule at detection and for a fixed rule after the same wait, side by side. The rules-only runs replay the late-receipt traffic, so the line counts their pages apart, as rules-only mode. A missed attack is an attack run, with or without the model, that is not flagged. The page check counts the runs that paged within the triage deadline or sent no page for a checked explanation. Then come the runs that paged, the runs in which a fixed rule would have paged at detection and after the wait, and the mean and longest time to the page or to the explanation. The last columns show the total and mean model cost from the jobs' usage.

In the JSON, each run also has `page_check`, `paged`, `page_finding`, `explained`, `page_seconds`, `explained_seconds`, `agent`, `rule_at_detection`, `rule_at_decision` and `case_file_seconds`, the time from the resolution to the case-closed email.

With the scripted model, the scorecard is the same on every run and costs nothing. CI can run it as an end-to-end test:

```sh
go run ./cmd/nightwatch simulate -repeat 3 -json > scorecard.json
```

## Real models

With `-model openrouter` or `-model anthropic`, the investigator calls the provider directly with the key in `OPENROUTER_API_KEY` or `ANTHROPIC_API_KEY`. The attack, control and late-receipt scenarios then send strict-projection evidence to that provider: counts, opaque refs and times, never records. Every job costs money, up to the cost cap in the investigator config.

Every model must have a price under `model.prices` in the investigator config, so the cost cap can hold. The command refuses a model without one. To try another model, add its price to a copy of the config:

```sh
export OPENROUTER_API_KEY=...
go run ./cmd/nightwatch simulate -model openrouter -investigator-config my-investigator.json \
  -expert-model deepseek/deepseek-v4.1-flash-1214 -guard-model deepseek/deepseek-v4.1-flash-1214
```

The command prints what it sends and the most it can cost, and asks you to type `yes`.

With a real model, `-repeat` turns the scorecard into an evaluation of that model: how often it reaches the right outcome, how often its report fails the checks, and what it costs.

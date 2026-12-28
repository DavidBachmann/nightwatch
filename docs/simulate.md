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
| `upload-worker-unlinked` | The same read after the gateway lost its record of it. | `unlinked_unexpected_access`, human review. The investigator calls `link_request`, then `compare_activity`, and the page names the missing evidence, `link_missing`. |

The late receipt waits for an event in the case, not for the clock alone, so a slow run gets the same order of events as a fast one. The two late-receipt scenarios show what waiting alone buys. The rule that waits sends no page, and the agent that decided early pages approved work: a false alarm. The rule wins this scenario, and the scorecard says so.

The two upload-worker scenarios open a moderate case with one read. Today Watchman's region rule opens it; a later baseline will open it from a new caller on the route. A case with exactly one read that names its operation gets the access investigation, and an access report never explains a case away, so its page always goes out. No fixed rule decides these cases, so their rule columns stay empty.

Choose one with `-scenario` and its name.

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
| `-scenario NAME` | One scenario from the table, or `all` (default). |
| `-repeat N` | Run each scenario N times and print one line per run. |
| `-json` | Print the scorecard as JSON on standard output, and the rest on standard error. |
| `-out DIR` | Write the Markdown case file of every run to DIR: the attachment of the case-closed email, or the case view when the run did not get that far. |
| `-v` | Print the logs of every service on standard error. |
| `-model NAME` | `scripted` (default), `openrouter` or `anthropic`. |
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

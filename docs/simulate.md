# Simulate Nightwatch on one machine

`nightwatch simulate` runs the whole system on your laptop. You need Go and a clone of this repository. You do not need a Fly.io account, Sprites or an internet connection.

```sh
go run ./cmd/nightwatch simulate
```

The command runs three scenarios and takes a few seconds. It prints each case as the on-call person would see it, closes the case, and then prints a scorecard.

## What runs

Each scenario starts a fresh installation in a temporary directory, with new keys and tokens that exist only in memory:

- the evidence service, with the demo credential, its baseline and its identity and deployment history;
- Watchman, with intake, the rules, the page outbox, the dispatcher and the operator API;
- the investigator, which calls the evidence service with the case grant that Watchman mints;
- the notifier, which sends every email to a local stand-in for Resend. The stand-in answers as Resend does and keeps each email, so the output can show it. Nothing is sent.

Every service listens on a loopback address and checks the same signatures and tokens as in production. The command removes the directory when the scenario ends.

The traffic is one minute of the live demo, three minutes in the past, so Watchman closes the window at once. The approved sync job makes 12 requests and the scheduler signs a receipt for them. A crawl from fly-ams, fly-sin and fly-gru makes 847 requests: it reads all 84,291 records and reads 4 pages twice. The fictional provider advisory overlaps the minute. The events reach Watchman, and the response receipts and scheduler receipts reach the evidence service, through their real HTTP APIs.

## Checks on every run

Every scenario opens a critical case, so every scenario pages. The first page must reach the stand-in before the first model call. Watchman holds a job until the first page of its case has an outcome: the provider accepted it, it used up its attempts, or an attempt ended without a clear answer, such as a timeout. So a slow model or a model outage never delays the page, and a notifier outage never stops the investigation. In the simulation, Watchman looks for due jobs more often than for due pages. So if Watchman stopped holding the job, the model would usually run first. The check would then fail in most runs of a normal build, but less often under the race detector, which changes the timing. The tests in `internal/cases` catch that change every time.

After the report, the command resolves the case through the operator API, as an operator would, with a fixed reason. Watchman queues the case file, and the notifier emails it. The command waits up to 30 seconds for this case-closed email. The email must carry exactly one attachment, `NW-42.md`. The file must start with the case heading and hold the reason.

A run that fails either check is wrong, whatever its outcome.

## The scenarios

| Scenario | Traffic | Expected outcome |
| --- | --- | --- |
| `attack` | The crawl, with no approved job behind it. | `suspected_misuse`, human review. 12 requests match the sync job, 847 match nothing. |
| `control` | The same crawl, with a signed backfill receipt that lists every crawl request. | `attributed_to_approved_job`, reported. The provider guidance still needs a review. |
| `model-off` | The attack, while every model call fails. | `suspected_misuse`, human review, from the rule-based report. The page goes out without the model. |

Choose one with `-scenario attack`, `-scenario control` or `-scenario model-off`.

## Reading the output

For each scenario the command prints, in time order:

1. the first page, as the email would appear;
2. the moment the investigator woke, each model call, and each tool call with its evidence ID;
3. the report, the name of its author and Watchman's check of it;
4. update 2, as the email would appear;
5. how long before the first model call the page reached the stand-in;
6. the case, as `nightwatch inspect` shows it;
7. one line for the case-closed email: how long after the resolution it arrived, and its attachment.

Times count from the moment Watchman accepted the events. With `-repeat`, each run is one line with the times to the page, to update 2 and to the case-closed email.

By default a fixed script plays the investigator's model, and the output says so. The script calls the scope tools, then the investigation tools, and writes its report from the tool results it gets back. It must pass the same checks as a model's report. No language model runs.

## Flags

| Flag | Meaning |
| --- | --- |
| `-scenario NAME` | `attack`, `control`, `model-off` or `all` (default). |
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

The scorecard has one row per scenario: the runs, the expected outcome, how many runs reached it, and how often the rule-based report took over. A false alarm is a control run flagged as misuse. A missed attack is an attack run, with or without the model, that is not flagged. The last columns show the mean and the longest time to update 2, and the total and mean model cost from the jobs' usage.

In the JSON, each run also has `page_before_model`, which is true when the page reached the stand-in before the first model call, and `case_file_seconds`, the time from the resolution to the case-closed email.

With the scripted model, the scorecard is the same on every run and costs nothing. CI can run it as an end-to-end test:

```sh
go run ./cmd/nightwatch simulate -repeat 3 -json > scorecard.json
```

## Real models

With `-model openrouter` or `-model anthropic`, the investigator calls the provider directly with the key in `OPENROUTER_API_KEY` or `ANTHROPIC_API_KEY`. The attack and control scenarios then send strict-projection evidence to that provider: counts, opaque refs and times, never records. Every job costs money, up to the cost cap in the investigator config.

Every model must have a price under `model.prices` in the investigator config, so the cost cap can hold. The command refuses a model without one. To try another model, add its price to a copy of the config:

```sh
export OPENROUTER_API_KEY=...
go run ./cmd/nightwatch simulate -model openrouter -investigator-config my-investigator.json \
  -expert-model deepseek/deepseek-v4.1-flash-1214 -guard-model deepseek/deepseek-v4.1-flash-1214
```

The command prints what it sends and the most it can cost, and asks you to type `yes`.

With a real model, `-repeat` turns the scorecard into an evaluation of that model: how often it reaches the right outcome, how often its report fails the checks, and what it costs.

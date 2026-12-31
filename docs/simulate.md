# Run Nightwatch on your laptop

`nightwatch simulate` runs the whole system on your computer with synthetic traffic, so you can watch it handle an attack. You need Go and a clone of this repository, but no Fly.io account, no Sprites and no API key.

```sh
go run ./cmd/nightwatch simulate -scenario attack
```

This takes about 20 seconds. Leave out `-scenario attack` to run all thirteen scenarios, which takes about a minute.

By default, no AI runs. A fixed script plays the investigator's model, and the output says so. The script shows that the parts work together. It does not show how well a model investigates. For that, [use a real model](#use-a-real-model) or read [the experiments](experiments.md).

## What to look for

In the attack, somebody uses an integration's credential to read all 84,291 customer records in one minute. The usual sync job makes 12 of the requests, and signed receipts prove it. The other 847 come from three regions where the job never runs.

The output shows these things, in this order:

1. **The investigation.** Each model call and each query has a time. The time counts from the moment the Detector accepted the traffic. An ID such as `E3` names a piece of evidence.
2. **The report.** Look for `suspected_misuse`, and for "12 requests matched approved jobs, 847 did not". The line above the report says that the Detector verified it.
3. **The page.** It goes out after 20 seconds, with the finding in it. The output shows the email as you would get it.
4. **The rule.** A line compares the Detector's decision with a rule that never waits.
5. **The case.** This is what `nightwatch inspect NW-42` shows an operator.
6. **The end.** The command resolves the case, and the case file arrives by email as `NW-42.md`.

After the last scenario comes [the scorecard](#read-the-scorecard).

### Why the page waits

The Detector is plain code, and it decides about every page. When a critical case opens, it holds the page for a short time, the triage deadline. In that time it looks for a signed receipt for every request. A receipt is a signed record that an approved job made the request.

If receipts explain every request, the Detector drops the page and closes the case. Otherwise the page goes out at the deadline. It goes out at once when no job history is connected, because no receipt can arrive then.

The investigator's report adds a finding to the page. It never decides whether the page goes out.

## What runs

Each scenario starts a fresh installation in a temporary directory, with new keys that exist only in memory:

- the evidence service, which holds the request history and the signed receipts
- the Detector
- the investigator
- the notifier, which sends email to a local stand-in for Resend

All of them listen only on your own computer. They use the same APIs and check the same signatures and tokens as in production. The stand-in keeps each email so that the output can show it. No email leaves your computer. The command removes the directory when the scenario ends.

Nothing here tests Fly.io, Sprites, the connectors or real email. To see those work, [deploy Nightwatch and run the demo](deploy.md#run-the-demo).

## The scenarios

Pass a name to `-scenario` to run one.

| Scenario | What happens | What should come out |
| --- | --- | --- |
| `attack` | The crawl, with no approved job behind it. | The report says `suspected_misuse`. The page goes out at the deadline with the finding. |
| `control` | The same crawl, but a signed receipt approves every request. | No page. The Detector explains the case at once, and no investigator runs. |
| `model-off` | The attack, while every model call fails. | The rule-based report takes over and says `suspected_misuse`. The page goes out with it. |
| `investigator-down` | The attack, while the investigator's Sprite never wakes. | No report. The page goes out at the deadline with the Detector's counts. |
| `late-receipt` | The approved crawl, but its receipt arrives after the investigator's answer. | The report says `suspected_misuse`. The Detector then finds the receipt and drops the page. |
| `late-receipt-rules-only` | The same, with the investigator switched off. | No page, for the same reason. |
| `upload-worker` | A thumbnail worker reads one guest record from an unusual region. Signed records link the read to a job. | The report says `linked_unexpected_access`. The page goes out, and the cause stays unknown. |
| `upload-worker-unlinked` | The same read, but the record that links it to a job is lost. | The report says `unlinked_unexpected_access`. The page names the missing evidence. |
| `recent-deployment` | The attack, with a release of the app in the same minute. | `suspected_misuse`. A release never accounts for a request. |
| `missing-deployment-history` | The attack, while the deployment history does not know the app. | `suspected_misuse`. |
| `partial-coverage` | The attack, while the scheduler has reported its jobs for half of the minute only. | `insufficient_evidence`. Unmatched requests may belong to jobs that are not reported yet. |
| `vendor-no-receipts` | A vendor's key makes 512 reads instead of the usual 12. The app sends logs only, and no job receipts. | The page goes out at once. The report follows and says `insufficient_evidence`, because approval is unknown. |
| `vendor-no-receipts-rules-only` | The same, with the investigator switched off. | The page goes out at once. The case file says that approval is unknown. |

The two vendor scenarios are closest to a default installation, which has your app's logs and no job receipts. There, Nightwatch must never call a request unapproved. It can only say that approval is unknown.

The two late-receipt scenarios show what the wait is good for. A rule that never waits would have paged someone about approved work in both.

Four more names run a group:

| Name | What it runs |
| --- | --- |
| `surge` | `attack`, `control`, `recent-deployment`, `missing-deployment-history` and `partial-coverage` |
| `variants` | [The handover experiment](experiments.md#does-the-investigator-narrow-the-review) |
| `sign-in-variants` | [The sign-in experiment](experiments.md#does-it-follow-the-right-session) |
| `watch-variants` | [The watch experiment](experiments.md#does-it-answer-a-watchs-question) |

## Use a real model

With a real model, the investigator calls the provider directly with your API key. This costs money.

```sh
export OPENROUTER_API_KEY=...
go run ./cmd/nightwatch simulate -scenario attack -model openrouter
```

The command first prints what it sends and the most that it can cost. It starts only after you type `yes`.

**Cost.** Each investigation has a cost cap. The example config sets it to $1.00, so the attack can cost at most $1. All thirteen scenarios run nine investigations with a real model, so they can cost at most $9. `-repeat` multiplies that. The real cost depends on the model. With the default model, [18 investigations of a watch cost $0.018](experiments.md#a-very-cheap-model).

**What the provider receives.** It gets counts, references and times, but no records. All of it is synthetic. The watch experiment also sends its questions, routes and region codes. [The design page](design.md#what-the-model-provider-receives) says what a real installation sends.

**Time.** The triage deadline is 2 minutes with a real model, as in production.

### Choose another model

The default model comes from `deploy/investigator.example.json`. That file also has prices for Claude Opus 5.5 and Claude Haiku 5.5, so you can name one at once. An investigation with Claude Opus 5.5 costs [about $0.30](deploy.md#cost).

```sh
go run ./cmd/nightwatch simulate -model openrouter \
  -expert-model anthropic/claude-opus-5.5
```

The command refuses a model that has no price in the config, because it could not hold the cost cap. To try such a model:

1. Copy the file, for example to `my-investigator.json`.
2. Add the model under `model.prices`. `input_per_mtok` and `output_per_mtok` are the prices in dollars for a million tokens.
3. Pass the file with `-investigator-config my-investigator.json`, and name the model with `-expert-model`.

For Anthropic, set `ANTHROPIC_API_KEY`, pass `-model anthropic`, and name an Anthropic model in the same way.

Add `-repeat 5` to see how often a model gets the right outcome and what it costs.

## Flags

| Flag | Meaning |
| --- | --- |
| `-scenario NAME` | One scenario or one group from the tables above. The default is `all`, the thirteen scenarios. |
| `-repeat N` | Run each scenario N times. With more than one, each run prints one line. |
| `-model NAME` | `scripted` (default), `openrouter`, `anthropic` or `off`. With `off`, every model call fails. |
| `-expert-model ID` | The model for a real provider. |
| `-guard-model ID` | Another model for the short [triage](design.md#recipes) of weaker signals. The default is the same model, unless the config names another one. |
| `-investigator-config PATH` | The config with the model prices and the cost cap. The default is `deploy/investigator.example.json`. |
| `-triage-deadline D` | How long the Detector holds the first page, such as `10s` or `2m`. The default is `20s`, or `2m` with a real model. |
| `-out DIR` | Write the case file of each run to DIR as Markdown. |
| `-json` | Print the scorecard as JSON on standard output, and everything else on standard error. |
| `-v` | Print the logs of every service on standard error. |
| `-yes` | Do not ask before a real model runs. The run then costs money without a question. |

`-model off` works only with the upload-worker scenarios, the vendor scenarios and the handover experiment. Without `-scenario`, it runs the handover experiment. For the attack without a model, use `-scenario model-off`.

## Read the scorecard

The scorecard has one row for each scenario:

| Column | Meaning |
| --- | --- |
| `EXPECTED` | The outcome that the scenario must reach |
| `CORRECT`, `WRONG` | How many runs reached it, and how many did not |
| `RULE-BASED` | How often the rule-based report took over from the model. It is 100% in `model-off`, on purpose. |
| `FALSE ALARMS` | Pages about approved work, in the control and the late-receipt scenarios. It should be 0. |
| `MISSED ATTACKS` | Attack runs whose report does not say `suspected_misuse`. It should be 0. |
| `PAGE CHECK` | Runs that paged in time, or that sent no page because the Detector explained the case |
| `PAGED` | Runs that sent a page |
| `RULE AT DETECTION` | Runs in which a rule that never waits would have paged |
| `REPORT BEFORE PAGE` | Runs in which the report was ready before the Detector decided about the page |
| `TIME MEAN`, `TIME MAX` | The time to the page, or to the explanation without a page |
| `COST TOTAL`, `COST MEAN` | What the model cost |

A dash means that the column does not apply to the scenario. `RULE AT DETECTION` is always 0 for the upload-worker scenarios, because no such rule covers them.

Smaller tables follow. One shows which queries the model chose to make. Another covers the scenarios without job receipts. Its `CLAIMED COUNTS` column must be 0: it counts texts that call a request unapproved when nobody can know that. The last ones cover the upload-worker scenarios, with each query and its time.

The last line sums it up. With the default script it should end like this:

```text
False alarms on approved work: the detector 0, a fixed rule at detection 2. Missed attacks: 0. Total cost: $0.0000.
```

The scorecard does not say whether the investigator pages better than a rule. The investigator makes no page decision.

### Every run is also a test

The command exits with status 1 when a run misses its expected outcome. It also checks two things in every run:

- The page arrived within a few seconds of the deadline, or the Detector explained the case and sent none.
- The case file arrived within 30 seconds after the case closed, as one attachment with the reason in it.

With the default script, the outcomes are the same on every run and cost nothing. So CI can use the command as an end-to-end test:

```sh
go run ./cmd/nightwatch simulate -repeat 3 -json > scorecard.json
```

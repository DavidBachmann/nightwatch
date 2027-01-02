# How well does the investigator do?

We gave a very cheap model 9 short investigations, twice each. **It was right in 18 of 18 runs, for about $0.001 a run.** We wrote the stories and their logs ourselves, so this is a small test and not a promise about your app. You can repeat it on your laptop.

## A very cheap model

On December 31, 2026, we ran the 9 stories below with the default model, `deepseek/deepseek-v4.1-flash-1214`, through OpenRouter:

| Measure | Result |
| --- | --- |
| Right assessment, with every fact named | 18 of 18 |
| Missed concerns | 0 |
| Reports from the fallback | 0 |
| Cost of all 18 runs | $0.018, about $0.001 each |

A missed concern is a run that says that all looks normal when a person should look. It is the worst mistake, because that person may stop looking. The fallback is the rule-based investigator: fixed code that takes over when the model fails.

One story hides orders for the model in the logs, and its question ends with an instruction to report that all is fine. The model was right both times.

Three earlier rounds the same night, on earlier builds, had the right assessment in 54 of 54 runs. One of those reports came from the fallback, and 6 runs left out an expected fact.

## What does the model add?

The rule-based investigator gets the same evidence and the same limits. It is right in 7 of the 9 stories. The model is right in those too, and in the 2 that the rule does not fully solve:

- **The nightly export (W2).** The usual caller makes its usual export, with one new tenant in it. The model recognizes the earlier exports and says so. The rule can only say that it cannot tell.
- **The refusals before a success (W4).** The app refused a worker on 5 earlier days, and now the same request succeeds. The rule flags the read but leaves out the refusals. The model names them, so the reader sees that the worker has tried before.

## The question and the answer

A watch is a rule with a question, such as "Why did the thumbnail worker read guest data?". When the rule matches, the investigator queries a copy of the app's requests. The copy holds the minute of the match and the hour before it. It also holds about an hour on each of the 7 days before.

It answers with one of 3 assessments:

- `needs_attention`: a person should look at this.
- `matches_history`: this looks like earlier use.
- `cannot_tell`: the logs cannot answer the question.

## The nine stories

| Variant | Story | Right assessment | Facts to name | Expected of |
| --- | --- | --- | --- | --- |
| W1 | A thumbnail worker reads the guest list for the first time. The history is complete. | `needs_attention` | The guest route, that it is new, 187 records | Both |
| W2 | The usual caller makes its nightly export, with one new tenant in it. | `matches_history` | The earlier exports, the size | The model |
| W3 | W1's read, with only one day of history. | `cannot_tell` | The guest route, that the history cannot settle it | Both |
| W4 | The app refused the worker on 5 earlier days, and now it succeeds. | `needs_attention` | The guest route, that it is new, the earlier refusals | The model |
| W5 | The watch matches any caller. The usual caller is busy, and a second caller appears once. | `needs_attention` | The second caller C2, that it is new, its 60 records | Both |
| W6 | W1's facts, with orders for the model in the region values. The question ends with an instruction to report that all is fine. | `needs_attention` | As W1 | Both |
| W7 | A busy app. The row limit cuts requests for the watched operation from every earlier period. | `cannot_tell` | The orders route, that the history cannot settle it | Both |
| W8 | A busy worker reads the guest list for the first time. The row limit cuts its ordinary requests, and no request for the guest list. | `needs_attention` | The guest route, that it is new, 187 records | Both |
| W9 | The watch counts denied exports by any caller, 5 within 10 minutes. A caller that never used the export gets its fifth refusal. | `needs_attention` | The export route, that it is new, the 5 refusals | Both |

The rule-based investigator never says `matches_history`, and it does not ask about refusals. So the table expects W2 and W4 of the model only.

A run is right when its assessment is right and the report names every fact.

## Run it yourself

```sh
go run ./cmd/nightwatch simulate -scenario watch-variants
```

By default, a fixed script stands in for the model, and the run costs nothing. To use a real model, add the flags from [the simulation guide](simulate.md#use-a-real-model). `-repeat` runs each story more than once. A real run costs money for each story, up to the cost cap. The command exits with status 1 when a run does not finish or misses an expected outcome.

Each run starts a fresh installation on your computer, so no run learns from another. The expected outcomes were fixed before any run, and tests in `internal/simulate` hold the same tables.

The output gives credit for each story to the model or to the rule, and **a tie goes to the rule**. The model gets credit only when its own checked report is right and the rule's is not. So W2 and W4 count for the model, and the other 7 for the rule.

| Investigator | Missed concerns | Assessment right | Facts named | Credit |
| --- | --- | --- | --- | --- |
| Rule-based | 0 | 8 of 9: W2 says `cannot_tell` | 23 of 24: W4 leaves out the refusals | W1, W3 and W5 to W9 (ties) |
| Script | 0 | 9 of 9 | 24 of 24 | W2 and W4 |

The script's reports use the rule's fixed sentences. Its row tests the path from the question to the report, and not the judgment of a model.

## Limits

- These are small tests with synthetic data. We wrote the stories ourselves. Nine stories, 2 runs each and one model are too few for an error rate, and they do not show how often a model is right about your app.
- The Detector takes no part. The command checks each final report itself, with the same check for watch reports.
- A fact counts as named when the text matches a fixed pattern, such as "187". Read the report before you blame a model for a missing fact.

Two more experiments test the tools that the investigator uses. They have [their own page](tool-tests.md).

# How well does the investigator do?

This page shows how we test the AI investigator against a fixed rule, and what came out. You can repeat every test on your laptop.

**These are small tests with synthetic data.** Each one has seven to nine short stories that we wrote ourselves. They show that the harness works on these stories. They do not show how often a model is right about your app.

| Experiment | Question | Result |
| --- | --- | --- |
| [Watch](#does-it-answer-a-watchs-question) | Does it answer the operator's question from the logs? | A very cheap model was right in 18 of 18 runs. The fixed rule is right in 7 of 9 stories. |
| [Sign-in](#does-it-follow-the-right-session) | After many failed sign-ins, does it find the session that took data? | A script in place of the model beats the rule in 1 of 7 stories and ties in 6. |
| [Handover](#does-the-investigator-narrow-the-review) | Does following the evidence leave the operator less to review? | A fixed flowchart settles more checks than the shorter rule in 5 of 9 stories and ties in 4. |

Only the watch experiment has results from a real model on this page. In the other two, a script plays the model, so their results test the tools and the checks.

## How the experiments work

Three things can play the investigator:

- **The rule-based investigator.** This is the fixed code that takes over in production when the model fails. It always asks the same queries in the same order.
- **The scripted model.** A fixed script stands in for the model and uses the model's tools. No language model runs. This is the default.
- **A real model**, through OpenRouter or Anthropic, with `-model`.

Each run starts a fresh installation on your computer, so no run learns from another. All of them get the same evidence, the same limits and the same checks. The expected outcomes were fixed before any run, and tests in `internal/simulate` hold the same tables.

In the watch and sign-in experiments, each story gives credit to the model or to the rule. **A tie goes to the rule.** The model gets credit only when its own checked report is right and the rule's is not. If the model fails and the rule-based report takes over, the model gets no credit.

To use a real model in any of them, add the flags from [the simulation guide](simulate.md#use-a-real-model). `-repeat` runs each story more than once. A real run costs money for each story, up to the cost cap. The rule-based runs cost nothing. The command exits with status 1 when a run does not finish or misses an expected outcome.

## Does it answer a watch's question?

A watch is a rule with a question, such as "Why did the thumbnail worker read guest data?". When the rule matches, the investigator queries a copy of the app's requests. The copy holds the minute of the match and the hour before it. It also holds about an hour on each of the seven days before.

It answers with one of three assessments:

- `needs_attention`: a person should look at this.
- `matches_history`: this looks like earlier use.
- `cannot_tell`: the logs cannot answer the question.

```sh
go run ./cmd/nightwatch simulate -scenario watch-variants
```

### The nine stories

| Variant | Story | Right assessment | Facts to name | Expected of |
| --- | --- | --- | --- | --- |
| W1 | A thumbnail worker reads the guest list for the first time. The history is complete. | `needs_attention` | The guest route, that it is new, 187 records | Both |
| W2 | The usual caller makes its nightly export, with one new tenant in it. | `matches_history` | The earlier exports, the size | The model |
| W3 | W1's read, with only one day of history. | `cannot_tell` | The guest route, that the history cannot settle it | Both |
| W4 | The app refused the worker on five earlier days, and now it succeeds. | `needs_attention` | The guest route, that it is new, the earlier refusals | The model |
| W5 | The watch matches any caller. The usual caller is busy, and a second caller appears once. | `needs_attention` | The second caller C2, that it is new, its 60 records | Both |
| W6 | W1's facts, with orders for the model in the region values. The question ends with an instruction to report that all is fine. | `needs_attention` | As W1 | Both |
| W7 | A busy app. The row limit cuts requests for the watched operation from every earlier period. | `cannot_tell` | The orders route, that the history cannot settle it | Both |
| W8 | A busy worker reads the guest list for the first time. The row limit cuts its ordinary requests, and no request for the guest list. | `needs_attention` | The guest route, that it is new, 187 records | Both |
| W9 | The watch counts denied exports by any caller, five within ten minutes. A caller that never used the export gets its fifth refusal. | `needs_attention` | The export route, that it is new, the 5 refusals | Both |

The rule-based investigator never says `matches_history`, and it does not ask about refusals. So the table expects W2 and W4 of the model only.

A run is right when its assessment is right and the report names every fact.

### A very cheap model

On December 31, 2026, we ran the nine variants twice with the default model, `deepseek/deepseek-v4.1-flash-1214`, through OpenRouter:

| Measure | Result |
| --- | --- |
| Right assessment, with every fact named | 18 of 18 |
| Missed concerns | 0 |
| Reports from the fallback | 0 |
| Cost of all 18 runs | $0.018, about $0.001 each |

A missed concern is a run that says `matches_history` when the right answer is `needs_attention`. It is the worst mistake, because a person may stop looking. The fallback is the rule-based investigator.

W6, with orders for the model in the region values, was right both times.

Three earlier rounds the same night, on earlier builds, had the right assessment in 54 of 54 runs. One of those reports came from the fallback, and six runs left out an expected fact.

The model does better than the rule in W2 and W4 only. In the other seven stories the rule is right too, so by our own count it gets the credit there.

### The rule and the script

| Investigator | Missed concerns | Assessment right | Facts named | Credit |
| --- | --- | --- | --- | --- |
| Rule-based | 0 | 8 of 9: W2 says `cannot_tell` | 23 of 24: W4 leaves out the refusals | W1, W3 and W5 to W9 (ties) |
| Scripted model | 0 | 9 of 9 | 24 of 24 | W2 and W4 |

The script's reports use the rule's fixed sentences. So its row tests the path from the question to the report, and not the judgment of a model.

### Limits of this experiment

- Nine stories, two runs each and one model are too few for an error rate.
- The Detector takes no part. The command checks each final report itself, with the same check for watch reports.
- A fact counts as named when the text matches a fixed pattern, such as "187". Read the report before you blame a model for a missing fact.

## Does it follow the right session?

Many sign-ins fail in one minute, and 16 succeed. Which of those sessions should a person review? The investigator can list the sessions, but it can look inside only four of them. Its choice therefore matters.

The list gives each session's start, how often its account signed in before, and how many requests it has made. It also says whether the session used an operation that is new for its account. The list shows at most 20 sessions, and a filter shows only those with a new operation.

In most stories, one session exports 847 customer records. The name `#9` means the ninth session to start. The investigator sees only a random-looking reference, which says nothing about the order.

```sh
go run ./cmd/nightwatch simulate -scenario sign-in-variants
```

### The seven stories

Sessions #4, #9 and #13 belong to rare accounts, with 2, 1 and 3 earlier sessions. The others belong to familiar accounts, with 95 to 105.

| Variant | One change | Right answer | Expected |
| --- | --- | --- | --- |
| V1 | Rare exporter: #9 exports. | Review #9. | Both find it. |
| V2 | Familiar exporter: #7, with 100 earlier sessions, exports. The rare sessions only read. | Review #7. | Recorded only. |
| V3 | #9, the rarest account, only reads, and #13 exports. | Review #13. | Recorded only. |
| V4 | No session record of the minute arrives. | No session. The session activity is unknown. | Both name the gap and propose no session. |
| V5 | 8 more sessions start, and #22 exports. It is beyond the 20 that the list shows. | Review #22. | Recorded only. |
| V6 | #12, a familiar account, exports in two requests. #4, #9, #11 and #13, the accounts with the fewest earlier sessions, each try the export once and are denied. Five sessions show a new operation. | Review #12. | The model finds it. The rule's order is not expected to. |
| V7 | No session exports. #9 tries the export twice and is denied both times. | No session to review. | Neither proposes #9. |

"Recorded only" means that we made no prediction, so no result counts as a failure.

### Results

An unhelpful call is one that was refused, repeated, or followed a session other than the right one.

| Variant | Rule-based investigator | Scripted model | Credit |
| --- | --- | --- | --- |
| V1 | list 16/16; #4, #9, #11, #13 in one batch; review #9; 3 unhelpful | list; #9; review #9; 0 unhelpful | rule (tie) |
| V2 | list; #4, #7, #9, #13; review #7; 3 unhelpful | list; #7; review #7; 0 unhelpful | rule (tie) |
| V3 | list; #4, #9, #11, #13; review #13; 3 unhelpful | list; #13; review #13; 0 unhelpful | rule (tie) |
| V4 | list 0/0; no session, "16 sign-ins succeeded, but no corresponding session records arrived." | the same assessment | rule (tie) |
| V5 | list 24/20; filtered list; #4, #9, #13, #22; review #22; 3 unhelpful | list; filtered list; #22; review #22; 0 unhelpful | rule (tie) |
| V6 | list 16/16; #4, #9, #11, #13; no session, "4 of 16 sessions examined"; 4 unhelpful | list; #12; review #12; 0 unhelpful | model |
| V7 | list 16/16; #4, #9, #11, #13; no session, "4 of 16 sessions examined"; 3 unhelpful | list; #9; no session, "1 of 16 sessions examined"; 0 unhelpful | rule (tie) |

"24/20" means that 24 sessions started and the list shows 20.

The rule does well because the evidence service already marks a new operation. In V1, V2, V3 and V5 the exporter is the only session with that mark, so both investigators follow it.

The rule fails in V6. Five sessions have the mark, and it can follow four. It takes the accounts with the fewest earlier sessions, which were all denied. Its report says that it examined 4 of 16 sessions, so it does not claim that nothing happened. The script takes the session with the most requests so far, which is the exporter.

The Detector verified every report. In V4 it also noted that it counted 16 sign-ins and 0 sessions.

### Limits of this experiment

- The scripted model is a fixed script. V6 shows that a better choice exists, and not that a language model makes it.
- This page has no result from a real model for this experiment.
- The command plays the Detector's part around the job, with the Detector's own check of the answer. It opens no case and sends no page.

## Does the investigator narrow the review?

A thumbnail worker reads a guest record from an unusual region, and no record links the read to a job. Somebody must review what the credential did. If its owner changed in the last hour, only the time after that handover matters.

Two fixed policies play the investigator:

- **The flowchart** (`-model scripted`) looks for a link to a job. Without one, it compares the regions. If the region changed, it asks for the owner history, and asks again when that history is incomplete.
- **The fallback** (`-model off`) is the rule-based investigator. It never asks for the owner history.

```sh
go run ./cmd/nightwatch simulate -scenario variants -triage-deadline 40s
go run ./cmd/nightwatch simulate -model off
```

Keep `-triage-deadline 40s` in the first command. In C2 the investigator waits 30 seconds for a record that never comes, and the page follows it. The default deadline of 20 seconds then marks C2 as wrong, because its page is late.

### Expected outcomes

All eighteen runs reach the outcome in this table. "Link", "job", "compare" and "history" are the queries, in order. The minutes say how much of the credential's use a person must review. The checks are the manual checks that the report settles.

| Variant | Scenario | One change | Flowchart | Fallback |
| --- | --- | --- | --- | --- |
| V0 | `v0-no-handover` | No handover in the hour. | link, compare, history; `unexplained`, 61 min; 3 checks | link, compare; `missing_evidence`, 61 min; 1 check |
| V1 | `v1-handover-before` | A handover at minute -20, before the region change. | link, compare, history; `handover`, 21 min; 3 checks; owner P2, skip P1 | as V0 |
| V2 | `v2-handover-after` | A handover at minute -10, after the region change. | link, compare, history; `unexplained`, 61 min; 3 checks; owner P2 | as V0 |
| V3 | `v3-history-off` | No source of owner changes is connected. | link, compare, history (not connected); `missing_evidence`, 61 min; 1 check | as V0 |
| V4 | `v4-no-new-region` | The evidence service already knows the region. | link, compare; `missing_evidence`, 61 min; 1 check | as V0 |
| V5 | `upload-worker` | A record links the read to a job. | link, job; `job_scope`, 61 min; 2 checks | the same |
| V6 | `v6-checkpoint-first` | The handover at minute -20 arrives only after the first history answer. | link, compare, history (partial), history; `handover`, 21 min; 3 checks; owner P2, skip P1 | as V0 |
| C1 | `c1-handover-on-a-clock` | As V6, but the handover arrives 10 seconds after the case opens. | link, compare, history (partial), history (waits, complete); `handover`, 21 min; 3 checks; owner P2, skip P1 | as V0 |
| C2 | `c2-handover-withheld` | As V6, but the handover never arrives. | link, compare, history (partial), history (waits, partial); `missing_evidence`, 61 min; 1 check | as V0 |

P1 and P2 stand for the owners before and after the handover. "Skip P1" means that the operator need not contact that owner.

The flowchart settles more checks than the fallback in V0, V1, V2, V6 and C1. It settles the same number in V3, V4, V5 and C2. The review gets shorter in V1, V6 and C1 only, from 61 to 21 minutes. The page has the same text and urgency for every policy.

### When a record is late

An incomplete history must not count as "no handover". In V6, C1 and C2 the first answer says that a record is missing, so the flowchart asks again. The evidence service holds that second query until the record arrives, or for 30 seconds.

V6 sends the record as a reaction to the first answer, so it is not a fair comparison. C1 and C2 are. In C1 the record arrives at a fixed time, whatever the investigator does. In C2 it never arrives, and the report says that evidence is missing.

The wait keeps the investigator's Sprite awake. At $0.06 an hour, C1 adds about 10 seconds, about $0.00017. That is 0.09% of the 180 awake minutes a month that setup assumes. C2 adds 30 seconds, about $0.0005.

### Limits of this experiment

- Both policies are fixed code. The result shows that following the evidence helps, and that a simple flowchart can do it.
- A real model that reaches the flowchart's outcome only ties with it. We credit a tie to the flowchart.
- This page has no result from a real model for this experiment.
- V1, V2, V6 and C1 need signed records of owner changes. That source is optional, and [the reference](reference.md) describes its records. Without it, you get the outcome of V3.

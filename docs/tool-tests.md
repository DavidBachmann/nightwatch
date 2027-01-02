# How we test the investigator's tools

These 2 experiments test the queries, the limits and the checks around the AI investigator. **No language model runs in the results on this page.** Fixed code plays the investigator, so every run gives the same outcome. For results from a real model, read [How well does the investigator do?](experiments.md)

| Experiment | Question | Result |
| --- | --- | --- |
| [Sign-in](#does-it-follow-the-right-session) | After many failed sign-ins, can the tools lead to the session that took data? | Yes. A script beats the rule in 1 of 7 stories and ties in 6. |
| [Handover](#does-the-investigator-narrow-the-review) | Does following the evidence leave the operator less to review? | Yes. A fixed flowchart settles more checks than the shorter rule in 5 of 9 stories and ties in 4. |

## How the experiments work

The **rule-based investigator** is the fixed code that takes over in production when the model fails. It always asks the same queries in the same order. The **scripted model** is a fixed script that uses the model's tools.

Each run starts a fresh installation on your computer. Both get the same evidence, the same limits and the same checks. The stories are synthetic, and we wrote them ourselves. The expected outcomes were fixed before any run, and tests in `internal/simulate` hold the same tables.

In the sign-in experiment, each story gives credit to the script or to the rule, and **a tie goes to the rule**.

You can put a real model in either experiment with the flags from [the simulation guide](simulate.md#use-a-real-model). That costs money for each story, up to the cost cap.

## Does it follow the right session?

Many sign-ins fail in one minute, and 16 succeed. Which of those sessions should a person review? The investigator can list the sessions, but it can look inside only 4 of them. Its choice therefore matters.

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
| V6 | #12, a familiar account, exports in 2 requests. #4, #9, #11 and #13, the accounts with the fewest earlier sessions, each try the export once and are denied. Five sessions show a new operation. | Review #12. | The model finds it. The rule's order is not expected to. |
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

The rule fails in V6. Five sessions have the mark, and it can follow 4. It takes the accounts with the fewest earlier sessions, which were all denied. Its report says that it examined 4 of 16 sessions, so it does not claim that nothing happened. The script takes the session with the most requests so far, which is the exporter.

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

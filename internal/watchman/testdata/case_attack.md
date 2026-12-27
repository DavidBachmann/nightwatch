# NW-42 Suspected integration credential misuse

**HUMAN REVIEW** · critical · integration\_read\_surge on analytics-sync (cred-17), analytics/demo

- **Impact:** Pausing the connection will delay analytics updates.
- **Status:** HUMAN REVIEW, report verified by Watchman
- **Next step:** Review suspension and rotation with the integration owner. 847 requests match no approved job while coverage is complete.
- **First seen:** 2026-12-27 03:41:00 UTC
- **Acknowledged:** 2026-12-27 03:45:00 UTC by dana

## Report

Summary: No approved job accounts for 847 of 859 requests through analytics-sync, and scheduler coverage is complete. The evidence cannot identify the caller.

Assessment suspected\_misuse, confidence high. Attribution: 12 requests matched approved jobs, 847 did not, scheduler coverage complete. Written by: model.

Confidence: Watchman sets it from the evidence, not the model. Scheduler coverage is complete. The evidence counts match the signal. No approved job accounts for the requests above the baseline. Every supporting check answered.

### Observations

- Observation (E1, E3): The integration made 859 requests in the signal window against a baseline of 12, from 3 regions.
- Observation (E5): Signed job receipts account for 12 requests, and 847 requests match no approved job.
- Observation (E6): Successful responses returned 84291 distinct records.
- Observation (E7): A provider advisory for this integration overlaps the window.

### Hypotheses

- Hypothesis, supported (E5): Someone outside the approved jobs used the credential. What would tell it apart: Provider access logs that identify the client behind the unmatched requests.
- Hypothesis, contradicted (E5): An approved job ran without a signed receipt. What would tell it apart: A signed receipt that lists the unmatched requests.

## Rule mapping (MITRE ATT&CK)

The rule that opened this case watches for these techniques. The mapping describes what the rule looks for. It is not a finding about this case.

- T1550.001 Use Alternate Authentication Material: Application Access Token
- T1119 Automated Collection

## Timeline

| Time (UTC) | Source | What happened | Evidence |
|---|---|---|---|
| 03:42:10 | Watchman | Opened the case: critical integration\_read\_surge. |  |
| 03:42:10 | Watchman | Queued the investigate job. |  |
| 03:42:12 | Notifier | Page 1: accepted by slack. |  |
| 03:43:00 | Watchman | Woke the investigator: attempt 1 of the investigate job. |  |
| 03:43:06 | analytics-sync | analytics-sync made 859 requests in the signal window against a baseline of 12, from 3 regions against 1 expected. | E1 ok |
| 03:43:07 | Identity audit | The credential is 183 days old, its status is active, and its scopes changed 0 times in the grant window. | E2 ok |
| 03:43:08 | Activity | The evidence service counted 859 requests on the credential against 12 expected, from 3 regions against 1 expected. | E3 ok |
| 03:43:09 | Deployment history | 0 releases were deployed in the grant window. | E4 ok |
| 03:43:10 | Scheduler | The scheduler has reported every approved job for the window. Signed job receipts account for 12 requests, and 847 requests match no approved job. | E5 ok |
| 03:43:11 | Access ledger | Successful responses returned 84291 distinct records in 84291 rows. | E6 ok |
| 03:43:12 | Provider notice | A curated provider advisory for this integration overlaps the window. | E7 ok |
| 03:43:20 | Investigator | Job attempt 1 answered reported; Watchman's check: verified. |  |
| 03:43:20 | Watchman | Case state: needs\_human, assessment suspected\_misuse. |  |
| 03:43:25 | Notifier | Page 2: accepted by slack. |  |
| 03:45:00 | dana | Acknowledged the case. |  |

## Evidence

| ID | Source | Status | Seen by the model (strict) | Private (operator, never sent to a model) |
|---|---|---|---|---|
| E1 | Signal | ok, coverage complete | code: integration\_read\_surge<br>credential\_ref: cred-17<br>environment: demo<br>expected\_requests: 12<br>integration\_ref: analytics-sync<br>observed\_requests: 859<br>regions\_expected: 1<br>regions\_observed: 3<br>service: analytics<br>window\_end: 2026-12-27T03:42:00Z<br>window\_start: 2026-12-27T03:41:00Z | received\_at: 2026-12-27T03:42:10Z<br>signal.code: integration\_read\_surge<br>signal.credential\_ref: cred-17<br>signal.environment: demo<br>signal.expected\_requests: 12<br>signal.integration\_ref: analytics-sync<br>signal.observed\_requests: 859<br>signal.regions\_expected: 1<br>signal.regions\_observed: 3<br>signal.service: analytics<br>signal.window\_end: 2026-12-27T03:42:00Z<br>signal.window\_start: 2026-12-27T03:41:00Z |
| E2 | Identity audit | ok, coverage complete | age\_days: 183<br>last\_rotated\_days: null<br>scope\_changes\_in\_window: 0<br>status: active | credential\_ref: cred-17<br>owner: data-team@example.test<br>scopes: events:read |
| E3 | Activity | ok, coverage complete | expected\_requests: 12<br>new\_region\_refs: R1, R2<br>observed\_requests: 859<br>regions\_expected: 1<br>regions\_observed: 3 | expected\_regions: fly-iad<br>new\_regions: fly-ams, fly-sin |
| E4 | Deployment history | ok, coverage complete | last\_release\_age\_minutes: 4320<br>release\_ref: D1<br>releases\_in\_window: 0 | deployed\_by: ci@example.test<br>release: v2026.12.24-1 |
| E5 | Scheduler | ok, coverage complete | coverage: complete<br>job\_refs: J1<br>matched\_requests: 12<br>unmatched\_requests: 847 | credential\_ref: cred-17<br>dataset\_scope: analytics.events<br>jobs\[0\].approved\_by: ops-lead@example.test<br>jobs\[0\].job\_id: sync-0341<br>jobs\[0\].requests: 12<br>observed\_requests: 859 |
| E6 | Access ledger | ok, coverage complete | counting\_method: distinct\_record\_refs<br>distinct\_records: 84291<br>duplicate\_rows: 0<br>rows\_returned: 84291 | dataset\_scope: analytics.events<br>tables: events\_2026\_12 |
| E7 | Provider notice | ok, coverage complete | advisory\_ref: A1<br>applies: true<br>issued\_before\_window: true<br>overlap\_minutes: 1 | advisory\_id: VENDOR-2026-117<br>title: Vendor token exposure &lt;script&gt;alert(1)&lt;/script&gt; |

## Gaps and unknowns

- Unknown: Who sent the requests.
- Unknown: Whether the caller kept the returned data.

## Pages and exports

- Update 1, page to primary: accepted. An integration exceeded its normal read volume. Investigation is running.
- Update 2, page to primary: accepted. Investigation finished: suspected misuse of an integration credential, confidence high. Human review needed.

# Signed job receipts

Nightwatch investigates unusual activity from the logs your application already writes. Signed job receipts are an optional, advanced integration. Use them when an independent scheduler can account for the exact requests that approved jobs make. Then the detector can drop a critical page when every request in the case belongs to approved work.

Most installations start without receipts. When no scheduler is connected, the detector pages a critical case at detection. The investigator works on the case at the same time, and its checked findings update the case. The report says that approval is unknown.

## Who can supply receipts

Receipts come from the system that approves and runs a job. If you run the scheduler, you can sign receipts for its jobs. If a vendor runs the job with a key you issued, only the vendor's scheduler knows which requests it sent. You cannot install a wrapper in their systems. In that case, investigate from your own logs and leave receipts out.

## Three records answer three questions

| Record | Produced by | What it can establish |
| --- | --- | --- |
| Completed request | Your application or a trusted gateway | Which operation completed, when, and with what status. A trusted identity field can name the credential. |
| Response receipt | Your application, for each successful response | Which request returned data. Optional row counts and opaque record references support exposure counts. |
| Signed job receipt | An independent scheduler or approval authority | Which exact requests belong to an approved job, for one credential, dataset scope and time interval. |

The [intake contract](reference.md#intake-contract) describes the first two records. The [receipt contract](../internal/receipt/doc.go) describes the third.

## The scheduler reports its coverage

A single job can list its own requests. It cannot speak for other jobs. So each receipt also states `coverage_through`: the time through which the scheduler has reported every approval. The detector treats a request without a receipt as unexplained only for the part of the window that the scheduler covers. Partial coverage never counts as an explanation.

## How the detector checks a surge with receipts

The detector holds the first page of a critical case until the triage deadline, two minutes by default. The rule waits for late receipts. The investigator uses the wait.

The detector's fixed rule checks the case's request IDs against signed receipts at detection, every 10 seconds during the hold, and once more five seconds before the deadline. A receipt counts when it arrives before that final check. If a check finds a receipt for every request, the detector drops the page and resolves the case. Otherwise the page goes out at the deadline. The investigator's answer never changes whether or when the page goes out.

```mermaid
sequenceDiagram
    participant W as Detector
    participant N as Notifier
    participant I as Investigator
    participant E as Evidence service
    W->>W: Hold the page until the deadline
    W->>E: Do signed receipts cover every request?
    E-->>W: Not yet
    W->>I: Investigate this case
    I->>E: Which requests match approved jobs?
    E-->>I: Match counts and coverage
    I-->>W: Assessment with evidence IDs
    W->>E: Fetch the cited evidence
    E-->>W: Independent copy of the facts
    W->>W: Verify claims and put the finding on the held page
    loop Until the final check
        W->>E: Do signed receipts cover every request?
        E-->>W: Receipt counts
    end
    alt A receipt covers every request before the final check
        W->>W: Drop the page and resolve the case
    else The deadline arrives
        W->>N: Page the on-call person with the checked findings
    end
```

The detector cuts the investigation before the rule's final check. If the model fails, a rule-based report takes over, and the page still waits for the rule. When the check at detection already finds a receipt for every request, the detector drops the page at once and no investigation runs.

## An example: the same surge twice

An analytics integration normally makes 12 requests a minute. In one minute it makes 859 requests and reads 84,291 records. We ran that scenario twice on Fly.io, on 27 December 2026, with the same key and the same synthetic data.

![Nightwatch pages on both surges. In NW-42, signed receipts cover 12 of 859 requests. In NW-43, they cover all 859.](images/incident-timelines.svg)

- **NW-42.** Only the 12 routine requests matched signed work. Nightwatch recommended preserving the evidence and escalating the 847 unexplained requests to the integration owner.
- **NW-43.** A scheduled backfill accounted for all 847 extra requests. The team could leave the key active.

Both runs paged before the investigation began. Under the current rule, the approved backfill in NW-43 pages nobody: see the [simulation](simulate.md).

## What a signature can and cannot tell you

A verified signature tells you what the configured signing authority attested to. If that authority or its approval process is compromised, a valid receipt cannot establish benign intent. A grant to run a job also cannot establish that the job should have read a particular record.

The detector keeps some cases from a drop, even with receipts. A case about one unexpected read always pages: a receipt can show which job made the read, never why that job needed it. Missing IDs, duplicate IDs, conflicting evidence or a case that changed after the check also keep the page.

## Set it up

With the demo, setup configures a scheduler key, so the demo's sync job signs a receipt each minute. `nightwatch setup -job-receipts=false` deploys without a scheduler, and an installation without the demo leaves it out by default. For your own scheduler, see [the setup flags](deploy.md#flags-without-a-question) and the [receipt contract](../internal/receipt/doc.go). Keep the signing key out of the workers whose requests it attests. A process that signs its own receipts gives the detector no independent approval.

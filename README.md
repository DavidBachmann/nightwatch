# Nightwatch

**Your application just returned 84,291 records to a caller with a perfectly valid credential. Was that supposed to happen?**

A record is one item that your application's API returns, such as a customer, an order or an analytics event. Nightwatch is an open-source security agent that you host on Fly.io. It watches the credentials that your application gives to integrations, such as the API token of an analytics sync. It pages you when one of them reads far more than its baseline.

In our demo, two crawls read the same 84,291 records with the same credential. Only one has a signed receipt from the scheduler, and Nightwatch flags only the other.

Watchman, a rule engine with no model, queues an email page when it closes the one-minute window. An investigation starts only after that page has an outcome. The investigator then checks whether signed scheduler receipts account for the requests, and reports suspected misuse only when the evidence supports it. Watchman checks the report against evidence that it fetches itself, and code sets the confidence level.

The investigator runs on a Fly Sprite with a route to a private evidence service. A second Sprite sends the email. Sprites connectors give each Sprite its own services, and the connector gateway adds the API keys, so no Sprite holds a third-party key.

Nightwatch reads audit events and reports. It does not read your source code, change your infrastructure or open pull requests. It recommends an action, and you decide what to do.

We built Nightwatch for [Fly.io Hack-mas](https://fly.io/hackmas/), December 26, 2026 to January 1, 2027. The [roadmap](ROADMAP.md) lists what is built and what comes next.

## How scheduler receipts change the assessment

Read volume alone cannot tell an approved backfill from misuse. Nightwatch matches the requests against receipts that your scheduler signs. We ran the two cases below on Fly.io on December 27, 2026, with DeepSeek V4.1 Flash through OpenRouter as the Expert model. Both runs send the same crawl, with the same credential, the same records and the same provider advisory.

| | Attack run (NW-42) | Control run (NW-43) |
| --- | --- | --- |
| Signed scheduler receipt for the crawl | None | Covers every crawl request |
| `match_jobs` | 12 matched, 847 unmatched, coverage complete | 859 matched, 0 unmatched, coverage complete |
| Assessment | `suspected_misuse`, confidence high | `attributed_to_approved_job`, confidence high |
| Recommended action | Preserve the evidence and escalate | Review the provider's guidance |
| First page accepted by Resend | 3.0 s after the case opened | 2.6 s after the case opened |
| Checked report sent by email | 25 s after the case opened | 27 s after the case opened |
| Model cost | $0.0005 for 3 model calls | $0.0005 for 3 model calls |

Watchman opens a case when the one-minute window closes, after a 10-second allowance for late events. In the attack run, the crawl ended at 15:07:11 UTC and the case opened at 15:08:10. In both runs, Resend accepted the first page before Watchman woke the investigator. A person closed both cases, and each case file arrived by email. Nightwatch never revokes, blocks or deploys anything.

## Try it on your laptop

You need Go 1.26.1 or later and a copy of this repository. You do not need a Fly.io account.

```sh
go run ./cmd/nightwatch simulate
```

The simulation runs the Nightwatch services on loopback addresses and sends the attack, the approved backfill and a model outage through them. A script supplies the model's answers, and a local stand-in receives the email, so nothing leaves your computer. With `-repeat N`, the scorecard counts correct answers, false alarms, missed attacks, cost and how often the rule-based report took over. The [simulation guide](docs/simulate.md) explains the options, including runs against a real model.

## What your app must provide

- **Read events.** Your app posts each completed integration read to Watchman with its source token. An event names the service, the integration, the credential, a request reference, a region reference and the outcome. The [intake contract](docs/design.md#intake-contract) shows an example.
- **Response receipts.** Your app posts to the evidence service which records each request returned, as opaque references.
- **Scheduler receipts.** Your scheduler signs a receipt for each approved job, with Ed25519 in a DSSE envelope. The receipt lists the job's request references and how far its coverage reaches.
- **A baseline per credential.** Watchman's config sets the expected reads per minute and the expected regions.

Watchman counts successful reads in each UTC minute. A read surge needs at least 500 reads and ten times the baseline, and it opens a critical case. A read from a region outside the baseline opens a moderate case for a short triage. A credential with no baseline gets only the 500-read rule.

## How it uses Sprites and connectors

1. **Watchman** runs on a Fly Machine and has no model. It opens a case and queues the page.
2. **The investigator** sleeps on a Sprite until Watchman wakes it with a signed request. For a critical case, the Expert model chooses evidence queries, with at most 5 model calls and 12 tool calls. For a moderate case, a smaller Guard model makes one query and decides whether a person must look.
3. **The evidence service** runs on the Fly private network. It answers with counts, coverage flags and opaque references only.
4. **Watchman checks the answer** against evidence that it fetches itself. If an Expert report fails the check, or the model is down, a rule-based report takes its place.
5. **The notifier** is a second Sprite. It sends fixed-text emails through the Resend connector, and the case file when a person resolves the case.

```mermaid
flowchart TD
    A["Your app on Fly.io<br/>sends audit events"] --> W{"Watchman<br/>fixed rules, no model"}
    W -- "normal activity" --> A
    W -- "read surge" --> C["Critical case NW-42"]
    C -- "page first" --> P["Notifier Sprite<br/>emails the owner"]
    C -- "then investigate" --> I["Investigator Sprite wakes<br/>Expert: at most 5 model calls<br/>and 12 tool calls"]
    W -- "new region" --> G["Moderate case<br/>Guard triage on the<br/>investigator Sprite"]
    I -- "case grant, bounded tool calls" --> E[("Private evidence service<br/>counts, coverage, signed receipts")]
    E --> I
    G -- "one tool call" --> E
    E --> G
    I --> V{"Watchman re-checks the answer<br/>against evidence it fetches itself"}
    G --> V
    V -- "passes" --> U["Update email and<br/>private case page"]
    V -- "an Expert report fails, or the model is down" --> D["Rule-based report"]
    D --> U
    U --> H["A person acknowledges<br/>and decides what to do"]
    H --> X["Resolved: the case file<br/>goes to the owner by email"]
```

A Guard result that matches approved work needs no person, so it sends no email. Every other triage result sends one. The model never closes a case.

## Security controls and limitations

Nightwatch limits what each part can do if an attacker controls it.

- The connector gateway holds the OpenRouter and Resend keys. No Sprite stores one.
- Each connector admits only one Sprite, by label. The investigator cannot use the email connector, and the notifier cannot use the model connector.
- Each Sprite has an egress policy that allows only the connector gateway. The investigator also reaches the evidence service on port 8080 through the Fly private network connection, and nothing else there.
- Watchman's Sprites token can send HTTP requests to port 8080 on the two Sprites. It cannot run commands on them. Each Sprite accepts only requests that Watchman signed with Ed25519 for that Sprite.
- Each investigation gets a short-lived case grant for one case, a fixed list of tools and a time window.
- The evidence service limits the fields that the model receives: counts, coverage flags and opaque references. Tests plant marker strings in every private field and fail if one reaches the model.
- Each observation and recommended action cites evidence IDs. The investigator and Watchman both check the references and compare the assessment with the counts.
- OpenRouter requests disable provider fallback and providers that store or train on prompts.
- `nightwatch doctor` tests the connector access, the egress policies and Watchman's token from inside each part.

A model can still draw a weak conclusion from valid evidence, and attribution depends on the security of the scheduler's signing key. The [threat model](docs/threat-model.md) lists what each part can and cannot do, and what stays open. [SECURITY.md](SECURITY.md) maps the OWASP Top 10 lists for LLM and agentic applications to these controls.

## Deploy it on Fly.io

Deployment needs a Fly.io organization, `fly` 0.5.42 or later, Go, and a Sprites organization token. You also need a Resend account and an OpenRouter key or credits. You add both connectors in the Sprites dashboard while setup waits.

```sh
go install ./cmd/nightwatch
nightwatch setup
```

Setup shows a plan with the expected monthly cost and asks once before it changes anything. It creates the Fly apps, the two Sprites, the private network connection and the egress policies. Then it runs the doctor and sends a test email after you confirm it. A second run does only what is missing. An organization has only one Fly private network connection, so setup stops if one exists that it did not create. The [deploy guide](docs/deploy.md) covers each step, and the [connectors guide](docs/connectors.md) covers each connector.

At December 2026 prices, the two always-on Machines and their volumes cost about $4.68 a month in iad, and about $9.06 with the demo apps. Each Sprite costs about $0.06 for each hour it is awake, and both sleep between cases. One Expert investigation with Claude Opus 5.5 costs about $0.30; a small model costs a fraction of a cent. Resend and OpenRouter bill you directly.

## An example case

This is trimmed output from `go run ./cmd/nightwatch simulate -scenario attack`.

```text
+0.1s   page sent by email (update 1)
          Subject: NW-42 · Critical · An integration exceeded its normal read volume. Investigation is running.
+0.2s   investigator woke: recipe integration-activity.v1
+0.2s   get_identity_history  E3   ok
+0.2s   compare_activity      E4   ok
+0.2s   get_deployment        E2   ok
+0.2s   match_jobs            E6   ok
+0.2s   summarize_exposure    E7   ok
+0.2s   check_advisory        E5   ok
+0.2s   report by the scripted model, with no language model, verified by Watchman
+0.3s   update 2 sent by email
          Subject: NW-42 · Critical · Investigation finished: suspected misuse of an integration credential, confidence high. Human review needed.

Page before model: the page reached the email stand-in 52ms before the first model call.

NW-42   Suspected integration credential misuse          HUMAN REVIEW
        Access ledger        E7 Successful responses returned 84291 distinct
                             records in 84931 rows.
        Scheduler            E6 The scheduler has reported every approved job
                             for the window. Signed job receipts account for 12
                             requests, and 847 requests match no approved job.

Assessment suspected_misuse, confidence high
Confidence Watchman sets it from the evidence, not the model. Scheduler coverage
           is complete. The evidence counts match the signal. No approved job
           accounts for the requests above the baseline. Every supporting check
           answered.
Unknown    Who sent the unmatched requests.
           Whether the caller kept the returned records.
Decision   Review suspension and rotation with the integration owner.
ATT&CK     The rule that opened this case watches for these techniques. The
           mapping describes what the rule looks for. It is not a finding about
           this case.
           T1550.001 Use Alternate Authentication Material: Application Access
           Token
           T1119 Automated Collection

Case closed: the case-closed email arrived 23ms after the resolution, with NW-42.md (10,228 bytes).
```

The report names what the evidence does not show. The confidence level and the MITRE ATT&CK mapping come from code, not from the model. On a deployed instance, `nightwatch inspect NW-42 -ocsf` exports the case as an OCSF Incident Finding.

## Current limitations

Nightwatch has one complete investigation recipe: suspected misuse of an integration credential. Baselines are fixed values in the config. The demo uses synthetic records, identity history and a fictional advisory. Nightwatch reports findings and recommends actions; an opt-in mode that proposes fixes, a read-only view of releases and learned baselines are in the roadmap's Next list. The [design document](docs/design.md) marks each planned part.

## Documentation

- [docs/deploy.md](docs/deploy.md): set up Nightwatch in your Fly.io organization.
- [docs/connectors.md](docs/connectors.md): each Sprites connector, its access policy and its check.
- [docs/investigate.md](docs/investigate.md): investigate a log export on your computer, offline.
- [docs/simulate.md](docs/simulate.md): run the whole system on one machine.
- [docs/design.md](docs/design.md): architecture, evidence contract, routes and risk table.
- [docs/threat-model.md](docs/threat-model.md): what each part can and cannot do when an attacker controls it.
- [SECURITY.md](SECURITY.md): how to report a vulnerability, and the OWASP mapping.
- [CONTRIBUTING.md](CONTRIBUTING.md): checks, package layout and rules for changes.
- [ROADMAP.md](ROADMAP.md): built, in progress, next and not planned.

## License

[Apache-2.0](LICENSE)

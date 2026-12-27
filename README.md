# Nightwatch

**Your app returned 84,291 records in one minute. Was that your scheduled sync?**

Nightwatch is an open-source security agent for developers who run their own services on Fly.io. It watches how your services use their integration credentials. Your app sends it short audit events: which integration read what, how much, and from which region. When a credential reads far more than its baseline, Nightwatch emails you within about a minute, before any AI runs. An investigator then wakes on a Fly Sprite. It checks the activity against private evidence, such as the signed receipts of your scheduled jobs. A second email brings its verdict, with a confidence level that code sets from the evidence. The private case page holds the full report, and every claim in it cites the evidence behind it.

Nightwatch only reads and reports. It never looks at your code and needs no access to your repositories. It never changes your code or infrastructure, never opens pull requests, and never probes or attacks anything. It tells you what happened, what the evidence shows, where the evidence ends and what it recommends. You decide what to do.

It runs in your own Fly.io organization with three Sprites connectors: a model provider, email, and a route to its own private evidence service. No Sprite holds a third-party key.

We built Nightwatch for [Fly.io Hack-mas](https://fly.io/hackmas/), December 26, 2026 through January 1, 2027. The [roadmap](ROADMAP.md) lists what is built and what comes next.

## What a case looks like

This is the trimmed output of `go run ./cmd/nightwatch simulate -scenario attack` on a laptop. The services are the real ones. A fixed script plays the model, and a local stand-in plays Resend.

```text
== attack: a crawl that no approved job explains ==
Model: scripted. Fixed rules play the investigator's model. No language model runs.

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

The page went out before the first model call. The confidence level and the MITRE ATT&CK mapping come from code, not from the model. At the end, the simulation resolves the case as an operator would, and the case file arrives by email. `nightwatch inspect NW-42 -ocsf` prints the same case as an OCSF Incident Finding, so a SIEM can ingest it.

### Same spike, two answers

An alert on volume alone cannot tell a breach from a backfill. Nightwatch checks who approved the work. The simulation and the live demo run the same crawl twice, with the same credential, records and provider advisory.

| | Attack run | Control run |
| --- | --- | --- |
| Signed scheduler receipt for the crawl | None | Covers every crawl request |
| `match_jobs` | 12 matched, 847 unmatched, coverage complete | Every request matched, coverage complete |
| Assessment | `suspected_misuse` | `attributed_to_approved_job` |
| Recommendation | Review suspension and rotation | Review the provider's guidance |

A person closes both cases. Nightwatch never revokes, blocks or deploys anything.

## How it works

1. **Watchman** is an always-on rule engine on a Fly Machine. It counts reads per credential in one-minute windows. A read surge opens a critical case and queues an email page at once. A read from a new region opens a moderate case for triage.
2. **The investigator** sleeps on a Sprite until Watchman wakes it. For a critical case, the Expert model chooses evidence queries: at most 5 model calls and 12 tool calls. For a moderate case, a smaller Guard model makes one query and decides whether a person must look.
3. **The evidence service** is private. It holds the audit data and answers with counts, coverage flags and opaque references only.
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

## Why it is safe to run

An agent that reads your audit trail is a target. Nightwatch limits what a taken-over part can do.

- **No keys in any Sprite.** The OpenRouter and Resend keys live in Sprites connectors. The connector gateway adds them on the way out.
- **One private destination.** The Fly private network connector admits only the investigator, and only `<prefix>-evidence.internal` on port 8080.
- **Watchman can only knock.** Its Sprites token has the `proxy` action on two Sprites and one port. It cannot run commands on them. Each Sprite accepts only requests that Watchman signed with Ed25519.
- **Case grants.** Each investigation gets a short-lived grant for one case, a fixed list of tools and a time window.
- **Strict disclosure.** The model sees counts, coverage flags and opaque references. It never sees region names, job IDs, approvers, record references or raw logs. Tests plant marker strings in every private field and fail if one leaks.
- **Claims need evidence.** Every claim cites an evidence ID. The investigator and Watchman both reject invented IDs, verdicts that contradict the counts, and words that claim proof.
- **Pages never wait for a model.** A read surge pages before inference, and a model outage ends in the rule-based report.
- **Approved models only.** OpenRouter requests forbid fallback routes and providers that store or train on prompts.
- **Checked boundaries.** `nightwatch doctor` checks from inside each Sprite that it reaches only its own connectors.

The [threat model](docs/threat-model.md) lists what an attacker gets from each part, and what stays open. [SECURITY.md](SECURITY.md) maps the OWASP Top 10 lists for LLM and agentic applications to these controls.

## Try it on your laptop

You need Go and a clone of this repository. You do not need a Fly.io account, Sprites or an internet connection.

```sh
go run ./cmd/nightwatch simulate
```

The command runs the attack, the approved backfill and a model outage through the real services on loopback addresses. It prints each case as the on-call person sees it and ends with a scorecard. With `-repeat N`, the scorecard counts correct answers, false alarms, missed attacks, cost and how often the rule-based report took over. The [simulate guide](docs/simulate.md) explains the options, including runs against a real model.

## Deploy it on Fly.io

```sh
go install ./cmd/nightwatch
nightwatch setup
```

Setup takes a Fly.io organization to a working Nightwatch: the Fly apps, two Sprites, the private network connection, a doctor report and a test email. It shows a plan and asks once before it changes anything. A second run does only what is missing. You add the OpenRouter and Resend connectors in the Sprites dashboard while setup waits. The [deploy guide](docs/deploy.md) covers each step, and the [connectors guide](docs/connectors.md) covers each connector.

Without the demo, the two always-on Machines cost about $4.38 a month. Both Sprites sleep between cases, and a quiet service makes no model calls. One Expert investigation with Claude Opus 5.5 costs about $0.30.

## What it does not do yet

Nightwatch has one complete recipe: suspected misuse of an integration credential. It uses fixed baselines. The live demo uses synthetic records, identity history and a fictional advisory. Notify-and-report is the default and stays the default. An opt-in fix mode, a read-only view of your releases and learned baselines are in the roadmap's Next list. The [design document](docs/design.md) marks each planned part.

## Documentation

- [docs/deploy.md](docs/deploy.md): set up Nightwatch in your Fly.io organization.
- [docs/connectors.md](docs/connectors.md): each Sprites connector, its access policy and its check.
- [docs/simulate.md](docs/simulate.md): run the whole system on one machine.
- [docs/design.md](docs/design.md): architecture, evidence contract, routes and risk table.
- [docs/threat-model.md](docs/threat-model.md): what each part can and cannot do when an attacker controls it.
- [SECURITY.md](SECURITY.md): how to report a vulnerability, and the OWASP mapping.
- [CONTRIBUTING.md](CONTRIBUTING.md): checks, package layout and rules for changes.
- [ROADMAP.md](ROADMAP.md): built, in progress, next and not planned.

## License

[Apache-2.0](LICENSE)

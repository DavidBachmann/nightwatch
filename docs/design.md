# How Nightwatch works

This page explains the design of Nightwatch: what each part does, what the AI may decide and what happens when something fails. Read it after the [README](../README.md) and before you change the code or trust a page at night. The [reference](reference.md) has the tools, the routes and the record formats.

Three rules shape everything below:

1. **Plain code decides when to wake you.** The AI explains a case. It never decides whether a held page goes out. A case about a new caller can first get a quick triage by the AI, and it pages when that fails.
2. **Nobody takes the AI's word for a fact.** Every finding names its evidence, and the Detector checks the report against evidence that it fetches itself.
3. **The AI can only read.** It has no tool that changes anything. A person approves every action on your app.

## What runs where

```mermaid
flowchart LR
    logs[Your app's logs] --> detector
    subgraph machines[Fly Machines]
        detector[Detector, always on]
        evidence[Evidence service, asleep until needed]
    end
    subgraph sprites[Fly Sprites, asleep until needed]
        notifier[Notifier]
        investigator[Investigator]
        responder[Responder, optional]
    end
    detector -- "signed page" --> notifier --> you[You]
    detector -- "signed job" --> investigator
    investigator -- "queries for one case" --> evidence
    investigator --> model[Model provider]
    detector -- "stores and re-reads evidence" --> evidence
    detector -- "action you approved" --> responder --> app[Your app's admin port]
```

The arrows show who opens each connection. The Detector sends an HTTP request to the Sprite's URL, and the answer comes back on the same request. It uses the URL because a Machine cannot open a private network connection to a Sprite. No Sprite calls the Detector, so a Sprite that an attacker took over has no route to it.

| Part | What it does | Why it is separate |
| --- | --- | --- |
| Detector | Reads the logs, applies the rules, keeps the cases, decides about pages and checks reports. It also serves the operator pages. | It must work when every model and every Sprite fails. It never calls a model. |
| Evidence service | Stores the evidence and answers the Investigator's queries, one case at a time | It keeps private values away from the AI. The AI's side gets counts and short references, and the Detector gets the real values. |
| Investigator | Runs the AI agent | It handles model output, so it gets the least access: read-only queries and one model connector. |
| Notifier | Sends fixed messages by email, Slack or your own channel, without AI | It is the only part that can contact people. The AI cannot reach it. |
| Responder, optional | Carries an action that you approved to your app | It holds no model and no key that could sign an action. |

The Detector and the evidence service each keep one SQLite database on a Fly volume. All parts come from one Go binary, with one subcommand for each role.

The evidence Machine stops when nobody calls it, and the Fly proxy starts it on the next request. That takes a few seconds. Before a job, the Detector waits up to 30 seconds for it. A page that you open during the start can say that the evidence service did not answer, also more than once. A later read shows the evidence.

### Why the agent runs on a Sprite

- **No keys.** The connector gateway adds each provider key outside the Sprite. [The connectors guide](connectors.md) explains it.
- **No open internet.** Fly enforces the Sprite's network rules outside the Sprite, so code inside cannot lift them. The rules allow the connector gateway and, for the Investigator, the evidence service.
- **One Sprite for each permission.** The part that runs the AI cannot send messages, and the part that sends messages cannot reach the AI's evidence.
- **Sleep between cases.** You pay for the agent while it works.

The disk is not a memory for the agent. It holds the program, finished results for 24 hours and the used request numbers.

### How a Sprite wakes and sleeps

A request to a Sprite's URL wakes it within seconds, and an open request keeps it awake. A Sprite URL must send its first byte within 100 seconds, and an investigation can take longer. So the Investigator starts its answer at once and sends a space every 20 seconds until the report is ready.

An idle Sprite is suspended after 30 seconds by default, and its processes are saved with their memory. If Fly cannot suspend it, the Sprite stops, and its services start again on the next request. A quiet night therefore never wakes the Investigator and calls no model. The Notifier does wake: while a watch may page, the Detector asks it every 6 hours whether the approved recipients are still current.

Two checks protect each wake request. The Detector's Sprites token allows only HTTP requests to port 8080 of the Nightwatch Sprites. It cannot run a command there or read a file. The Detector also signs each request with its private Ed25519 key. The signature names the receiving service and holds a timestamp and a number that works once. A Sprite holds only the public key and refuses every other request.

## From a log line to a checked report

### 1. The Detector stores the request

You [connect a Fly app](deploy.md#connect-your-app) with a mapping. The mapping names the log fields that Nightwatch may read, such as time, method, route template, status and credential ID. A field that the mapping does not name never enters Nightwatch. Neither do headers, raw paths, query strings and bodies.

The Detector subscribes to that app's log stream and stores one record for each completed request. The stream keeps no history. When the connection breaks, the Detector records a gap, and the gap stays visible after the stream recovers.

An app can also post its own access events to the Detector. The [intake contract](reference.md#intake-contract) describes them. The demo app can use this path.

### 2. A rule opens a case

| What opens a case | First page | Investigation |
| --- | --- | --- |
| A match of your [watch](scenarios.md) | At once, when paging is enabled for the watch | When the watch has a question |
| Far more requests by one caller than usual | Held for approved work, as step 3 explains | Surge |
| A surge of failed sign-ins | At once | Sign-in |
| A new caller, a change of callers, or one caller that reads far more distinct records | After a quick triage, unless signed job records explain it | Triage, or access when the case is about one request |
| An operation that the app never served before | At once | None |
| For posted events: 500 reads or more in a minute, and ten times the configured number | Held, as above | Surge |
| For posted events: a new region | After triage | Triage, or access when the case is about one request |

"Usual" is the same time of day on up to seven earlier days. [The guide to learned baselines](usual.md) has the exact thresholds. A repeat of the same signal joins the open case, so one long attack does not open a hundred cases.

Every query about a caller needs one named caller. A break that names none, such as a new operation, therefore gets no investigation. It pages at once and says so.

The Detector writes the case, its job and any page in one database transaction. A crash cannot leave a case without its page.

### 3. The page goes out, or waits for approved work

A large backfill looks like a crawl. If your job scheduler signs a receipt for each job, the Detector can tell them apart. So it holds the first page of a surge for up to two minutes, in case a receipt comes late.

During the hold, a fixed rule compares request IDs. It asks the evidence service whether every request in the case has two records: a response receipt from the app and a job receipt with a valid signature. It checks when the case opens, then every 10 seconds, and one last time 5 seconds before the deadline.

- **Every request is explained.** The Detector drops the page and resolves the case. The case stays in the list with the evidence for that decision.
- **Anything else.** The page goes out at the deadline. One unexplained request is enough.
- **No scheduler is connected.** No receipt can ever come, so the page goes out at once. This is the normal setup without the demo.

The rule's times depend only on the hold. A slow, silent or wrong AI changes neither the decision nor the time. A case about a single unexpected read always pages. A receipt can show which job made the read, but not why. [The receipts guide](receipts.md) covers signed receipts.

### 4. The Investigator works on the case

The Detector registers the case with the evidence service and creates a **case grant**. This is a signed token for one case, a fixed list of tools and one time window. It expires 60 seconds after the longest time that a job may take. The Detector then wakes the Investigator with the case, the grant and a deadline.

[The agent loop](#how-the-agent-loop-works) below explains what happens inside. The Investigator returns a report, or a report from fixed rules when the AI fails.

For a watch with a question, the Detector first copies the requests that matter, at most 2,000. The copy holds the minute of the match, the hour before it and the same time on the seven days before. All queries run on that copy. The Detector keeps its own, so it can calculate each answer again.

### 5. The Detector checks the report and tells you

The Detector fetches the evidence itself and [checks the report](#how-the-detector-checks-a-report). A report that passes appears on the case page. A report that fails stays on record, and you see one from fixed rules instead.

If the first page is still held, it carries the finding. Otherwise the finding follows as an update. For a watch, an update follows only a page, so a watch that only observes sends nothing. The message has a fixed sentence for the finding and the Detector's own counts. It holds no text that the AI wrote.

### 6. A person closes the case

You acknowledge and resolve a case on its page or with the CLI. Resolving it needs a reason, and it can send you the whole case as a Markdown file by email. The Detector resolves a case itself only when it dropped the page as approved work. A later signal opens a new case.

## What the Detector decides and what the AI decides

| Question | Who decides |
| --- | --- |
| Does this open a case? | The Detector, by rule |
| Does a held page go out, and when? | The Detector, by rule |
| Which kind of investigation runs, over which time and with which tools? | The Detector and fixed recipes in code |
| Which queries to make, and which leads to follow? | The AI, within the recipe |
| What does the evidence mean? | The AI, within an assessment table that the Detector enforces |
| Which counts does the report show? | Code checks or copies them, as [the check](#how-the-detector-checks-a-report) explains |
| How confident is a surge report? | Code. The AI never sets or sees the [level](reference.md#confidence-levels). |
| Which action does the case offer? | The Detector, from the checked report and its config |
| Does the action happen? Does the case close? | A person |

There is one place where the AI's answer can keep a message from you. For a new caller or a new region with more than one request, a small model makes a quick triage before any page. It may answer "observe" only when signed job receipts cover every request of the signal. The Detector checks that against its own evidence. Every other answer, and every failure, pages you. Without a scheduler, "observe" can never pass, so these cases always page.

Why leave the page to a rule? Whoever controls the traffic can try to influence what the AI concludes. They cannot influence a comparison of request IDs with signed receipts, unless they hold the scheduler's key or [control the evidence service](threat-model.md#the-evidence-service).

## How the agent loop works

The loop around the model is our own code, in `internal/investigator`. It is small on purpose: it sends messages to a model, runs the queries that the model asks for and accepts one final report. The model has no shell, no files, no web access and no way to add a tool.

### Recipes

A recipe is the fixed frame of one kind of investigation. It sets the prompt, the tools, the limits and what the model must check before it may report.

| Recipe | It answers | Model calls | Queries | Required first |
| --- | --- | --- | --- | --- |
| Surge, `integration-activity.v1` | Does approved work explain the traffic, and what did it return? | 5 | 12 | Compare with signed jobs and with usual activity |
| Access, `access.v1` | Which job made this one unexpected read, and what else did it touch? | 5 | 8 | Try to link the request to a job |
| Sign-in, `sign-in.v1` | What did the sessions do that started during the failed sign-ins? | 5 | 7, for at most 4 sessions | List the sessions |
| Watch, `watch.v1` | Your own question about a match | 6 | 10 | None. One comparison of periods before the report. |
| Triage, `integration-triage.v1` | Does this need a person? | 2 | 1 | None |

The model that runs the first four is called the **Expert**. The model that runs the triage is called the **Guard**. One model does both jobs, unless you [name another one for the triage](deploy.md#flags-without-a-question).

The required checks are few, so that a report cannot skip the obvious. The rest is the model's choice. In a surge, it decides whether a recent release, a permission change or the response pattern is worth a query. In a sign-in case, it picks the sessions to follow. For your own question, it picks every query. The case page marks which queries the model chose.

### One turn

1. **Reserve the cost.** The loop calculates the most that the next call can cost. It uses the input size, the output limit and the price. If that does not fit under the cap, the model gets no more calls. The cap is $1 for each run by default.
2. **Call the model.** The call goes through the connector gateway. It has an output limit and a time limit of 100 seconds.
3. **Check the queries.** The loop checks every argument against the tool's schema. A bad argument returns an error that names the rule it breaks, so the model can fix it. A refused query still counts.
4. **Run the queries.** Up to four run at the same time. The evidence service checks the grant again and gives each answer an evidence ID, such as E4.
5. **Filter the answers.** The loop passes on only the fields on that tool's list. It replaces or drops a value of the wrong form. Explanations from the evidence service become short codes.
6. **Continue or report.** The model asks for more, or it submits its report. In its last turn, the loop tells it to submit.

The model gets a second chance where that helps. A provider that is overloaded gets up to two retries. An answer that is cut off at the output limit gets one request for a shorter one.

### Checks, one repair and the fallback

The report is a form with fixed fields, not free prose. The loop checks it with the same code that the Detector uses later. A report that fails goes back to the model with the full list of problems, and the model may repair it once. The triage has no repair round.

The **fallback** takes over in all other cases: a second bad report, a failed or refused model call, a spent budget, no calls left or no time left. The loop keeps up to 35 seconds of every job for it. The fallback makes the required queries that are missing and fills a report from fixed sentences. It never guesses. When it cannot answer your question, it says so, and a person reviews the case. For a triage, it answers "insufficient evidence", which pages you.

Without any model connected, every job runs this way. The pages still work, and the reports are plainer.

### No memory

Each job starts from its own case. Nothing that the model wrote in one case reaches another. The Investigator keeps finished results for 24 hours, only to answer a repeated request for the same job.

## How the Detector checks a report

The Investigator is less trusted than the Detector. It runs a model and talks to a provider. So the Detector does not accept that a report passed the first check. It checks the report again.

It fetches the case's evidence from the evidence service with its own token. It then works out which facts that evidence supports, for the exact time window of the signal. How much it can repeat depends on the case:

| Investigation | What the Detector does with the numbers |
| --- | --- |
| Watch | It calculates every answer again from its own copy of the requests. One difference rejects the report. |
| Sign-in | It throws the Investigator's counts away and builds the report again. Only the AI's choices, its short observations and its summary remain. |
| Access | It works out the link and the job's counts again from the private records. Then it asks the evidence service to decide the link once more, at that moment. |
| Surge and triage | It compares the report with the answers that the evidence service stored. It does not run the queries again. |

After the numbers come the rules:

- **Every finding cites evidence of this case.** An unknown evidence ID rejects the report.
- **The assessment must fit the facts.** For example, "suspected misuse" needs complete reports from the scheduler and at least one unexplained request. "An approved job explains it" needs zero unexplained requests. With partial reports, only "insufficient evidence" passes.
- **"It looks like earlier use" needs history.** A watch report may say so only with at least three complete earlier periods that show the operation.
- **Numbers in the text must be real.** In a watch or sign-in report, each number must appear in the evidence. In a surge report, this applies when the evidence includes the response pattern. In an access report, it applies to the link and the job's counts.
- **No claim of proof, no links and no hidden characters.** A report must also list what the evidence cannot tell.

The recommended action must fit the assessment too. Every rejected report shows a fixed-rule report in its place, and the case says that the Detector refused the first one. If the evidence service does not answer, the case shows no report and says that the Detector could not check it.

**This check has a limit.** It knows that a number is real. It does not know that a sentence uses the number correctly. "16 sign-ins failed" passes when 16 sign-ins succeeded. So each finding links to its evidence. For a watch, the case page also shows the query and its largest groups beside the finding. Compare the two before you act.

## How a page is delivered

The Detector keeps every message in its database until a provider accepts it.

1. **Send.** The Detector wakes the Notifier with a signed request. Each message has a key that stays the same for every retry.
2. **Fill a template.** The Notifier fills a fixed text. It gets the case ID, the severity, the symptom, the time and a private link. A symptom can hold your watch's name, the operation and counts. It never holds text from the AI or an evidence record.
3. **Choose the recipients.** They come from the Notifier's own config. Nothing in a request, an event or a model answer can add one.
4. **Record the receipt.** The Detector stores the provider's receipt. It proves that the provider accepted the message, not that anyone read it.

A failed attempt is retried up to 10 times by default. The wait grows from about 2 seconds to at most 60. The messages of one case go out in order. A later one waits until the earlier one was accepted or has used all its attempts.

A timeout is the hard case, because the message may have gone out. The Notifier remembers for 24 hours which keys it has sent, and it answers a repeat with the stored receipt. Resend also uses the key to stop a second copy. A channel without such a feature can deliver the same page twice. Every message shows its case ID and update number, so you can recognize a repeat.

A watch pages only the recipients that you tested. When you enable paging, the Detector records the version of the route's recipients. If somebody changes the recipients later, the watch's pages wait until you send a new test page. [The operating guide](operate.md#watches) explains how to release them.

The link in a message opens only through your own private connection to the Detector. It carries no password or token.

## How an approved action works

This part is optional and off by default. A case can offer one narrow action on an app that supports it. Today that is the demo app.

| Action | Offered when | Effect in the app |
| --- | --- | --- |
| Revoke a key | A checked report on the key's case recommends a review of the key, or escalation | The app refuses the key |
| End a session | A checked sign-in report names the session for review | The app refuses the session |
| Reset an account | The same, on an app that supports it | All sessions of the account end, and the old password stops working |

1. **Offer.** The Detector builds the action from the case and its own config. The key must be on your list. The AI's report can lead to an offer, but it cannot name a target that the Detector did not check.
2. **Approve.** You review the target and the effect, and approve. The approval lasts five minutes.
3. **Check again and sign.** The Detector checks that the case is open, the target is the same and the approval is unused. It signs an action that lasts two minutes.
4. **Carry it out.** The Responder forwards the signed action to the app's admin port. The app checks the signature, the target and the time. It accepts each approval once.
5. **Handle an unclear answer.** After a timeout, the Responder first asks the app for the state of the target. It repeats the action only when the app says that it was not applied. If nobody can tell, the case says "unknown".
6. **Watch the effect.** The app's "done" is not proof. Five seconds later, the Detector starts to count requests in the logs. It calls the effect verified when the target gets refused and nothing with it succeeds. One success makes it failed. No request leaves it unverified.

No model takes part after the offer. An action does not undo what was already read. [The containment guide](contain.md) has the setup and the exact conditions.

## What the model provider receives

Your raw log lines never go to the model provider. The evidence service keeps two versions of every answer. The Detector and you see the full one. The Investigator gets the **strict** one, which each tool builds field by field from a fixed list.

What the provider receives depends on the kind of case:

| Case | The first message holds | Query answers add |
| --- | --- | --- |
| Watch | The watched operation, the time, counts and your question. A watched caller is "C1". | Approved operations, outcomes, statuses, region codes, counts and times. Callers are C1, C2 and tenants T1, T2. |
| Failed sign-ins | The time and the counts of failed and successful sign-ins | The session and account references that your app made, counts and times. Operations are O1, O2. |
| Surge, access and triage | The time, counts, and the names of the app, the environment, the feed or integration **and the credential ID, as your app logs it** | Counts, times and references, such as R1 for a region or J1 for a job |

The provider also receives the prompts, which are public in this repository, and the model's own earlier turns.

So callers are fully hidden behind aliases only in watch cases. In a surge, access or triage case, the provider sees the ID of the one credential in question, such as `key_thumbnails`. It never sees the key itself, because Nightwatch never has it. If your logs use an email address or a person's name as the credential ID, map another field.

These values never reach the provider: record IDs, request IDs, job IDs, names of approvers and the text of provider advisories. Tests put marker strings in the private fields. They fail when one appears in a model request, a tool answer or a log.

Your question goes out exactly as you wrote it. Do not put a secret or a customer's name in it.

OpenRouter requests skip providers that keep your data and may train on it, and they forbid a fallback to another provider. This is not zero retention. [The connectors guide](connectors.md#openrouter) has the settings. Pages go through your mail or chat provider, which sees the message text.

## What fails, and how it recovers

| What fails | What happens |
| --- | --- |
| The model, its provider or the budget | The fallback writes the report. A held page keeps its decision and its time. |
| The Investigator does not wake, or its answer is lost | The Detector tries a job up to three times, with 30 to 120 seconds between tries. A finished result is stored, so a retry gets it without a new investigation. After three failures, the case asks for a person. |
| The Investigator returns a false report | The Detector's check rejects it. |
| The evidence service, before the job starts | A held page goes out at once, because no receipt check is possible. The job is retried. |
| The evidence service, during the hold | A check without an answer drops nothing. The page goes out at the deadline. |
| The Notifier or the mail provider | The Detector retries, as [above](#how-a-page-is-delivered). After the last attempt, the page counts as failed. The case page and `GET /healthz` show it. Nightwatch has no second route that takes over. |
| The Detector restarts | Cases, jobs, pages and approvals are in the database. It continues them, and it sends every held page whose deadline has passed. |
| The Detector is down | **Nothing watches and nothing pages.** Log lines from that time are lost to Nightwatch. The feed shows a gap. |
| The log stream breaks | The Detector reconnects and records the gap. A window with a gap never counts as a quiet window. |
| Your app stops logging caller IDs | Nightwatch [warns you](operate.md#check-that-a-watch-can-still-see-a-match) that the watch cannot recognize its caller. |
| A noisy night opens many cases | At most four jobs run at once, and at most two of them for watches. A watch starts at most 10 investigations a day, and all watches together 20. Pages do not wait for these limits. |

The Detector is safe to stop at any time, because a retry cannot do harm. Each attempt at a job has a number, and a late answer from an old attempt is discarded. Each message keeps its key. The app accepts each approval once.

## Limits that you should know

- **The Detector is a single point of failure.** It is one Machine with one database. It cannot report its own death. Let an outside monitor read `GET /healthz`, which shows the last posted event, the oldest waiting page and the failed pages. Paired log lines do not count as posted events there, so check the feed on the coverage page.
- **Nightwatch makes no backup and keeps every request.** Both databases only grow. Fly extends each volume up to 5 GB, and takes a daily snapshot that it keeps for a few days. Above 5 GB, raise the limit in `deploy/fly`, or rotate the database yourself.
- **The logs show what happened, not why.** Nightwatch cannot tell who used a key or whether they kept the data. It never calls a system clean.
- **A valid fact can support a weak conclusion.** The checks reject wrong numbers and wrong combinations. They do not judge the reasoning.
- **An investigation of a surge or a new caller needs setup.** The evidence service must know the credential, under `credentials` in its config. Otherwise it refuses the case, you still get the page, and no investigation runs. These cases also count from [response receipts](reference.md#response-receipts), which your app must send. A sign-in case needs the app's session records instead. A watch needs only your logs.
- **The scheduler key can hide an attack.** Whoever holds it can sign a receipt for any request. Keep it away from the workers that it vouches for.
- **No cost cap covers several jobs.** Set a credit limit on the provider key. It is the only hard limit.
- **One operator token allows everything that an operator can do.** There are no separate roles.

The [threat model](threat-model.md) lists what an attacker gets from each part. The [roadmap](../ROADMAP.md) lists what we plan to change.

## OWASP risk mapping

**Free text from your logs never reaches the model.** Nightwatch reads only mapped fields, and it checks their form. The model gets counts, flags, times and short identifiers. An identifier such as a credential ID has at most 128 characters, only letters, digits and `.:/_-`, and no spaces. In a watch case, the model also sees region codes and the route templates that you approved. A log message, a header, a URL or a request body has no path to it.

A name could still try to give an order, such as a strange route template. The prompts say that names are data. An order that got through would meet read-only tools and a checked report.

The table covers the OWASP Top 10 for Agentic Applications (2026) and for LLM Applications (2025). "Gap" marks a risk that Nightwatch does not fully answer.

| Risk | Control | Where |
| --- | --- | --- |
| ASI01 Agent Goal Hijack, LLM01 Prompt Injection | The Detector sets the goal, the recipe and the time window. No free text from logs reaches the model. Two parts check the report. | `internal/investigator`, `internal/report` |
| ASI02 Tool Misuse and Exploitation | All 14 evidence tools only read. The case grant fixes the case, the tools, the window and the lifetime. | `internal/grant`, `internal/evidence` |
| ASI03 Identity and Privilege Abuse | No Sprite holds a provider key. `nightwatch doctor` checks from inside each Sprite what it can reach. | [connectors.md](connectors.md), `internal/doctor` |
| ASI04 Agentic Supply Chain, LLM03 Supply Chain | Every tool is Go code in this repository, and nothing loads at run time. Go modules and CI actions are pinned. Gap: no release exists yet, so you build from the checkout. | `go.sum`, `.github/workflows` |
| ASI05 Unexpected Code Execution | Nightwatch never runs model output. The model has no shell, code or file tool. | `internal/investigator` |
| ASI06 Memory & Context Poisoning, LLM04 Data and Model Poisoning | No memory between cases, no training and no document store. Job receipts, which can clear a case, need a valid signature. | `internal/investigator/store.go`, `internal/receipt` |
| ASI07 Insecure Inter-Agent Communication | Each wake request has a signature for one receiver and works once. Gap: evidence queries use plain HTTP inside Fly's encrypted private network. | `internal/wakesig` |
| ASI08 Cascading Failures | A held page never depends on the AI. Failed jobs stop after three attempts. A slow Sprite does not block intake. | `internal/detector` |
| ASI09 Human-Agent Trust Exploitation, LLM09 Misinformation | Findings cite evidence, reports list unknowns, and no text may claim proof. Pages hold no AI text. Code sets the confidence level. | `internal/report` |
| ASI10 Rogue Agents, LLM06 Excessive Agency | The Investigator cannot write to your app or contact anyone. The evidence service logs every query in a table that refuses changes. A person approves every action. | `internal/evidence/audit.go`, `internal/responder` |
| LLM02 Sensitive Information Disclosure | Two filters with fixed field lists, and tests with marker strings. Gap: outside watch cases, the provider sees the credential ID. | `internal/evidence`, `internal/investigator` |
| LLM05 Improper Output Handling | Reports hold no links or hidden characters. Pages escape all text and have a strict Content-Security-Policy. | `internal/detector` |
| LLM07 System Prompt Leakage | The prompts hold no secret. They are in this repository. | `internal/investigator` |
| LLM08 Vector and Embedding Weaknesses | Nightwatch uses neither. | None |
| LLM10 Unbounded Consumption | Limits on calls, time and cost for each job, and daily limits for watches. Gap: no monthly cap. | `internal/investigator`, `internal/cases` |

## How to try it

`nightwatch simulate` runs every part on your computer with synthetic traffic, without a Fly account. It can replay an attack, approved work, a model that fails and a Sprite that does not wake. It checks that the page went out, or stayed back, as this page says. See [the simulation guide](simulate.md). [CONTRIBUTING.md](../CONTRIBUTING.md#where-things-live) shows where each part lives in the code.

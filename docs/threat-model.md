# Threat model

Nightwatch reads audit data and calls a model, so it is itself a target. This page lists what an attacker gets from each part of the system, and what stays out of reach. It describes the code in this repository and the deployment that `nightwatch setup` creates. The [design document](design.md#10-data-protection-and-threat-model) has the reasoning and the OWASP risk table. [SECURITY.md](../SECURITY.md) explains how to report a vulnerability.

Names below use the default app prefix `nightwatch`. With another prefix, the evidence host is `<prefix>-evidence.internal`.

## Trust roots

Three things decide what Nightwatch believes. Protect each of them like a production deploy credential.

- **The Watchman Machine.** It holds the case grant key and the wake-signing private key. It also holds the operator token, the Sprites token and its evidence service token. It decides which reports operators see.
- **The scheduler signing key.** A signed scheduler receipt attributes requests to an approved job. Whoever holds the key can make an attack look like approved work. Watchman drops the page of a critical case that it verifies as approved, signed work, so the key can also stop a page from going out. Job receipts are optional: an installation without a scheduler has no such key, and its pages never wait for one.
- **The Fly.io organization and its Sprites connectors.** An organization admin can change a connector's access policy. The doctor's organization check finds such a change when it runs, but it cannot prevent it.

## If an attacker controls a part

| Part | They can | They cannot |
| --- | --- | --- |
| The investigator Sprite | Call the model through the connector gateway until the provider's credit or key limit stops them. The per-job cost cap runs inside the Sprite, so it no longer applies. Use a live case grant from a wake request (see the grant row). Reach `nightwatch-evidence.internal:8080`. Reach the connector gateway at `sprite.internal`. | Read a connector key. Use the Resend or Slack connector. Reach a public Internet host, because its egress policy allows only `sprite.internal` and the evidence host. Reach any other host on the private network, including Watchman. Read the operator projection: region names, job IDs, approvers, record references and advisory text. Sign a wake request, because the Sprite holds only the public key. |
| The notifier Sprite | Send email through the Resend connector, to any recipient and from any sender that the Resend key allows. Post to Slack wherever the bot is a member, when Slack is connected. | Read a connector key. Reach a public Internet host, because its egress policy allows only `sprite.internal`. Reach the private network or the evidence service. Call a model. Sign a wake request. |
| Watchman's Sprites token | Send HTTP requests to port 8080 on the two Nightwatch Sprites, which wakes them. With the optional `start` action, start them too. | Run commands, read files, change configuration or reach other Sprites. Get a request accepted: each Sprite rejects a request without a valid Watchman signature for its own audience. |
| A case grant, copied from a wake request | Make tool calls from a host that reaches the evidence service. The calls stay within its case, its tools and its time window. The evidence service allows 20 calls per grant by default. The grant expires at the job deadline plus 60 seconds. The service refuses any grant with more than one hour left. | Query another case. Read the operator routes. Change its own case, tools, window or lifetime, because an HMAC signature covers them. |
| A collector token, such as the demo API's | Send events to Watchman for its own source, or response receipts to the evidence service. Fake events can open a case or add noise to a window. | Sign a scheduler receipt. Read evidence or cases. |
| The scheduler signing key | Attribute requests to an approved job, which hides an attack. Suppress the page of a critical case: when signed receipts cover every request of the case, and the model attributes the activity to them, Watchman sends no page. **This is a trust root.** | Change events, response receipts or Watchman's rules. Suppress a page for a request that has no response receipt, because Watchman checks every case request by its ref. Delay a page past the triage deadline. |
| The Watchman Machine | Everything that Watchman does: mint grants, sign wake requests, read the operator projection, page through the notifier and decide which report operators see. **This is the main trust root.** | Read connector keys. They exist only in the Sprites gateway. Choose page recipients, which the notifier config fixes. |
| The operator token | Read every case, including the operator projection. Acknowledge and resolve cases, and send test pages. A resolution sends the case file to the configured recipients. | Change rules, evidence, recipients or reports. |
| A model provider, or a model that writes hostile text | See the strict projection of each case it serves. Return a wrong report. | Get a report shown that cites unknown evidence, contradicts the scheduler counts or claims proof. Links and hidden characters fail too. The investigator and Watchman both check every report. Put text in a page email, because pages use fixed texts. Close a case. |
| A field in an event or receipt | Nothing beyond its own value. | Reach the model as free text. A field reaches the model only as a count or as a short identifier. An identifier has at most 128 letters, digits and `.:/-_` characters. |

## Built-in limits

- Watchman holds the page of a read surge until the triage deadline, 2 minutes by default, so that a late signed receipt can still explain the requests. Watchman's fixed rule decides the page; the investigator's answer never does. Only Watchman's own check that every request of the case has a response receipt and a signed job receipt, before the rule's final check five seconds before the deadline, drops the page. That check compares request refs, never totals. A model outage, a refusal, a budget stop, a failed wake, an answer that fails the check or a misleading report changes neither whether nor when the page goes out. Watchman cuts the investigator's call before the final check. When the evidence service answers that no job source is connected, the page goes out at once instead. That answer can only make a page go out sooner, never drop one, so an evidence service that lies about it cannot hide a case. A check without an answer keeps the hold.
- The investigator only reads and recommends. Its six evidence tools only read, and its one other tool submits the report or the triage. It has no delivery connector.
- Each Expert job makes at most 5 model calls and 12 tool calls. Its deadline is at most 300 seconds. It reserves the highest possible cost of each call against a cap of $1 per job by default.
- Every claim in a report cites an evidence ID that the evidence service issued. The investigator and Watchman both reject reports that cite unknown IDs, contradict the scheduler counts or claim proof. Watchman runs its check on evidence that it fetches itself.
- Code sets the confidence level of each checked report. The model never sets or sees it.
- OpenRouter requests forbid fallback routes and providers that store or train on prompts.
- The evidence service writes an audit row for every tool call on a case. Refused requests get one summary row per minute. Database triggers reject updates and deletes on the audit and evidence tables.
- `nightwatch doctor` checks each Sprite's connectors from the inside. It also checks that Watchman's token can wake a Sprite but not run commands on it.

## Residual risks and gaps

- A model can still draw a weak conclusion from valid evidence. A person closes every case that pages.
- Whoever controls the scheduler key or the Watchman Machine controls attribution. A stolen scheduler signing key can now suppress a page, not only change a verdict: receipts signed for the attacker's requests make the case look like approved work, and Watchman then sends no page. The case still opens and records why no page went out. One forged drop costs one case: Watchman resolves that case, and the next firing on the credential opens a new case that goes through triage again.
- Each Sprite's egress policy denies every public domain and allows the connector gateway. A connector service that accepts uploads can still carry out data that a Sprite holds. For the investigator, that is the strict projection of the cases it serves.
- A Resend key may be able to send from every domain in its Resend account. Give Nightwatch a separate Resend team with no domain of value, as [the connectors guide](connectors.md#resend) explains.
- Evidence requests use plain HTTP on the Fly private network, which runs over WireGuard. Every request still carries a signed case grant.
- When tracing is on, the operator's OpenTelemetry collector is a new destination. It receives case IDs, job IDs, model and tool names, token counts, statuses and times, and never case text or evidence values. Watchman follows no redirect from it, and requires https when it sends an API key, except to loopback, `.internal` or `.flycast` hosts.
- No cost cap spans several jobs. A credit limit on the provider key is the hard spending cap.
- One operator token covers every operator action. Roles and single sign-on are on the roadmap.
- The evidence tables only grow. Retention means exporting the database file and starting a new one, and that rotation is not built.
- The demo uses synthetic records, identity history and a fictional advisory. A real deployment needs a trusted source for each.

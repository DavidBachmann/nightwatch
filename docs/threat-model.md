# Threat model

Use this page to see what an attacker gets from each part of Nightwatch, what stays safe, and which gaps are known. It describes the code in this repository and the deployment that `nightwatch setup` creates. [How Nightwatch works](design.md) explains the parts. [SECURITY.md](../SECURITY.md) says how to report a vulnerability.

Names below use the default app prefix `nightwatch`. With another prefix, the evidence host is `<prefix>-evidence.flycast`.

Three terms appear often:

- A **case grant** is a signed token for the evidence service. It covers one case, a fixed list of tools and one time window.
- A **wake request** is a request that the Detector signs and sends to a Sprite.
- **Private values** are region names, job IDs, approvers, record references and advisory text. The evidence service gives them to the Detector and never to the investigator. [The model sees only listed fields](design.md#what-the-model-provider-receives).

## Trust roots

Three things decide what Nightwatch believes. Protect each of them like a production deploy credential.

- **The Detector Machine.** It decides which pages go out and which reports you see. It holds the case grant key, the private key that signs wake requests and approved actions, the operator token, the Sprites token and its evidence service token.
- **The scheduler signing key.** A signed job receipt says that approved work made a request. Whoever holds the key can make an attack look like approved work, and so stop a page. An installation without a scheduler has no such key, and its pages never wait for one.
- **The Fly.io organization and its Sprites connectors.** An organization admin can change a connector's access policy. The doctor's organization check finds such a change when it runs, but it cannot prevent it.

The evidence service can also [hide some cases](#the-evidence-service).

## One network path for two Sprites

With containment on, the investigator and the responder share the one Fly private network connection that an organization may have. It leads to the evidence service and the demo API's admin port, for both Sprites. So the network does not separate them. Signatures do:

- **The admin port acts only on an action that the Detector signed.** The action must name this app, and it lives 2 minutes. Each approval works once. Each action route takes only its own kind and a target that the app knows. The port refuses every other request and changes nothing.
- **The evidence service answers a query only with a valid case grant.** Only the investigator gets one, for one case.

`nightwatch doctor` checks both from inside the Sprites. The notifier is not on the connection and reaches neither port.

## If an attacker controls a part

### The investigator Sprite

What the attacker gets:

- Model calls, until the provider's credit or key limit stops them. The cost cap of a job runs inside the Sprite, so it no longer applies.
- The [case grant](#a-stolen-case-grant) of each wake request.
- A route to `nightwatch-evidence.flycast:8080` and the connector gateway. With containment, also to the admin port, `nightwatch-demo.internal:8081`.
- False reports. One that passes the Detector's check can make the case offer to revoke its key, end a session or reset an account. A person must approve.

What stays safe:

- Connector keys, and every connector that sends messages.
- Public hosts, and all other private hosts, including the Detector.
- Private values. In a watch case, the Sprite does see plain region codes and approved operations, but no caller, tenant or record.
- Actions and wake requests. The Sprite holds only the public key and never sees a signed action. So it cannot sign or replay one, or read a target's state.
- The target of an action. The Detector builds it from the case, the checked report and its config.
- Held pages. An "observe" from a quick triage counts only when the Detector finds signed receipts for every request.

### The responder Sprite

What the attacker gets, with containment on:

- A route to the admin port and the evidence service.
- Each signed action that the Detector sends. They can hold it back, or post it again within its 2 minutes.
- False results: "accepted" for an action that never happened, or a refusal for one that did.

What stays safe:

- The kind, target, app and case of an action, because the signature covers them. A used approval does not work again.
- Evidence, public hosts and connector keys. The Sprite has no case grant and no provider connector.
- The verified effect. The Detector counts it from the paired feed, never from the responder's answer.

### The demo API's admin port

- **Gets:** any host that reaches the port can send it requests.
- **Stays safe:** every key, session and account, without an action that the Detector signed. No route restores one.

### The notifier Sprite

- **Gets:** email to any recipient, from any sender that the Resend key allows. Slack posts wherever the bot is a member. Requests through the connector of each other channel that you added. With `copy_to`, the built-in alerts go to that route too, and it learns what the primary one learns.
- **With an [archive](archive.md):** everything that its connector allows. For Box, that is reading and writing every file in the connected account. Fly's connector forwards no deletion and no change of sharing.
- **Stays safe:** connector keys, public hosts, the private network, the evidence and the model. It cannot sign a wake request.

### The evidence service

What the attacker gets:

- All stored evidence with its private values, and the request copies of watch cases with real callers, tenants and records. They can change or delete it, and the audit log too.
- The case grant key and the tokens of the service's callers. Only the evidence service accepts these.
- **A way to hide some cases.** The Detector believes the service's count of signed receipts. A false count drops the held page of a surge, even when no scheduler is connected. It can also help a quick triage end without a page.
- False answers. They can make a wrong report on a surge, an access or a sign-in case pass the check. The case can then offer an action on the wrong target. A person must approve.
- A Machine without an egress policy. They can send evidence out and try other private ports.

What stays safe:

- Pages that never wait for receipts: a match of a watch, failed sign-ins, a new operation and a single unexpected read. A held page also still goes out at its deadline, unless a false count drops it.
- The numbers of a watch report. The Detector calculates them again from its own copy of the requests.
- The Detector's own records, connector keys and page recipients.
- Signatures. The service holds only the scheduler's public key, and it cannot sign a wake request or an action.

### The Detector Machine

- **Gets:** everything that the Detector does. That includes grants, wake requests, private values, pages and the choice of the report that you see. With a connected app, it also holds a token that reads the logs of the whole organization. The one that `nightwatch connect` creates ends after one year. With containment, it can sign an action on any key, session or account that the demo API knows, without a person. **This is the main trust root.**
- **Stays safe:** connector keys, which exist only in the Sprites gateway. The notifier's config fixes the page recipients.

### The Detector's Sprites token

- **Gets:** HTTP requests to port 8080 of the Nightwatch Sprites, which wake them. With the optional `start` action, it can start them too.
- **Stays safe:** commands, files and configuration of the Sprites, and all other Sprites. Each Sprite rejects a request that the Detector did not sign for that Sprite's role.

### A stolen case grant

- **Gets:** queries from any host that reaches the evidence service, within the grant's case, tools and time window. A grant allows 20 calls by default and expires 60 seconds after the job's deadline. The service refuses one with more than an hour left.
- **Stays safe:** other cases, private values and the grant's own limits, because a signature covers them.

### A collector token

An app such as the demo API posts its records with these tokens.

- **Gets:** false events for that source, or false response receipts and session records. They can open a case, add noise or mislead a report.
- **Stays safe:** signed job receipts, evidence and cases.

### The scheduler signing key

- **Gets:** job receipts for any request, which hides an attack. When receipts cover every request of a case, the Detector's fixed rule drops the held page. The model has no part in that. A quick triage ends without a page only when the model also answers "observe". **This is a trust root.**
- **Stays safe:** events, response receipts and rules. A request without a response receipt still pages, because the Detector checks every request by its ID. No page waits past its deadline.

### The operator token

Setup saves this token in a file that only your user account can read. The `nightwatch` commands read it without a question. So any program that runs as you can use it. To reach the Detector, that program also needs your Fly login. The commands send the saved token through a `fly proxy` that they started themselves. With `NIGHTWATCH_URL`, they send it only to an address on your computer. While a proxy runs, other programs on your computer can reach the sign-in page, but not past it.

What the attacker gets:

- Every case with its private values. They can acknowledge and resolve cases and send test pages. A resolution sends the case file to the configured recipients. With an archive, every case also goes to the folder that the notifier config names. A request can't change the folder.
- **Control of the watches.** They can add, pause or remove a watch, change its question and import history for a feed. A paused or removed watch pages nobody.
- With containment, approval or cancellation of the action that a case offers.

What stays safe:

- The built-in rules, the evidence, the reports and the list of recipients.
- Targets that no case offers. The containment config must list the key, or the app of the session or account.
- A finished action. Nightwatch cannot undo it.

### Your computer while you connect an app

`nightwatch connect` uses your `fly` login, as every `fly` command does. It sends the login token only to Fly's API, and keeps it in memory. The token never reaches a file, an argument or an error.

The command fetches up to seven days of your app's raw logs. They can hold anything that your app writes. They go into a temporary file with mode 0600, in a directory that only you can open.

What the attacker gets:

- A program that runs as you can read the file while it exists. The same program can already fetch these logs with your `fly` login.
- A command that is killed, or a computer that loses power, leaves the file behind. Look for `nightwatch-logs-*` in your temporary directory and delete it.

What stays safe:

- The file is gone before the deployment starts. It is also gone after an error, Ctrl-C or a closed terminal window.
- Only the fields of the approved mapping go to your Detector, through `fly proxy`. No log line goes anywhere else, and none goes to a model.
- The new log token goes from `fly` to `fly secrets import` on standard input. It is never shown or stored on your computer.

### The model or its provider

- **Gets:** the listed fields of each case it works on, and your question. It can return a wrong report, or hostile text. As above, a report that passes the check can make the case offer an action.
- **Stays safe:** you do not see a report that cites unknown evidence, contradicts the scheduler counts, claims proof, or holds links or hidden characters. The investigator and the Detector both check. Pages use fixed texts. A report cannot close a case, name another key or app, or make anything happen without a person.

### The question of a watch

- **Gets:** the topic of the investigation. The question goes to the model provider as it is, with any name or secret that it holds.
- **Stays safe:** the system prompt, the tools, the limits and the report rules. A model that follows an order in the question still has only two read-only tools, and its report must pass the same checks.

### A question in the Slack thread

- **Gets:** with [questions](connectors.md#questions-in-the-slack-thread) on, everyone in the channel can ask about an open case and read the answer, which can hold real caller names. The question goes to the model provider as plain text, with any secret that a person pastes. An attacker who controls the notifier Sprite can invent questions, read the answers and use up the daily limit.
- **Stays safe:** the case, its alerts and its actions. An answer changes nothing and offers no action. The notifier reads only the thread that it started for the case, and drops messages of bots. The text reaches only the question field of the investigation, never a log line. The answer goes out as plain text, so a mention or markup in it has no effect. The Detector checks the numbers of an answer, not its meaning.

### A field in an event or receipt

- **Gets:** a short identifier in front of the model, at most 128 letters, digits and `.:/-_` characters. In a watch case, that includes approved operations and plain region codes. A hostile route name could therefore hold an order for the model. The prompt calls such names data, and the Detector checks the report.
- **Stays safe:** everything else. No field reaches the model as free text.

## If the public replay Sprite is compromised

The public replay Sprite serves anyone on the internet, so it is the easiest part to attack. It holds no secret, and its isolation keeps the attacker away from the installation. [The public replay guide](public-replay.md#if-someone-takes-over-the-sprite) lists what they can and cannot do. Two harms remain:

- **Defacement.** They can serve other pages, scripts or downloads under the Nightwatch name. Those can mislead visitors, ask for credentials or attack their browsers. The site's security headers no longer hold.
- **A fooled checker.** They can give `nightwatch demo verify-site` the right files and everyone else other files. They can recognize it by its address, user agent, times or pattern of requests. The check also fetches every path as a browser, but a careful attacker still beats it.

These signs show an attack:

- verify-site, on a schedule from a machine outside your network, exits with an error. A different body or a new header proves a change.
- The site looks different in a browser on another network, such as a phone on mobile data.
- `nightwatch demo check-sprite` shows a new service, an environment variable or a public URL for another service. Only your account should change these.
- The spend estimate in check-sprite, or in `fly sprites spend-limit public-replay`, grows faster than the visits explain.
- The server's log stops, or shows starts that no wake explains.

None of these proves that the Sprite is clean. An attacker who hides well can go unnoticed.

To stop an attack, work from your own computer with your own Fly account:

1. Make the URL private with `fly sprites config update -o <org> <sprite> --url-auth sprite`. A request to the URL then needs a Sprites token.
2. Destroy the Sprite with `fly sprites destroy -o <org> <sprite>`. Do not clean it and reuse it. We did not check whether a program inside it can make the URL public again.
3. Find out how the attacker got in. Then publish a new release on a new Sprite, and run every check of the guide again.

## Built-in limits

[How Nightwatch works](design.md) explains the limits on the AI, the page decision, the report check and approved actions. These points are only here:

- The Detector ends the investigator's call before the last receipt check of a held page. A slow model cannot delay the page.
- When the evidence service says that no scheduler is connected, a held page goes out at once. A false answer of this kind can only make a page go out sooner.
- An approval in the browser needs a session, a request from the Detector's own origin and a form token. The API needs the operator token.
- The evidence service writes an audit row for every tool call on a case, and summary rows once a minute for refused requests. Database triggers reject updates and deletes on the audit and evidence tables and on the request copies.

## Residual risks and gaps

Decisions:

- A model can still draw a weak conclusion from valid evidence. A person closes every case that pages.
- A stolen scheduler key can stop a page, not only change a verdict. The case still opens and records why no page went out. One forged drop costs one case: the Detector resolves it, and the next signal on the key opens a new case with its own check.
- The Detector does not check the scheduler's signatures itself. So a taken-over evidence service can stop a held page too.
- The demo uses synthetic records, identity history and a fictional advisory. A real deployment needs a trusted source for each.

Access, data and cost:

- A connector service that accepts uploads can carry out data that a Sprite holds, because the egress policy allows the connector gateway. For the investigator, that is the model's view of its cases.
- A Resend key may be able to send from every domain in its Resend account. Give Nightwatch a separate Resend team with no domain of value, as [the connectors guide](connectors.md#resend) explains.
- Evidence requests use plain HTTP on the Fly private network, which runs over WireGuard, and pass through the Fly proxy. Every query still carries a signed case grant.
- The evidence app has a Fly service, so a public IP address on that app would open the service to the internet. Setup refuses to deploy to such an app, and the doctor fails. Every route except `GET /healthz` still needs a token or a case grant.
- One operator token covers every operator action, the approval of a containment action too. There are no roles and no single sign-on.
- The request copy of a watch case holds real callers, tenants and record references. It stays on the volumes of the Detector and the evidence service.
- The evidence tables only grow. Retention means exporting the database file and starting a new one, and that rotation is not built.
- No cost cap spans several jobs. A credit limit on the provider key is the hard spending cap.

Containment:

- The investigator and the responder share [one network path](#one-network-path-for-two-sprites). A flaw in the admin port's signature check, or in the evidence service's grant check, would be reachable from the other Sprite.
- The demo API keeps its changes and used approval IDs in memory. After a restart, every revoked key and every old password works again, and every session ends. An action whose 2 minutes have not passed could then run once more. That is the action that a person approved.
- No action undoes what somebody already read or exported. You issue a new key in the app's own tools. After one session ends, the account can sign in again.

Public replay:

- A public replay shows the counts, the order of events and the times of one incident. Names such as "Session 1" are pseudonyms, not anonymity. Someone who knows the app's accounts can match one by an export size, a number of earlier sessions or a time.
- Publish a replay only from a dedicated installation with synthetic data. Before release, [review what it reveals](public-replay.md#what-a-replay-reveals): counts, timestamps, identifiers, routes and the traffic that it keeps.
- The route scan in `nightwatch demo render` is an extra safeguard after the structured checks. It finds only the plain form `METHOD /path`, so it cannot prove that a site names no private route.

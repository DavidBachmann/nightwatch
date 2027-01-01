# Deploy Nightwatch

This page takes you from a checkout to a running Nightwatch that reads your app's logs. Follow it from top to bottom. The tables near the end are for changing a setting later.

```sh
go install ./cmd/nightwatch
nightwatch setup
nightwatch connect my-api
```

Run the commands in your checkout of this repository. `go install` puts the binary in `$(go env GOPATH)/bin`, which must be on your `PATH`.

Setup asks a few questions. It then shows a plan with the monthly cost, and asks once before it changes anything. You can run it again at any time: it checks what exists and does only what is missing.

**Nightwatch watches nothing until you [connect your app](#connect-your-app).** Setup alone does not do that.

## What runs where

| Part | Runs on | Reaches |
| --- | --- | --- |
| Detector | Fly app `nightwatch-detector`, one Machine | The evidence service, and the Sprites through their URLs |
| Evidence service | Fly app `nightwatch-evidence`, one Machine that sleeps when nobody calls it | Nothing |
| Investigator | Sprite `nightwatch-investigator` | The model connector and the evidence service |
| Notifier | Sprite `nightwatch-notifier` | The delivery connectors, such as Resend |
| Demo API, optional | Fly app `nightwatch-demo`, one Machine | The Detector and the evidence service |
| Demo traffic, optional | Fly app `nightwatch-demo-sync`, one Machine | The demo API and the evidence service |
| Demo attack, optional | Fly app `nightwatch-demo-crawl`, short-lived Machines | The demo API |
| Responder, optional | Sprite `nightwatch-responder` | The demo API's admin port |

The Machines run in the Fly region `iad`. The Detector and the evidence service each keep their data on a volume of 1 GB. Fly adds 1 GB when a volume is 80% full, up to 5 GB. No Fly app has a public address. The evidence service has a private Flycast address, `nightwatch-evidence.flycast`. Fly starts its Machine only for a request to that address, so your app must send its records there. Each Sprite's [egress policy](connectors.md#egress-policy) denies every public domain, so a Sprite reaches a provider only through a connector.

Every name starts with a prefix, `nightwatch` by default. The commands on this page use the default. With the prefix `acme`, write `acme-detector` and so on.

## Before you start

- A Fly.io account and organization.
- `fly` 0.5.42 or later, logged in with `fly auth login`.
- Go 1.26.1 or later, and a checkout of this repository.
- A Sprites organization token from the Sprites dashboard. Export it as `SPRITES_TOKEN`, or paste it when setup asks. Setup never stores or prints it.
- An OpenRouter key or prepaid OpenRouter credits, for the model.
- A Resend account for email. You can add [Telegram, Slack or your own channel](connectors.md#your-own-channel) after the installation. To stop using Resend then, make the other channel `primary`, delete the `resend` section from `deploy/notifier.json` and run setup again. Nobody then gets case files.

You add the OpenRouter and Resend connectors in the Sprites dashboard while setup waits.

## What setup asks

| Question | Flag | Default |
| --- | --- | --- |
| Fly organization | `-org` | Your only organization, or `personal` |
| App prefix | `-prefix` | `$NIGHTWATCH_APP_PREFIX`, or `nightwatch` |
| Deploy the demo app | `-demo` | No |
| Let a person revoke a key or end a session of the demo app from a case | `-containment` | No. Setup asks this only with the demo. |
| Alert email address | `-email` | None |
| Sender address | `-from` | `Nightwatch <onboarding@resend.dev>` |

The default sender delivers only to the address of your own Resend account, so use that address for the alerts. Another sender must be on a domain that you own and may send from. Your Resend key may be able to send from other domains, so setup never picks a sender for you.

A second run offers your earlier answers as defaults. One checkout holds one deployment, and setup refuses another prefix in it. For a second deployment, use a second checkout.

`-yes` asks nothing. It takes each answer from a flag, the last run or a default. It then applies the whole plan, also a change to a connector's access policy. When an answer is missing, setup stops and names the flag. The [other flags](#flags-without-a-question) are near the end of this page.

## What setup does

1. It checks `fly`, your login and your Sprites token, and reads the model prices from OpenRouter.
2. It shows the plan, one line per step, and asks once. The plan names secrets but never shows their values.
3. It creates the Fly apps, the volumes and the secrets. It generates the secrets in memory and sends them to Fly on standard input. No private key or token goes into the repository or a command line.
4. It creates the Sprites with their labels and egress policies. It refuses a Sprite whose URL is public, or one with [egress rules that setup did not write](connectors.md#egress-policy).
5. It creates a Sprites token for the Detector. The token can send requests to port 8080 of the Nightwatch Sprites, which wakes them. It cannot run commands on them.
6. It connects the investigator to the evidence service over Fly's private network.
7. It writes the configs to `deploy/generated`, deploys the Fly apps and installs the Sprite services.
8. It waits until you added the connectors.
9. It runs the doctor, and asks before it sends a test email.

The Detector's Sprites token expires after one year. Before then, run `nightwatch setup -rotate-sprites-token`, and revoke the old token in the Sprites dashboard.

Setup saves the operator token in `${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/<prefix>.operator-token`, a file that only you can read. The `nightwatch` commands read it from there. This token opens every case and approves every action, so keep it private. If you lose the file, run `nightwatch setup`: it creates a new token, and the old one stops working. `deploy/generated` holds no secret, and Git ignores it. Keep it: setup needs it to recognize its own work.

When a step fails, setup stops and says why. Fix the cause and run `nightwatch setup` again.

### The connectors

Setup cannot add your API keys, so you add them in the Sprites dashboard. Setup prints a link that already names the right Sprite, and then checks every 5 seconds:

| Connector | Sprite | Label |
| --- | --- | --- |
| OpenRouter | `<prefix>-investigator` | `nightwatch-investigator` |
| Resend | `<prefix>-notifier` | `nightwatch-notifier` |

Press Ctrl-C to stop waiting. The next run continues here.

Access by the start of a Sprite's name is not exact: a later Sprite with a similar name would get access too. So setup offers to switch the policy to the label, which only the right Sprite has. Without your yes, setup keeps the policy and the doctor warns. Setup rejects a connector that admits every Sprite or the wrong one. [The connectors guide](connectors.md) covers Slack, Telegram and your own channel.

### The Fly private network connection

The investigator reaches the evidence service through a Fly private network connection. Fly allows one such connection per organization. A new one replaces the old one, with its token, policy and destinations.

So setup creates a connection only when it can see that none exists. It never changes or deletes a connection that it did not create. It stops before it changes anything when:

- Another Fly connection exists, or a connection whose provider setup cannot read.
- The list of connectors may be incomplete.
- Its own connection now has another access policy or leads to another host.
- The evidence app has a public address.

The stop message says what to do. Setup recognizes its own connection by the ID and host in `deploy/generated/fly-connection.id`.

Setup makes one change of host by itself, on its own connection: from `<prefix>-evidence.internal` to `<prefix>-evidence.flycast`. The plan shows it. The connection leads to both hosts until the investigator has its new config. If a step fails, run `nightwatch setup` again. Until then, the Detector may not be able to start the evidence service.

If your own app sends receipts or session records to `<prefix>-evidence.internal`, change that URL to `http://<prefix>-evidence.flycast:8080` during the upgrade. The old address does not start a sleeping Machine, so those records can get lost.

With `-containment`, the responder shares this connection. Setup first adds the label `nightwatch-network` to both Sprites. It then adds the demo API's admin port as a second destination, and changes the policy to that label last. The investigator keeps its route to the evidence service at every step. If a step fails, setup says what state the connection is in, and the next run continues from there. `-containment=false` reverses the change. [The threat model](threat-model.md#one-network-path-for-two-sprites) explains why neither Sprite can act on the other one's port.

## Check that it works

The doctor checks that each part reaches what it needs and nothing else. Setup runs it at the end. To run it again:

```sh
export SPRITES_TOKEN=...
scripts/doctor.sh
```

It reads the names from your last setup run, prints one report per role and changes nothing. It waits 45 seconds for the Sprites to fall asleep. Only then can it prove that the Detector wakes them. `NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT=1` skips the wait, and the report then says that the wake was not tested.

Each failed check prints its next step. These need the most explanation:

| Check | Result | What to do |
| --- | --- | --- |
| `model path` | WARN | The model list answers under another path. Copy `deploy/investigator.example.json` to `deploy/investigator.json`, set `model.path_prefix` to the value that the check names, and run setup again. |
| `notifier wakes`, `investigator wakes` | FAIL with HTTP 502 or 503 | The Sprite's service did not answer. Run `nightwatch setup -reinstall`. |
| `notifier wakes`, `investigator wakes` | FAIL with another status | The token may not wake a sleeping Sprite. Run `nightwatch setup -rotate-sprites-token -sprites-token-actions proxy,start`, then revoke the old token in the Sprites dashboard. |
| `no public egress` | WARN | The test got no clear answer, which proves nothing. Run the doctor again. The check `egress policy of <sprite>` reads the stored policy and settles it. |
| `no public egress`, or `egress policy of <sprite>` with no rules | FAIL | The Sprite has no egress policy. Run `nightwatch setup`, which sets it. |
| `evidence app flycast address` | FAIL | The evidence service has no private address. Run `nightwatch setup`, which adds one. |
| `evidence app public addresses` | FAIL | Anyone can send requests to the evidence service. Release each address with the `fly ips release` command that the check prints. |
| `demo app flycast address` | FAIL | The demo API has no private address. Run `fly ips allocate-v6 --private -a <prefix>-demo`. A new deploy does not add one. |
| `demo app public addresses` | FAIL | Anyone can send the demo API requests that Nightwatch treats as evidence. Release each address with the `fly ips release` command that the check prints. Setup never releases an address for you. |

The doctor checks the installation. It does not check that Nightwatch sees your app: [coverage](operate.md#coverage) does.

## Connect your app

```sh
nightwatch connect my-api
```

Run the command in the checkout where you ran setup, because its last step deploys from there. It connects one app of the same Fly organization. To connect another app, run it again.

Your app must log one JSON line per finished request, such as:

```text
{"event":"request.completed","time":"2026-12-28T03:01:01Z","method":"GET","route":"/v1/items/:id","status":200,"credential_ref":"key_a"}
```

The word "completed" or "finished" in an event or message field marks the line. `credential_ref` is optional: it is an ID for the caller, never the key itself.

The command works in this order:

1. **It reads the logs.** It fetches up to seven days with your `fly` login. They go into a temporary file that only you can read. The command deletes the file before it deploys anything, and also when it stops. A busy app gets fewer days, and the command says so.
2. **It asks about the log fields.** The answers go into a [mapping](investigate.md#what-it-reads), which it saves as `deploy/my-api.mapping.json`. The next run reuses it.
3. **It shows what it connects**: the routes that it accepts, the ones that it leaves out, and the fields that it trusts.
4. **It asks for the log token**, if the Detector has none. The token is read-only and ends after one year. **It can read the logs of every app in the organization.** The Detector subscribes only to the apps that you connect.
5. **It runs setup** with your last answers. The plan holds the work for your app too, so you answer one question for both. Setup needs your Sprites token, as before.
6. **It sends the earlier requests to your Detector**, so Nightwatch [knows the earlier days](usual.md#the-history-of-a-new-app) at once. Only the fields of the mapping leave your computer.
7. **It waits up to a minute for a live request**, and then shows what it knows about your app. It never sends a request to your app. When none comes, the feed is pending: run `nightwatch coverage` later.

If a step fails, fix the cause and run the command again. It continues where it stopped. For an app that is connected already, it says so and changes nothing. If you or another run edits `deploy/detector.json` meanwhile, the command stops and keeps that edit.

The log token ends after one year, and the feed then stops. To replace it, remove the secret and connect again:

```sh
fly secrets unset --stage NIGHTWATCH_FLY_LOGS_TOKEN -a nightwatch-detector
nightwatch connect my-api
```

### Which answers need care

- **Is the request ID unique?** Say yes only when your app guarantees it, as with a UUID. The default is unsure.
- **Is this field the caller?** Say yes only when your app sets the field after it checked the credentials. Otherwise a client can write any name there.
- **Is this a fixed route?** The command asks about each route that may hold a customer's name, such as `/v1/customers/acme/rooms`. It also asks about `/v1/orders/export` beside `/v1/orders/:id`. Say yes only when no customer chose a part of it. After a no, Nightwatch does not watch the route.

`-yes` approves none of these three. It approves the log token and setup's whole plan.

| Flag | Effect |
| --- | --- |
| `-environment` | The environment of the app. The default is `production`. |
| `-mapping FILE` | Use a mapping that you approved before. A run without a terminal needs it. |
| `-export FILE` | Read this log export, and fetch nothing. |
| `-yes` | Make the changes without asking. |

### When Fly does not give the logs

Fly documents its API for stored logs, but calls it not officially supported. When it does not answer, or stores no logs, the command says so. It can still connect an app with a mapping that lists its routes in `allowed_routes`. Nightwatch then learns from the first day on. Run the command again within seven days, and it offers to load the earlier days.

Without a mapping, save some logs yourself and pass the file:

```sh
fly logs -a my-api --no-tail --json > my-api.jsonl
nightwatch connect my-api -export my-api.jsonl
```

`fly logs` returns only about the last 100 lines. The feed then accepts only the routes in those lines.

## Pair a live feed

A feed is the live log stream of one app, and `nightwatch connect` pairs it for you. Do it by hand only for what the command cannot do:

- accept a list of routes that you choose, with `-routes`
- store requests on other routes too, with `-detect-new-routes`
- give the feed another name, with `-name`
- read an app in another Fly organization, with `-org`

1. Create the mapping. [Investigate a log export](investigate.md) explains the questions.

   ```sh
   nightwatch investigate api.jsonl -save-mapping mapping.json
   ```

2. Write the feed into your Detector config. `-routes` takes a comma-separated list. Without it, the feed accepts the routes in the export, with one exception. Beside `/v1/orders/:id`, a route such as `/v1/orders/export` can be an order with that name, so the feed leaves it out. The preview names such a route when it holds only common words. To accept it, name every route in `-routes`.

   ```sh
   test -e deploy/detector.json || cp deploy/detector.example.json deploy/detector.json
   nightwatch pair-feed -mapping mapping.json -export api.jsonl \
     -fly-app my-api -environment production -org personal \
     -mapping-at /data/mapping-v1.json -config deploy/detector.json
   ```

3. Copy the mapping to the Detector. Use a new file name each time you change it. The Detector refuses a mapping that differs from the one that you previewed.

   ```sh
   fly ssh sftp put mapping.json /data/mapping-v1.json -a nightwatch-detector
   ```

4. Create a read-only token and store it as a secret. The second command reads from standard input: paste `NIGHTWATCH_FLY_LOGS_TOKEN=` with the whole token behind it, press Enter, then Ctrl-D. So the token stays out of your shell history.

   ```sh
   fly tokens create readonly personal --expiry 8760h
   fly secrets import --stage -a nightwatch-detector
   ```

5. Run `nightwatch setup` to deploy the change, and then `nightwatch coverage`. The feed works when it has a time under FIRST VERIFIED: the Detector stored a request and read it back. [Coverage](operate.md#coverage) explains the other states.

If you then [import earlier logs](usual.md#import-earlier-logs), Nightwatch knows your app's usual traffic sooner.

## Get the first page on your phone

1. Add a channel that reaches your phone, such as [Telegram](connectors.md#telegram). Email works too.
2. Send a test page: `nightwatch test-page`.
3. [Write a watch](scenarios.md) for a route that you can call yourself, and add it: `nightwatch watch add watch.json`.
4. Test and enable it: `nightwatch watch test W-1`, then `nightwatch watch enable W-1`. With a channel that is not the primary one, add `-route`, such as `-route telegram`, to the test.
5. Send a request that matches.

The case itself opens on your computer, not on your phone. [Run Nightwatch day to day](operate.md) shows how.

## Routes that the feed leaves out

The Detector stores only requests on routes that you accepted. It counts a line on another route and stores no part of it. `nightwatch coverage` shows the count under EXCLUDED. The preview shows an unknown part of a left-out route as `{unknown}`, because it could be a customer's name.

To accept one more route, run `nightwatch connect my-api` again. It offers to look for the left-out routes in the logs that Fly stores.

Your mapping can list its routes itself, in `allowed_routes`. Then approve the new route with [`nightwatch investigate`](investigate.md#routes-outside-the-mapping) and save the mapping. Pass it to `nightwatch connect` with `-mapping`.

A new pairing that only adds routes to the feed keeps the history of the others. Any other change, also one of the mapping, makes Nightwatch [learn the feed's usual traffic again](usual.md#what-starts-the-learning-again).

With `-detect-new-routes`, the Detector also stores requests on routes that you did not accept. It can then tell you about [an operation that nobody used before](usual.md#what-opens-a-case). It keeps only the words of accepted routes and replaces every other part with `{unknown}`. With `/v1/:tenant/guests` accepted, `/v1/acme/rooms` becomes `/v1/{unknown}/{unknown}`. A watch cannot match such a request until you accept its route. The option needs logs with a route template field, not raw URLs.

Your app may log a real value in its route field, such as `/v1/acme/guests` in place of `/v1/:tenant/guests`. The feed leaves those lines out. The preview counts them on their own. Correct the route field in your app. If such a route is fixed after all, list every route in `allowed_routes` of the mapping.

## Run the demo

The demo is a private API with synthetic data, two clients with ordinary traffic, and an attack:

```sh
nightwatch setup -demo -rotate-keys
scripts/demo-attack.sh
```

`-rotate-keys` adds the demo to an installation that you made without it. The demo needs secrets that match those of the Detector and the evidence service, so setup replaces them all. The operator token changes too. The `nightwatch` commands read the new one. If you exported `NIGHTWATCH_TOKEN`, unset it. For a first installation, or when the demo already runs, leave `-rotate-keys` out.

The script needs `jq`. It starts three Machines in Frankfurt, Singapore and San Jose that use a leaked key. Together they read all 84,291 records in one minute, at least two minutes ahead. The Detector then opens a case, and the investigator should report suspected misuse. If the script fails or you stop it, it destroys the Machines that it started.

When you have seen the case, resolve it and run the same traffic as an approved job:

```sh
nightwatch resolve NW-42 -reason "Demo attack run"
scripts/demo-control.sh
```

This time a [signed job receipt](receipts.md) lists every request, so the investigator should attribute the traffic to the approved job. Resolve the attack case first. While it is open, the second run only updates it.

| Setting | Effect |
| --- | --- |
| `NIGHTWATCH_APP_PREFIX` | Your prefix, when it is not `nightwatch` |
| `NIGHTWATCH_DEMO_LEAD_SECONDS` | How far ahead the attack minute starts: at least 60, by default 120 for the attack and 240 for the approved job |
| `NIGHTWATCH_DEMO_RETRIES` | How many pages the attack reads twice, 4 by default |

### Let Nightwatch see the demo's sign-ins

The demo also has synthetic accounts, and its client signs in about 14 times a minute. The Detector sees the sign-ins only after you pair the demo app as a feed. [Pair it by hand](#pair-a-live-feed) with `-fly-app nightwatch-demo` and these routes:

```text
-routes /v1/records,/v1/bookings,/auth/login,/v1/account,/v1/customers/export
```

Then run `nightwatch setup` again. It adds the [sign-in settings](usual.md#failed-sign-ins) to the feed. With containment, the demo can then also [end a session](contain.md).

The demo keeps its sessions, revoked keys and reset accounts in memory. A restart of `nightwatch-demo` ends every session, and every key and old password works again.

The demo API has a private Flycast address, which Fly routes inside your organization only. It must have no public address. To check, run `fly ips list -a nightwatch-demo`. It must list one `private_v6` address and nothing else.

## Cost

Setup shows the expected cost before it changes anything. These are the prices of December 2026, for 30 days:

| Item | Without the demo | With the demo |
| --- | --- | --- |
| Machines that stay on, $2.19 each | $2.19 | $8.76 |
| Storage of the sleeping evidence Machine | $0.01 | - |
| Two volumes of 1 GB | $0.30 | $0.30 |
| Sprites, for 180 awake minutes at $0.06 an hour | $0.18 | $0.18 |
| Total before model calls | $2.68 | $9.24 |

A volume that grows costs $0.15 more a month for each GB. A stored request takes about 500 bytes, so 1 GB holds about two million.

The evidence Machine costs $0.003 for each hour that it runs. An app that sends it records every few minutes keeps it on, for up to $2.19 more a month. The demo does that.

Sprite storage, transfer and email delivery are not in the total. Neither is the attack, whose Machines live for about a minute.

The default model is DeepSeek V4.1 Flash. In [our test](experiments.md#a-very-cheap-model), one investigation of a watch cost about $0.001.

Setup's estimate is higher, because it assumes a long investigation of 50,000 input and 5,000 output tokens. At the list price of December 31, 2026, that is about $0.01 with the default model, and about $0.30 with Claude Opus 5.5. The price also depends on the hour and on the provider that OpenRouter picks. A retry costs its call again.

To pick another model, pass its OpenRouter ID with [`-expert-model`](#flags-without-a-question). Setup shows what it costs before it changes anything.

**Nightwatch sets no monthly limit on model calls.** Its config limits the cost of one investigation, to $1.00 by default, but a noisy app can open many cases. Set a credit limit on your OpenRouter key: it is the only hard limit.

## Change a setting

Setup builds each config from your file in `deploy/` when it exists, and from the example otherwise. To change a setting, copy the example, edit the copy and run `nightwatch setup` again. Git ignores your copies.

| Your file | Example | Holds |
| --- | --- | --- |
| `deploy/detector.json` | `deploy/detector.example.json` | Feeds, [the comparison with earlier days](usual.md#settings), [watch health](operate.md#check-that-a-watch-can-still-see-a-match), the [live page](operate.md#follow-one-credential-live), the triage hold |
| `deploy/notifier.json` | `deploy/notifier.example.json` | [Email, Slack and your own channels](connectors.md#your-own-channel) |
| `deploy/investigator.json` | `deploy/investigator.example.json` | The model and the cost limit of one investigation |
| `deploy/evidence.json` | `fixtures/evidence/evidence.example.json` | Credentials, job schedulers and session sources |

Setup fills in the names, URLs, keys, database paths, model prices and email addresses of your deployment. It keeps your other settings. When a config has a key that its service does not know, setup stops before it changes anything. It names the file and the key. Put no secret in these files: setup makes the rendered copies readable for everyone on your computer.

### Flags without a question

| Flag | Effect |
| --- | --- |
| `-expert-model` | The OpenRouter model. The default is `deepseek/deepseek-v4.1-flash-1214`. Setup saves the model of each run. A later run keeps it until you pass the flag again, also when `deploy/investigator.json` names another model. Setup refuses a model that cannot call tools or has no fixed price. |
| `-guard-model` | Another model for the [triage](design.md#recipes). Setup saves it too, and a new `-expert-model` does not change it. To go back to one model, pass the same ID in both flags. |
| `-investigator-sprite`, `-notifier-sprite`, `-responder-sprite` | Use Sprites with these names, for example when your plan allows no more Sprites. |
| `-job-receipts` | Connect a scheduler that signs [job receipts](receipts.md). The default is your last choice, else yes with the demo and no without it. |
| `-reinstall` | Install the current release on the Sprites again. |
| `-rotate-keys` | Replace every generated secret, also the operator token, then deploy and install again. |
| `-rotate-sprites-token` | Create a new Sprites token for the Detector. Revoke the old one in the Sprites dashboard afterwards. |
| `-sprites-token-actions` | What a new Sprites token may do: `proxy`, or `proxy,start`. An existing token changes only together with `-rotate-sprites-token`. |
| `-test-email` | Send the test email at the end. With `-yes`, nothing else sends it. |

### How long a page waits

When a scheduler signs job receipts, the Detector holds the first page of most critical cases. A late receipt can then still explain the requests. Two settings in the `notifier` section of `deploy/detector.json` control the hold:

| Setting | Default | Effect |
| --- | --- | --- |
| `triage_deadline` | `2m` | How long the page may wait, at most `10m`. A shorter time pages sooner and gives a late receipt less time. |
| `triage_mode` | `agent` | With `agent`, the investigator works during the hold and the page carries its checked finding. With `rules_only`, no investigation runs for a held page. |

A fixed rule decides about the page, never the AI. It checks for receipts at detection, then twelve times per deadline, and last five seconds before the deadline. If receipts cover every request, the Detector drops the page and resolves the case. Otherwise the page goes out at the deadline.

Without a scheduler, nothing can explain the requests, so the page goes out at once. A case about a single read also pages at once. When the evidence service does not answer, the page waits until the deadline and then goes out.

## Remove Nightwatch

First note the ID of the private network connection, because a later command deletes the file:

```sh
head -n 1 deploy/generated/fly-connection.id
```

Then destroy the apps. **This deletes their Machines, volumes, secrets and all cases:**

```sh
for app in nightwatch-demo-crawl nightwatch-demo-sync nightwatch-demo nightwatch-detector nightwatch-evidence; do
  fly apps destroy "$app" --yes
done
rm -r deploy/generated
```

Then, in the Sprites dashboard:

1. Revoke the `nightwatch-detector` token.
2. Delete the Fly private network connection with the ID that you noted, but only if setup created it.
3. Remove the Nightwatch labels from the access policies of the connectors.
4. Delete the Sprites that you no longer need, also the responder if you have one. To keep a Sprite, remove its egress policy with `fly sprites network-policy reset -o <org> <sprite>`. That restarts the Sprite from its files and ends its sessions, and it asks first.

Revoke the read-only log token too. Delete the operator token file last: `${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/<prefix>.operator-token`.

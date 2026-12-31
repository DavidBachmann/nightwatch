# Deploying Nightwatch

One command takes a Fly.io organization to a working Nightwatch: the Fly apps, the two Sprites, the connectors, a doctor report and a test email in your inbox. With the demo, you also get a private analytics API with synthetic data, an attack from three regions, and a case page that explains it.

```sh
go install ./cmd/nightwatch
nightwatch setup
```

Run both commands in your checkout of this repository. `go install` puts the binary in `$(go env GOPATH)/bin`, which must be on your `PATH`. Every command below uses that installed `nightwatch`.

Setup asks a few questions, shows a plan with the expected monthly cost, and asks once before it changes anything. Then it does the work and explains each step. Run it again at any time: it checks what exists and does only what is missing.

One checkout holds one deployment. Setup refuses a prefix other than the one it set up before; use another checkout, or delete `deploy/generated` to start again.

## What runs where

| Part | Runs on | Reaches |
| --- | --- | --- |
| Detector | Fly app `nightwatch-detector`, one Machine in iad, volume at `/data` | The evidence service over the private network; both Sprites through their URLs |
| Evidence service | Fly app `nightwatch-evidence`, one Machine in iad, volume at `/data` | Nothing |
| Demo API | Fly app `nightwatch-demo`, private at `http://nightwatch-demo.flycast` | The detector and the evidence service |
| Approved sync job | Fly app `nightwatch-demo-sync`, one Machine | The demo API and the evidence service |
| Crawl shards | Fly app `nightwatch-demo-crawl`, short-lived Machines only | The demo API |
| Investigator | Sprite `nightwatch-investigator`, label `nightwatch-investigator` | The OpenRouter connector and the evidence service |
| Notifier | Sprite `nightwatch-notifier`, label `nightwatch-notifier` | The Resend connector |
| Responder, only with containment | Sprite `nightwatch-responder`, labels `nightwatch-responder` and `nightwatch-network` | The demo API's admin port, `nightwatch-demo.internal:8081` |

The detector, the evidence service and the demo API have no public address. Each Sprite's egress policy denies every public domain and allows the connector gateway; see [the connectors guide](connectors.md#egress-policy). Every name starts with the app prefix, `nightwatch` by default. With the prefix `acme`, the apps are `acme-detector` and so on, the evidence service is `acme-evidence.internal`, and the Sprites are `acme-investigator` and `acme-notifier`. The three demo apps exist only with the demo.

The demo API has only a Flycast address: a private address that routes through the Fly proxy, so the sync job and the crawl shards reach it over the private network. A public address would let anyone send it requests that Nightwatch treats as evidence, and enough failed sign-ins would open a real case and page you. To check it, run `fly ips list -a nightwatch-demo`. It must list one `private_v6` address and nothing else. The doctor checks the same.

## Before you start

- A Fly.io account and organization.
- `fly` 0.5.42 or later, logged in with `fly auth login`. Older versions have no `fly sprites` commands.
- Go 1.26 and a checkout of this repository. Setup builds the Sprite binary and deploys the image from the checkout.
- A Sprites organization token from the Sprites dashboard. Export it as `SPRITES_TOKEN`, or paste it when setup asks. Setup never stores or prints it.
- A Resend account for the email pages, unless Slack or [your own channel](connectors.md#your-own-channel) takes them, and an OpenRouter key or prepaid OpenRouter credits for the models. You add both in the Sprites dashboard while setup waits.

## What setup asks

| Question | Flag | Default |
| --- | --- | --- |
| Fly organization | `-org` | your only organization, or `personal` |
| App prefix | `-prefix` | `$NIGHTWATCH_APP_PREFIX`, or `nightwatch` |
| Deploy the demo app | `-demo` | no |
| Turn on assisted containment for the demo app (asked only with the demo) | `-containment` | no |
| Alert email address | `-email` | none |
| Sender address | `-from` | `Nightwatch <onboarding@resend.dev>` |

Without a verified domain in Resend, the sender is `onboarding@resend.dev`. It delivers only to the address of your own Resend account, so use that address as the alert address. If you choose another sender, it must be on a domain that you own and may send from. Your Resend key may be able to send from other domains, so setup never picks a sender for you.

Setup keeps `primary`, `slack` and `channels` from `deploy/notifier.json`. When that file has no `resend` section, setup asks for no address and turns the case file export off.

A second run offers the answers of the first run as defaults. With `-yes`, setup asks nothing: each answer comes from a flag, the last run or a default, and it applies the plan, including any label switch on a connector. If an answer is still missing, setup stops and lists the flags it needs.

Setup keeps existing secrets, and the demo apps need secrets that match those of the detector and the evidence service. So to add the demo to an installation without it, run `nightwatch setup -demo -rotate-keys`.

These flags have no question:

| Flag | Effect |
| --- | --- |
| `-investigator-sprite`, `-notifier-sprite`, `-responder-sprite` | Sprite names (default `<prefix>-investigator`, `<prefix>-notifier` and `<prefix>-responder`). Pass existing Sprites if your plan allows no more. Setup creates the responder only with containment. |
| `-expert-model`, `-guard-model` | OpenRouter models (default Claude Opus 5.5 and Claude Haiku 5.5). Setup refuses a model that OpenRouter does not list, that cannot call tools, or that has no fixed price, and writes each model's price into the investigator config. |
| `-rotate-keys` | Replace every generated secret, then deploy and install again. |
| `-rotate-sprites-token` | Mint a new Sprites token for the detector. Revoke the old one in the Sprites dashboard afterwards. |
| `-sprites-token-actions` | Actions of a new Sprites token for the detector: `proxy` (default), or `proxy,start`. An existing token keeps its actions unless you also pass `-rotate-sprites-token`. |
| `-reinstall` | Install the current release on both Sprites again, also when nothing changed. |
| `-job-receipts` | Connect the evidence service to a scheduler that signs job receipts. `-job-receipts=false` deploys without them. The default is the choice of the last run that got the flag, else yes with the demo, whose sync job signs receipts, and no without it. See [Job receipts](#job-receipts). |
| `-test-email` | Send the test email at the end. With `-yes`, this is the only way to send it. |

## What setup does

1. **Preflight.** It checks that `fly` is installed, new enough and logged in, and that the Sprites API accepts your token. It reads OpenRouter's public model list for the model prices.
2. **Plan.** It checks every step below and prints one line for each: `exists`, `create`, `change`, `manual` for a connector that you add, `check` for the doctor, or `stop`. It names secrets, never their values. It shows the expected monthly cost and asks once.
3. **Fly apps and volumes.** It creates the apps and the volumes `detector_data` and `evidence_data` (1 GB each in iad). If an app name is taken, setup says so; choose another prefix with `-prefix`.
4. **Secrets.** It generates every secret in memory and stages each app's set with `fly secrets import --stage` on standard input. No private key or token goes to disk in the repository or into a command line. It keeps existing secrets unless you pass `-rotate-keys`. It keeps the operator token in `${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/<prefix>.operator-token`, mode 0600 in a directory with mode 0700, and stages it only into the detector app. If only the operator token is missing, setup adds it and keeps every other secret. The same holds for the demo's booking token, `NIGHTWATCH_DEMO_BOOKING_TOKEN`, which only the demo app and the sync job hold, and for the passwords of the demo accounts. Setup generates one password for each `password_env` in the demo API's config. The demo API gets every password, and the sync job gets the password of each account that its sign-in client uses. Fly shows no secret values, so a password that one app lacks gets a new value on each app that reads it.
5. **Sprites.** It creates each Sprite with its labels, or adds a missing label to an existing Sprite. It refuses a Sprite whose URL is public. With containment, it also creates the responder, and the investigator and the responder both get the label `nightwatch-network`.
6. **Egress policies.** It gives each Sprite an egress policy that allows the connector gateway, `sprite.internal`, and denies every other domain. The investigator's policy also allows `<prefix>-evidence.internal`. The responder holds no connector, so its policy allows only `<prefix>-demo.internal`. The first rules restart the Sprite, so setup waits until the Sprite runs again. Setup stops instead when a Sprite already has rules that setup did not write; see [the connectors guide](connectors.md#egress-policy).
7. **The detector's Sprites token.** It mints a token with only the `proxy` action (and `start` if you pass it), only on the Nightwatch Sprites, and only for service port 8080. It stores the token as the detector secret `NIGHTWATCH_SPRITES_TOKEN`. When you turn containment on later, the token does not cover the responder yet, so setup mints a new one and asks you to revoke the old one.
8. **Fly private network connection.** See the next section.
9. **Configs.** It renders `deploy/generated/*.json` from the examples, with your values in place. They hold no secrets, and setup makes sure that everyone may read them.
10. **Evidence service.** It builds the image once and deploys it to the evidence app with `fly deploy --app <prefix>-evidence --ha=false --no-public-ips --flycast`. The evidence service goes first because it refuses fields that it does not know. An older evidence service would refuse what a new investigator or the detector sends.
11. **Sprite services.** It copies the Linux binary and the role's config into a new release directory on each Sprite, switches one symlink to it, and registers the Sprite's `http` service on port 8080. It keeps the three newest releases. The Sprites update before the detector, because a new detector can expect fields from the notifier.
12. **Other deploys.** It deploys the same image to the detector and the demo apps. Each app must run exactly one Machine. No deploy allocates a public address. The demo API is the only app with a Fly service, so its first deploy gives it a Flycast address instead.
13. **Connectors.** See below.
14. **Doctor.** See below.
15. **Test email.** It prints the exact sender and recipient and asks before it sends. The detector queues one test page through its normal outbox, and setup waits for Resend's delivery receipt. The test page has a fixed text, opens no case and wakes no investigator. When `primary` is not `resend`, the test page goes there instead, and setup prints that target.
16. **Next steps.** It prints how to open the case page, how to use the CLI, and how to run the demo. With the demo and no paired feed of the demo app, it also prints the routes for pairing one, so that the detector sees sign-ins.

Setup remembers what it did in `deploy/generated/`: the configs, the public wake key in `wake-key.env`, the private network connection in `fly-connection.id` (its ID on the first line, its destination host on the second), and the answers, the fingerprints of the deploys and the egress rules that it wrote in `setup-state.json`. None of these files holds a secret. Git ignores the directory.

### The Fly private network connection

Fly allows one such connection per organization, and its destination list applies to every Sprite it admits. A second create replaces the first connection, with its token, policy and destinations. So setup never changes or deletes an existing connection. It creates one only when it can see that none exists, with the label `nightwatch-investigator` as the only access policy and `<prefix>-evidence.internal` port 8080 as the only destination. It uses a Fly organization token that expires after 24 hours; the connection stays when the token expires. Setup mints that token first, then reads the connector list once more and creates the connection at once, so no slow step sits between the last check and the create.

Setup stops before it changes anything when:

- a connection whose provider contains "fly" exists that setup did not create;
- a connection has no provider, or a provider that is not a string, so setup cannot tell what it is;
- the connector list has a paging field, at the top level or in a nested object such as `meta` or `links`, so setup cannot be sure that it saw every connection;
- the connection that setup created now has another access policy;
- the connection that setup created leads to another host, for example that of another prefix.

Each stop message says why and what to do. On a later run, setup accepts the connection only if its ID and destination host match `deploy/generated/fly-connection.id` and its access policy names only the label `nightwatch-investigator`, or `nightwatch-network` with containment.

With containment, the responder needs a route to the demo API's admin port, and Fly allows no second connection. So the investigator and the responder share the one connection: its policy names the label `nightwatch-network`, which both Sprites carry, and its destinations are `<prefix>-evidence.internal` port 8080 and `<prefix>-demo.internal` port 8081. A first run with containment creates it that way. On an installation without containment, setup changes its own connection, and the plan shows that change as its own line first. The order keeps the investigator's evidence route at every step:

1. The Sprite steps add the label `nightwatch-network` to the investigator and the responder.
2. Setup mints a Fly organization token and replaces the destinations, always with the evidence destination, through `PUT /v1/oauth/connections/<id>/fly`. The connection keeps its WireGuard peer and its policy. Setup then writes the admin host as the third line of `fly-connection.id`.
3. Last, setup changes the policy to the label `nightwatch-network` only.

When a step fails, setup stops and says what state the connection is in, and the next run continues from there. A run with `-containment=false` goes back: first the policy names only `nightwatch-investigator`, then the admin destination goes. The shared path means that the investigator can reach the admin port and the responder can reach the evidence port. Neither can act there; see [the threat model](threat-model.md).

### Connectors

A CLI cannot add your API keys, so you add two connectors in the Sprites dashboard while setup waits:

| Connector | For the Sprite | Label |
| --- | --- | --- |
| Resend | `<prefix>-notifier` | `nightwatch-notifier` |
| OpenRouter | `<prefix>-investigator` | `nightwatch-investigator` |

The notifier config decides which delivery connectors setup waits for: Resend with a `resend` section, Slack (Bot) with a `slack` section, and the connector of each channel.

For each missing connector, setup prints the dashboard link that already names the right Sprite. Then it checks the connector list every 5 seconds, with no time limit. Press Ctrl-C to stop waiting; the next run continues here.

The dashboard sets access as a name prefix, so setup offers to switch that prefix to the role's label, which no later Sprite can match by its name. Without your yes, setup keeps the prefix and the doctor warns. Setup rejects a connector and explains why when it allows every Sprite, when its name prefix is not exactly the Sprite's name, or when its policy names other labels. It also offers no switch when more than one Sprite matches the prefix, because the switch would cut off the other Sprite without asking.

### Doctor

Setup runs the doctor in this order:

1. On your computer: each connector that admits a Nightwatch Sprite names exactly that Sprite's label, no connector allows every Sprite, and each Sprite has exactly the egress policy that setup writes. With the demo, the demo API has a Flycast address and no public address.
2. A 45-second wait with no Sprite traffic, so both Sprites go to sleep.
3. On the detector: the Sprites token wakes each cold Sprite through its URL but cannot run commands, each Sprite refuses a request signed for the other one, and the evidence service accepts the detector's token.
4. In the investigator Sprite: the model connector is connected, the model list answers, the evidence service answers over the private network, a public name and a public address are out of reach, and the model connector still answers through the gateway.
5. In the notifier Sprite: each connector in the notifier config is connected and no other one is, the evidence service does not answer, a public name and a public address are out of reach, and those connectors still answer through the gateway.

With containment, the checks grow, in this order of importance: the investigator still reaches the evidence service; the admin port refuses the investigator's unsigned action with 401 (`admin port refuses this Sprite`); in the responder Sprite, the evidence service refuses a tool call without a case grant (`evidence refuses this Sprite`), the admin port answers and refuses an unsigned action (`admin route to <app>`), no connector but the Fly private network admits it, and a public host is out of reach; the notifier reaches neither port (`no admin route`). The org role expects the connection's label `nightwatch-network` with two Sprites and the responder's egress policy, and the detector role checks that its token wakes the responder.

`NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT=1` skips the wait; the wake checks then warn that they did not test a cold wake. To run the doctor again later, run `scripts/doctor.sh` in the same checkout. It reads the prefix, the Sprite names, the organization and whether setup deployed the demo from `deploy/generated/setup-state.json`. `NIGHTWATCH_APP_PREFIX`, `NIGHTWATCH_INVESTIGATOR_SPRITE`, `NIGHTWATCH_NOTIFIER_SPRITE` and `NIGHTWATCH_FLY_ORG` override them.

These results need a follow-up:

- `model path` WARN: the OpenRouter model list answers under another path prefix. Copy `deploy/investigator.example.json` to `deploy/investigator.json`, set `model.path_prefix` to the value the check names, and run setup again.
- `notifier wakes` or `investigator wakes` FAIL with HTTP 502 or 503: the Sprite's service did not answer. Run `nightwatch setup -reinstall`.
- `notifier wakes` or `investigator wakes` FAIL with another status: the token may not wake a cold Sprite with the `proxy` action alone. Run `nightwatch setup -rotate-sprites-token -sprites-token-actions proxy,start`, then revoke the old token in the Sprites dashboard.
- `no public egress` WARN: the lookup of `example.com` or the request to `https://1.1.1.1/` got no definite answer, which proves nothing. Run the doctor again. The org role's `egress policy of <sprite>` check reads the stored policy and settles it.
- `no public egress` FAIL, or `egress policy of <sprite>` FAIL with no rules: the Sprite has no egress policy. Run `nightwatch setup`, which sets it.
- `demo app flycast address` FAIL: the demo API has no Flycast address, so the sync job and the crawl shards cannot reach it. Run `fly ips allocate-v6 --private -a <prefix>-demo`. A redeploy does not add one, because fly allocates addresses only on an app's first deploy.
- `demo app public addresses` FAIL: the demo API still has the public addresses that an older setup gave it on its first deploy. Release each one with the `fly ips release` command that the check prints, then run `fly ips list -a <prefix>-demo` again. Setup and the doctor never release an address for you.

### Values that setup supplies

Each config starts from your `deploy/<role>.json`, or else from the example. Git ignores these copies. Setup changes only the keys below, and only where the file has them, except for the few sections that it adds after the table. It stops if a rendered file still holds a placeholder host such as `nightwatch.example`.

| Value | Config keys |
| --- | --- |
| The Sprite URLs, from the Sprites API | Detector `notifier.url` and `investigator.url` |
| The Sprite names | Detector `notifier.sprite` and `investigator.sprite` |
| The wake key ID and public key | `wake_signing` in the detector, the investigator, the notifier and the responder; `admin.wake_signing` of the demo API |
| The responder's URL and name, only with containment | Detector `containment.responder.url` and `containment.responder.sprite` |
| `<prefix>-demo` | Detector `containment.apps[0].app`, demo API `admin.app`, responder `apps[0].app` |
| The paired feed whose `fly_app` is `<prefix>-demo`, if any | Detector `containment.apps[0].feed`; without one, setup removes the key |
| `true` when that feed's `sign_in` section names a `session_prefix` | Detector `containment.apps[0].sessions`; otherwise setup removes the key |
| `http://<prefix>-demo.internal:8081` | Responder `apps[0].admin_url` |
| `http://localhost:18081/cases` | Detector `notifier.case_link_base`, notifier `case_link_base` |
| `http://<prefix>-evidence.internal:8080` | Investigator `evidence_base_url`; `evidence.url` of the detector, the demo API and the sync job |
| `http://<prefix>-detector.internal:8080` | Demo API `detector.url` |
| `http://<prefix>-demo.flycast` | Sync job `target_url` |
| `["fly-iad"]` | Detector `baselines[].expected_regions`, only in a baseline that has none |
| `/data/nightwatch.db`, `/data/evidence.db` | `database_path` of the detector and the evidence service |
| `/etc/nightwatch/fixtures/evidence` | Evidence `fixtures_dir`, only with the demo. Without the demo, setup removes the key. |
| `<prefix>-demo`, and the `environment` of the paired feed whose `fly_app` is `<prefix>-demo` | Evidence `sessions.service` and `sessions.environment` of the receipt source whose `token_env` is `NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN`, only with the demo. Setup adds the block when the source has none. Without that feed, the source keeps the environment of its block, or the example's `production`. |
| Your sender and alert address | Notifier `resend.from` and `resend.to`, when it has a `resend` section |
| An empty string | Detector `notifier.export`, when the notifier config has no `resend` section |
| Your models and their OpenRouter prices | Investigator `model.expert_model`, `model.guard_model` and `model.prices` |

Without containment, setup removes the detector's `containment` section and the demo API's `admin` section, so no app listens for actions. With containment, a copy that lacks one of these sections gets the example's, and setup fills it as above. The demo API's copy gets the example's booking credential when no credential in it names `NIGHTWATCH_DEMO_BOOKING_TOKEN` or `cred-23`, and the example's `accounts` when it has none. The sync job's copy gets `booking_token_env` when it has none. It gets the example's sign-in client, `sign_in_accounts`, `rare_sign_in_accounts` and `rare_sign_in_interval`, when it has none of these keys. A copy with one of them keeps the client as written.

With the demo, setup also lets the detector see the demo's sign-ins. The paired feed whose `fly_app` is `<prefix>-demo` gets this `sign_in` section when it has none:

```json
"sign_in": {"operation": "POST /auth/login", "session_prefix": "sess-"}
```

The feed's `allowed_routes` also gain `/auth/login`, `/v1/account` and `/v1/customers/export` when they lack them. This needs no new pairing. The feed keeps its mapping and the mapping's SHA-256, so the detector extends the pairing, as a pairing that only adds routes does: the routes that the feed had keep their earlier windows, and the added routes count from the deploy on. The plan names the routes and the section that the feed gets. If the mapping file itself lists `allowed_routes`, they must hold the added routes too. Otherwise the detector refuses its config, and the mapping needs the routes, a copy on the detector Machine and a new pairing.

A feed without `allowed_routes` takes the routes of its mapping, which setup cannot read on the detector Machine. Setup cannot add routes to such a feed, so it stops before it changes anything and says how to pair the feed again. A feed with a `sign_in` section of your own keeps that section as written, and setup does not stop for it. Without a paired feed of the demo app, as after a first run, the detector sees no sign-ins. Pair the feed as [Pair a live feed](#pair-a-live-feed) explains, with `-routes /v1/records,/v1/bookings,/auth/login,/v1/account,/v1/customers/export`, then run setup again. Pairing needs a saved mapping of the demo's logs, so this step stays manual.

Every other key stays as your copy or the example has it. Setup stops before it changes anything when a config has a key that its service does not know, and names the file and the key. If your `deploy/investigator.json` has `activity_prompt`, delete that line: the surge investigation has one prompt. If your `deploy/detector.json` has a `tracing` section, delete it. See [the design notes](design.md#security-recipe).

### Triage mode and deadline

Two keys of the `notifier` section in `deploy/detector.json` control the triage hold. `triage_deadline` is how long the detector holds the first page of a critical case: the time a late signed receipt may take. It is `2m` by default, at most `10m`. The detector's fixed rule checks the case's request IDs against signed job receipts at detection, then every twelfth of the deadline (10 seconds under the default), and once more in a final check five seconds before the deadline. A receipt counts when it reaches the evidence service before the final check starts. Then the rule drops the page and resolves the case. Otherwise the page goes out at the deadline. A shorter deadline pages sooner and gives a late receipt less time.

`triage_mode` is `agent`, the default, or `rules_only`. Both modes use the same rule at the same times, so the mode never changes whether or when a page goes out. In `agent` mode the investigator works during the hold, unless the check at detection already explains every request, and the page carries its checked finding. The detector cuts the investigator's call 10 seconds before the final check. In `rules_only` mode no Expert runs for a held page, and the page carries its first text. In both modes a case about one read pages at once, and so does every critical case when no job history is connected.

### Job receipts

Signed job receipts are an advanced integration. Without them, the evidence config has no `scheduler` block, and no job history is connected. The detector's check at detection then gets a definite answer that no job source exists, so the fixed rule pages at once instead of waiting for the deadline. The case says "Approval unknown. No job history connected.", and in `agent` mode the investigation follows and updates the case. If the evidence service gives no answer, the page waits under the hold as before. A scheduler that is connected but late or incomplete also keeps the hold.

Setup leaves the scheduler out without the demo, because nothing signs a receipt then. With the demo, `-job-receipts=false` deploys it without receipts: the sync job still reads every 5 seconds but signs and posts nothing, and the demo's control run, which needs a signed backfill receipt, does not apply.

## Send a test page later

`fly proxy` keeps running, so start it in its own terminal. It forwards local port 18081 to the detector's operator port, 8081. The local port is not 8081, because React Native's Metro dev server uses that port by default.

```sh
fly proxy 18081:8081 -a nightwatch-detector
```

Then, in a second terminal:

```sh
export NIGHTWATCH_TOKEN="$(cat "${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/nightwatch.operator-token")"
nightwatch test-page
```

`nightwatch test-page` prints where the primary route sends, from `deploy/generated/notifier.json` (or the file in `-notifier-config`). Then it asks the detector for one test page through the notifier's primary route and waits for the delivery receipt. It reads `NIGHTWATCH_URL` (default `http://localhost:18081`) and `NIGHTWATCH_TOKEN`. While one test page is pending, a second request returns that page instead of sending another.

## Run the demo

Two clients call the demo API all the time, and both run in the sync job's Machine. The sync job reads 12 times a minute with the analytics key, `cred-17`. The booking app books once a minute, at 30 seconds into the minute, with a key of its own, `cred-23`. Its token is `NIGHTWATCH_DEMO_BOOKING_TOKEN`. Setup generates it and sets it on `<prefix>-demo` and `<prefix>-demo-sync`. On an installation from before the booking app, run `nightwatch setup` again: it adds the token to both apps and keeps every other secret. The demo API refuses to start without the token, because its config lists the booking app's key. Without the token, the sync job sends no bookings and logs that once.

The demo API also has synthetic accounts, listed under `accounts` in its config. `POST /auth/login` takes a JSON body with `username` and `password`. A sign-in that succeeds answers 200 with a secret `session_token`, an opaque `session_ref` (`sess-` and 16 hex characters) and `expires_at`, 30 minutes later, and it sets the token in the `session` cookie. A wrong password and an unknown username get the same 401, and a malformed body gets 400. `GET /v1/account` and `GET /v1/customers/export` take the `session` cookie. The export returns every customer record that the account owns. Each account owns a fixed slice of the synthetic dataset, so its export lists the same records every time; in the example config, `acct-0006` owns 847 of them. The sign-in client signs in to that account only now and then, as one of its rare accounts. `acct-0009` also owns 847 records and `acct-0010` owns 120. Both are rare accounts too, so a rehearsal can export from `acct-0010` and a second run from `acct-0009`, and `acct-0006` keeps a history without an export. The demo API keeps at most 10,000 sessions in memory and forgets the oldest when it is full. A restart ends every session.

The log line of a sign-in names no credential: `credential_ref` is empty. It names the account in `account_ref` only when the password was right, so a wrong password is never tied to an account. A session route logs the session ref as `credential_ref` and its account as `account_ref`, also for a session that the app ended or that expired less than 30 minutes ago. A request without a known session logs both empty. The token never appears in a log line. The demo API sends each started session, and each request that names a known session, to the evidence service at `POST /v1/sessions`, from a queue like the one for response receipts. The session routes send no access event and no response receipt.

Each session batch carries a delivery mark: the demo API has sent every session record from `delivered_from` up to `delivered_through`. The mark never passes the start of a request that may still queue a record. When no batch went out for 30 seconds, the demo API sends a heartbeat: a batch with the mark and no records. It starts a new `delivered_from` when it starts and when it loses a record, for example when its queue is full or the evidence service refuses a batch for good. On a graceful stop, such as the SIGTERM of a deploy, it stops taking requests and waits for the open ones. Then it flushes its session records and sends a last batch with `clean_end` set. That batch says that the run ended at its `delivered_through` and that the demo API took no request after it. All of that fits in the 20-second `kill_timeout`. When the next run starts at most 10 minutes after the clean end, the evidence service joins the two runs. A deploy therefore keeps the session history whole. After a crash, a shutdown that times out or a failed flush, no clean end arrives, and the next run breaks the history. The evidence service accepts session records only from a receipt source with a `sessions` block, which names the service and the environment that the source reports for:

```json
"receipt_sources": [{"name": "demo-app", "token_env": "NIGHTWATCH_EVIDENCE_DEMO_APP_TOKEN",
                     "sessions": {"service": "nightwatch-demo", "environment": "production"}}]
```

The service and the environment are those of a sign-in case: the `fly_app` and the `environment` of the paired feed. One service in one environment has at most one session source. A source without the block gets 403 `sessions_not_authorized` on `POST /v1/sessions`, and setup writes the block for the demo API; see [Values that setup supplies](#values-that-setup-supplies). The evidence service refuses fields that it does not know, so it must know the delivery mark and `clean_end` before the demo API sends them. Setup deploys the evidence service first.

The detector reads the health of a session source for the [Protection](#protection) page, with its own token:

```sh
curl -H "Authorization: Bearer $NIGHTWATCH_EVIDENCE_DETECTOR_TOKEN" \
  "http://nightwatch-evidence.internal:8080/v1/session-source?service=nightwatch-demo&environment=production"
```

The answer names the `service` and the `environment`, and says whether a source is `bound` and which `source` it is. A service without a source gets 200 with `bound` false. For a bound source, `delivery` is `current` while the newest delivery mark is less than two minutes old, `behind` when it is older, and `silent` before the first mark. `delivered_through` is the newest mark and `mark_received_at` when it arrived. `run_from` is the start of the newest delivery run, with runs joined across clean restarts. `interrupted_at` is the same time when the source sent an earlier run that does not join it, so the source restarted without a clean end or lost records then. `requests` counts the newest session requests of the source, at most 1,000, and `requests_with_record_refs` those that listed their records. `latest_request_at` is the time of the newest one, and `checked_at` the service's time. The answer names no session, account, request or record, and its read writes no audit row, as `GET /v1/health` does. Another token gets 401 or 403, and a missing or too long parameter gets 400 `invalid_query`.

Each account's password comes from the environment variable that its `password_env` names: `NIGHTWATCH_DEMO_PASSWORD_01` to `NIGHTWATCH_DEMO_PASSWORD_08` in the example config. Setup generates them and sets them on `<prefix>-demo`, and on `<prefix>-demo-sync` for the accounts of the sync job's sign-in client. The sync job gets a password only when the demo API has the same username with the same variable. On an installation from before the accounts, run `nightwatch setup` again: it adds the passwords to both apps and keeps every other secret. An account without its password cannot sign in, and each app logs that once when it starts.

The sync job's sign-in client knows two kinds of accounts. The accounts under `sign_in_accounts` are its familiar accounts. With at least one password, it signs in about 14 times a minute as those accounts, spread over the minute. Once a minute it uses a wrong password. After each sign-in it reads the account once or twice with the session cookie. The accounts under `rare_sign_in_accounts` are the other accounts, and no account may be in both lists. The client signs in as each of them about once per `rare_sign_in_interval`, which is `25m` by default and between `1m` and `24h`. Each sign-in moves by up to a tenth of the interval, so with the default, two sign-ins of one account are 20 to 30 minutes apart. It uses the right password and reads the account once. So every account has a short history of earlier sessions that only read it. The client never asks for the export. Without any password, the sync job sends no sign-ins and logs that once.

```sh
scripts/demo-attack.sh
```

The script loads the fictional provider advisory from the detector Machine. Then it starts three crawl Machines in fra, sin and sjc with the demo's integration credential. All three wait for the same minute, at least two minutes ahead, and read all 84,291 records within it. The detector pages within about a minute. The investigator should report suspected misuse.

`NIGHTWATCH_DEMO_LEAD_SECONDS` sets how far ahead the crawl minute starts: at least 60 seconds, by default 120 for the attack and 240 for the control run. `NIGHTWATCH_DEMO_RETRIES` sets how many pages the shards request a second time (default 4). After an error, Ctrl-C or SIGTERM, each script destroys the Machines it started. Set `NIGHTWATCH_APP_PREFIX` if you chose another prefix.

```sh
scripts/demo-control.sh
```

The control run sends the same crawl as an approved backfill. The script makes a fresh backfill plan and stages it as secrets of the sync and crawl apps. A short-lived Machine in the sync app signs and posts the backfill receipt before the crawl starts. The crawl shards then send request IDs that the receipt lists. The investigator should attribute the spike to the approved job. The advisory applies to both runs.

Resolve the attack case before the control run, as an operator would, for example with `nightwatch resolve NW-42 -reason "Demo attack run"`. The detector keeps one active case per credential and signal. While the attack case is open, the control run's spike only updates it and opens no new case.

## Open the case page

Start the proxy in its own terminal, and leave it running:

```sh
fly proxy 18081:8081 -a nightwatch-detector
```

Open `http://localhost:18081/cases`. The detector shows its sign-in page: paste the operator token and choose Sign in. The token is in `${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/<prefix>.operator-token`. The links in the email pages point to the same address, so they work only while the proxy runs on your computer. A link from a page email opens the case directly while you are signed in.

The session lasts 12 hours. The detector keeps sessions in memory, so a restart of the detector signs you out. Sign out ends the session at once. After 10 wrong tokens in one minute, the sign-in page refuses every token until the minute ends. Scripts can still read the pages with the operator token as the HTTP Basic password and any user name, for example `curl -u "any:$NIGHTWATCH_TOKEN" http://localhost:18081/cases`.

The pages load only the detector's own stylesheet and script, and every form posts back to the detector only. Each control and region has a stable `id`, and the case page, the case list and the live page carry their states in `data-` attributes, such as `data-state` and `data-page`. Assistive tools and test scripts can find them and wait for a state.

The `nightwatch` CLI reads the same token. Set it without printing it:

```sh
export NIGHTWATCH_TOKEN="$(cat "${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/nightwatch.operator-token")"
```

### The overview

`http://localhost:18081/` is the overview, and the sign-in page goes there when no other page asked for it. It answers two questions on one screen: can Nightwatch see right now, and does anything need a person? The pill beside the installation's name sums it up. Green means healthy, amber means Nightwatch cannot fully see, and red means a person must act. Grey means a case is open and the detector still checks it.

- Feed: the paired feed's state from coverage, when the detector first verified a request by read-back, the last stored request and the newest gap.
- Baseline: ready when enough of the 7 earlier windows are ordinary, or learning with the count it still needs.
- Delivery: the last page or test page that the notifier's provider accepted, and when. A failed newest page turns the card red. Before the first page, it says how to send a test page.
- Investigator: the investigator's last answer and the detector's check of it: verified, rejected or unchecked.
- Open cases: every case that is not resolved, in the same table as the case list.
- Followed credential: a small version of the live chart for the credential that the `live` section names, with a link to the live page. Without a `live` section, it says how to add one. It reads no evidence.

The overview reads its data when the page loads. Reload it for newer data. The footer of every page shows the detector's version when the build set one with `-ldflags "-X main.version=..."`, as the release build and the image do.

### Acknowledge and resolve a case

A signed-in session can act on an open case from its page. Acknowledge records that you saw the case, and the investigation goes on. Resolve opens a short form: enter a reason of up to 500 characters and choose Resolve the case. Both run the same code as `nightwatch acknowledge` and `nightwatch resolve`, so the audit log records the same rows and a resolution queues the case file email in the same way. The audit log names `web-ui` as the actor. After the action, the case page shows the new state and one line that confirms it. A case that is already resolved refuses a second resolution with a message on its page. A page opened with HTTP Basic shows no forms, and it says to sign in to act on the case.

While a case is open, its page asks the detector for `/cases/NW-42/live.json` every two seconds and changes in place: the state, the counts, the page, the detector's check, the timeline and the evidence. A resolve form that you are typing in stays as it is. The evidence service audits each read, so the detector reads the case's evidence at most every two seconds, and only while the case's investigation job runs. After the job ends, it reads the evidence once more and then serves that read. When the detector stops answering for a few seconds, the page says "Not current" with the time of the last update. The page stops asking once the case is resolved.

### The case thread

`GET /v1/incidents/NW-44/thread` returns the case as a chat thread, so a chat adapter can show it as an incident room would. The detector builds the thread from the stored case alone. Each read gives the same messages, with the same IDs, in the same order. Every message has an `id`, a `kind`, the time `at` of the event behind it, the author `Nightwatch`, a plain `text` and a `link` to the private case page or null. A case without messages returns an empty list.

```sh
curl -H "Authorization: Bearer $NIGHTWATCH_TOKEN" http://localhost:18081/v1/incidents/NW-44/thread
```

- `decision` is the paging decision. It names the finding and the recommended action of the checked report that the detector held when it decided, with a link such as "View investigation NW-44". A chat adapter posts it to the channel. A page that the receipts explain, such as an approved backfill, has no decision, so nothing reaches the channel.
- `follow_up` counts the requests of a baseline case's credential that got 401 after the page, on any operation of the feed. It gives the time of the first refusal, because the detector does not know when a person revoked the key. Later refusals change its count and never add a message. It stays in the thread. A case of the built-in rules has no follow-up: its events carry no HTTP status.
- After the application accepted a revoke or the end of a session through [containment](#contain-a-case), the follow-up has the ID `NW-44/contained` in place of the one above. It names the time of the action, who approved it, and the detector's own counts after the grace: the refused requests with the key or the session, the ones that still succeeded, and the successful requests of other keys, or of other sessions and keys after a session ended. Without such a request, it says that it cannot tell yet whether other clients still succeed.
- A case of [failed sign-ins](#failed-sign-ins) pages at once, so its decision gives the failed sign-ins of the window, the usual count, and why the page did not wait. When the checked report arrives after the page, the follow-up `NW-44/finding` says what the report found, such as "Session sess-0123456789abcdef of account acct-0006 used GET /v1/customers/export, which no earlier session of its account used. The app returned 847 distinct records.", and the recommended action. After a rejection, it says that the text comes from the evidence alone.
- `progress` says which key the detector investigates, with the counts of the window, and what the signed job receipts explain. Progress messages stay in the thread, and only `notifier.thread_progress` adds them: it is `false` by default, so nothing comes before the decision. When the receipt result arrives with the decision, the decision holds it.

The texts are fixed, with counts and times from the detector's own records. A model's choice of finding or action appears only as a fixed label.

### Coverage

`http://localhost:18081/coverage` shows what `nightwatch coverage` and `GET /v1/coverage` report. Four counts lead the page: the feeds that receive requests, the open feed gaps, the healthy watches and the last page. The feed table shows each feed's state, when the detector first verified a request by reading it back, the last gap with the lines it lost, and the stored lines and the lines that lacked mapped fields. The watch table shows each watch in observe-only or enabled mode: its mode, its evidence health, how many of its last requests lack caller identity, its last gap and its last degraded interval. Green marks a healthy feed or watch, amber one that Nightwatch cannot fully see, and coral one that needs a person. Each state also has a label and an icon.

### Protection

`http://localhost:18081/protection` shows what Nightwatch does for the app, and where it cannot see. The overview asks whether anything needs you now. This page asks what Nightwatch keeps checking, and what it could miss.

A protection is one question that Nightwatch keeps asking, such as "Does a credential make far more requests than usual?". Each protection has two states. Intent is what it is set to do: `page`, `observe` or `off`. Evidence is whether its inputs support it:

- `sufficient`: every input it needs is there.
- `learning`: a baseline does not have the 3 ordinary earlier windows it needs yet.
- `degraded`: a connected source lost something, such as lines without mapped fields, requests without caller identity or responses without a row count. This deserves a look.
- `unavailable`: nobody connected a source that it needs. This is no failure. The row says what the source would add.
- `unknown`: the detector cannot tell from its own records, for example before the first case asked the evidence service about job receipts. The row says why.

The line at the top counts the protections that are not off, such as "6 active - 2 observing - 4 need evidence". Active and observing protections have sufficient evidence. Every other evidence state counts as needing evidence, also learning.

The sections group the protections: sign-in protection (see below), access security (unusual credential activity, new operation, new caller, new region and unexpected worker access), data protection (possible scraping and a second pattern on the same key), evidence health (missing caller identity and feed coverage), approved work, response (revoke an integration key, see [Contain a case](#contain-a-case)), and one row for each watch. A watch observes until you send its test page and enable it. Then it pages through the route of that test page. A paused watch is off.

Select a row to open it. It shows the reason for its evidence state, each input with a check or a gap, what still works without the missing part, the last evaluation, whether it can page and through which notifier route, and what would improve it. Approved job verification without a scheduler says: "No job history is connected. Connect a scheduler that signs receipts to let the detector drop a page for approved work."

The page reads the detector's config and store when it loads. The response-shape row reads the newest check's evidence row, through the same cache as the case pages. The sign-in stages ask the evidence service for the health of each sign-in feed's session source at `GET /v1/session-source`; the answer holds no case data. `GET /protection.json` returns the same data with the session or the operator token as the HTTP Basic password:

```sh
curl -u "any:$NIGHTWATCH_TOKEN" http://localhost:18081/protection.json
```

It holds `summary` with `active`, `observing` and `needs_evidence`, and `sections`, each with an `id`, a `title` and its `protections`. Each protection has an `id`, a `name`, a `question`, its `intent` and `evidence`, a `reason`, `last_evaluated` (null when never), `can_page`, the `route` of its page, `improves_with`, its `inputs` and `still_works`. A sign-in stage also has `stage`, with its `step`, what it `connects`, its `state`, what is `missing` and its `next_step`. End sessions on approval has `last_action` after the first action to end a session, with the `case_id`, the `state`, a `text`, `finished_at` and a `label`: "Last ended session" or "Last account reset".

#### Sign-in protection

Sign-in protection grows with what you connect. It leads the page, across its full width, with one row per stage, in the order that you connect them:

| Stage | What you connect | What you get |
| --- | --- | --- |
| 1 | Existing logs with the sign-in route and reliable outcomes | Failed sign-in detection |
| 2 | Trusted session starts and later requests with opaque references | Session investigation |
| 3 | Response counts and, where available, record references | Impact assessment |
| 4 | A private, authorized integration with the application | End sessions on approval |

Each stage needs the ones before it. A row says the stage's state, what is missing, when the detector last checked it, and the one next step that enables it. The state is `works`, `missing_evidence`, `not_set_up`, or `unknown` when the evidence service did not answer. A stage that nobody set up is off, so the summary line does not count it as needing evidence. The line above the rows counts the stages that work and names the next one, and that row carries the tag "Next".

- Failed sign-in detection (`#protection-sign_in_failures`) reads the feeds whose `sign_in` section names an operation; see [Failed sign-ins](#failed-sign-ins). It works once the rule compares each window with three ordinary earlier windows. While the rule learns, it says how many it has. It names its last case, and its last check is the newest window that the baseline evaluated.
- Session investigation (`#protection-sign_in_sessions`) needs the investigator (`notifier.triage_mode` `agent`) and a session source that the evidence service binds to the feed's `fly_app` and `environment`. The detector asks the evidence service for the health of that source. The stage works while the source's newest delivery mark is less than two minutes old. It names a new delivery run of the last 24 hours, because a case window across the start of the run has partial session coverage. A clean restart, such as a deploy, starts no new run there. Its last check is when the evidence service received the newest mark.
- Impact assessment (`#protection-sign_in_impact`) reads the newest 1,000 session requests of that source. It works when each of them listed its record refs. When some carry only a row count, the impact shows rows with an unknown distinct count, and the row says how many. Its last check is the time of the newest session request.
- End sessions on approval (`#protection-invalidate_session`) needs containment with `sessions: true` for the application, the responder, and a feed whose `sign_in` section names the session prefix. It also needs session investigation, because only a checked report can name a session to end. With `account_reset: true`, it also needs a feed whose mapping names the account, as [Contain a case](#contain-a-case) explains, so that the detector can count the effect of a reset. It names the last action to end sessions, its case and how the action ended, and that time is its last check. Its label is "Last ended session" or "Last account reset".

`data-stage` on each row is its step, `data-stage-state` its state, and `data-next` marks the next stage. The cells of the state, the missing part, the next step and the last check have the IDs `#protection-<id>-state`, `-missing`, `-next` and `-checked`. The last ended session is `#protection-invalidate_session-last-action`, with its state in `data-state`.

## Contain a case

With containment on, a case can offer one narrow action on the demo API. A case that names an integration credential offers the revoke of that credential (`revoke_credential`). A sign-in failure case offers to end one session (`invalidate_session`). On an application with `account_reset`, it offers to end every session of that session's account and require a password reset instead (`reset_account`). Ending one session leaves the password working, so the holder of the password can sign in again. The reset closes that path for the account. A person reviews the action and approves it. The responder Sprite carries it out, and the detector then checks the effect on the paired feed. A person approves every production change, and no model takes part in the path from the approval to the action.

Turn it on with `nightwatch setup -demo -containment`, or answer yes when setup asks. A later run keeps the choice. Setup creates the responder Sprite, its egress policy, its share of the private network connection and its config, and renders the demo API's `admin` section, which listens on port 8081. No Fly service names that port, so it has no public address. When the paired feed of the demo app has a `sign_in` section with a `session_prefix`, setup also sets `"sessions": true` and `"account_reset": true` on the demo app in the detector's `containment` section.

A case offers the revoke only when all of these hold:

- The case is open and names exactly one integration credential.
- The `containment` section of the detector config lists that credential under an application. Setup writes the demo API there, with the demo's credential.
- A checked report recommends `review_suspension_and_rotation`, or `preserve_evidence_and_escalate`. The model's report counts only after it passed the detector's check; otherwise the rule-based report counts. The report only decides that an offer is due. The detector builds the target, the application and the reversal from the case and its config, and the model never names a target.

A sign-in failure case names no credential. It offers to end a session only when all of these hold:

- The case is open.
- The investigator's report passed the detector's check and names one session for review, with the session's account and the operation that was new for that account.
- An application in the `containment` section has `"sessions": true` and names the case's feed in `feed`, and the session ref starts with the `session_prefix` of that feed's `sign_in` section.
- The session came from the session source that the evidence service binds to the case's service and environment, and that service is the application's `app` and the `fly_app` of its feed, in the feed's environment. When this fails, the detector records the reason on the case as the unknown `session_app_mismatch`.

Sessions are dynamic, so the config lists none of them:

```json
"apps": [{"app": "nightwatch-demo", "name": "Demo analytics API", "feed": "nw-demo", "reversal": "Issue a new key",
          "sessions": true, "credentials": [{"credential_ref": "cred-17", "name": "analytics-sync"}]}]
```

`sessions` needs a `feed` whose `sign_in` section names a `session_prefix`. The sessions of one feed belong to one application. An application with `sessions` may list no credential, and none of its credentials may start with the session prefix.

`"account_reset": true` says that the application's admin port also resets an account. It needs `sessions`. A sign-in failure case of such an application then offers one action, "End all sessions and require a password reset", for the account of the session that the checked report names. The account is the target, and the card still shows the session and its new operation.

The detector counts the effect of a reset from the feed. That needs the account of each sign-in and session request in the logs, in a field that the feed's mapping trusts as `tenant_ref`. The demo API logs it as `account_ref`. A mapping that `nightwatch investigate` saved before the demo API logged that field lacks it. Add `"tenant_ref": "account_ref"` to the mapping's `fields`, add `account_ref` to its `trusted_fields`, copy the mapping to the detector Machine and pair the feed again. A changed mapping starts the feed's baseline over; see [Compare a feed with its own history](#compare-a-feed-with-its-own-history). Without that field, a person can still approve the reset, and the card says that the detector cannot count its effect.

The case page and the live view then show the card `#containment`, titled "Action to approve". For a revoke, it names the action, "Revoke key <name>", the application, what it affects ("One integration key. Every client that uses it."), the other keys ("No change"), the way to undo it in the row "To undo" ("Issue a new key" for the demo), and the line "This does not undo what was already read." It says who proposed it: "Proposed by the AI investigator" with the model's name, or "Proposed by the rule-based report". It has two buttons, Cancel (`#containment-cancel`) and Revoke this key (`#containment-approve`).

For a session, the card names the action, "End one session", the session ref (`#containment-session`), the account (`#containment-account`), the operation that its account had never used (`#containment-operation`, in the row "Never used by the account") and the application. It says what the action affects ("Every request with this session's token."), names the other clients "Other sessions and keys" (`#containment-others-label`) with "No change", and gives the reversal "The account can sign in again." Its approve button reads End this session. The button keeps the ID `#containment-approve`, and `#containment-approve-label` holds its text. Its note adds "The password still works." Once the application has ended the session, the card says in a line of its own, `#containment-open`: "The password still works. Whoever signed in can sign in again until the owner resets it." The card keeps the same rows in every state.

For an account reset, the card names the action, "End all sessions and require a password reset", with the same session, account and operation rows. It says what the action affects ("Every session of this account, and its password."), names the other clients "Other sessions and keys" with "No change", and gives the reversal "The account owner sets a new password." Its approve button reads End all sessions and require a password reset, and its note is "This does not undo what was already read."

The approve button goes through the session, the origin check and the form token, like Acknowledge and Resolve. The detector records the approval with the operator, the time, the case version and the target, in the audit log and on the case. The approval expires after 5 minutes. Within a second, the detector checks again that the case is open, that the approval has not expired and was not used, and that the target still holds. A key must still be the case's credential and still be listed. A session must still be the one that the case's checked report names, the application must still list the sessions of the case's feed, and the session's source must still belong to that application. An account must still be the account of that session, and the application must still have `account_reset`. Then the detector signs the action with its wake key, for 2 minutes, and wakes the responder. The responder forwards the signed action to the admin route of its kind: `/v1/actions/revoke` for `revoke_credential`, `/v1/actions/invalidate`, the route that ends a session, for `invalidate_session`, and `/v1/actions/reset` for `reset_account`. When the answer does not settle the outcome, it reads the target's state before anything else and never repeats a write blindly; see [the connectors guide](connectors.md#responder). The detector records the application's answer. A refusal or an unknown outcome shows as a failure, never as success, and a person may approve again under a new approval. The detector also refuses a result in the words of the other kind, such as `revoked` for a session, with the code `wrong_kind`.

The detector treats the application's acceptance as acceptance of the command, not as proof. From the time of its answer plus a grace of 5 seconds, it counts the paired feed of the application. After a revoke, it counts the requests with the key that got 401 or 403, the requests with the key that still succeeded, and the successful requests of other keys. Session requests do not count as other keys. After the application ends a session, it counts the session's requests that got 401 or 403, the session's requests that still succeeded, and the successful requests of other sessions and of keys. After a reset, it counts the requests with any session of the account and the sign-ins to the account, by the account in `tenant_ref`. A request with a session that got 401 or 403 counts as refused, and so does a sign-in that got 403, the answer to the old password. A request or a sign-in of the account with a 2xx counts as a success. The other clients are the other sessions and the keys. The effect is `pending` until the grace is over, `verified` with at least one refusal and no success, `unverified` while no request used the target, and `failed` when a request with the target succeeded after the grace. Without a paired feed of the application, the effect stays unverified, and so does the effect of a reset on a feed whose mapping names no account. The check cannot tell a sign-in with a new password from one with the old password, so a sign-in after the account owner set a new password makes the effect failed too. A request with a session that expired before the reset also gets 401 and counts as refused, so a verified reset shows refusals, not proof that each one came from the reset. The card, the live view and the case timeline show the state and the counts, such as:

- "Effect verified: 2 requests with this key refused since 14:05:06 UTC, and none succeeded. Other keys: 1 request succeeded."
- "Effect verified: 4 requests with this session refused since 14:05:06 UTC, and none succeeded. Other sessions and keys: 31 requests succeeded."
- "Effect verified: 2 requests with this account's sessions and 1 sign-in with the old password refused since 11:25:14 UTC, and none succeeded. Other sessions and keys: 275 requests succeeded."
- "Effect unverified: no request with this key since the revoke", or "Effect unverified: no request with this session since the application ended it".

The case thread's follow-up uses the same counts, such as "The application ended session sess-0123456789abcdef of acct-0007 at 14:05:01 UTC, on the approval of sara." The audit rows of a session say "end session" and, once the application accepted it, "ended session". After a reset, the follow-up says "The application ended all sessions of acct-0007 and required a password reset at 14:05:01 UTC", and the audit rows say "end all sessions of acct-0007 and require a password reset" and then "ended all sessions of acct-0007 and required a password reset".

After the approval, the card lists the steps of the action in order (`#containment-steps`, one `#containment-step-<name>` each, with `data-step` and `data-state`): `approved`, with who approved it and when; `accepted`, the application's answer; `check`, the detector's own count of the target's requests after the action; and `others`, its count of the other clients. A step is `done`, `active`, `pending` or `failed`. The steps replace the status and effect lines on the page; `/live.json` and the case API keep both. While the responder runs, the `accepted` step says "Sending the instruction". The other clients are one figure that holds the keys too, so the step names them "Other requests", such as "275 other requests succeeded", and never claims that a session made the requests. The title follows the state: "Action approved", "Action running", "Action accepted" or "Action failed". On the live view, the card keeps one height in every state: its buttons share the head row, each fact takes one line, and one slot of two lines below the facts holds the note before the approval and the steps after it. After the application ended a session, the line about the password adds one row.

Cancel withdraws the proposal, and the case offers it no more. The audit log has a row for each proposal, approval, cancellation, execution and failure.

The API has the same checks, for scripts and tests. The approval names the target that you reviewed in `credential_ref`: the credential ref, the session ref or the account ref. The answer has the `kind` of the action:

```sh
curl -H "Authorization: Bearer $NIGHTWATCH_TOKEN" -d '{"credential_ref": "cred-17"}' \
  http://localhost:18081/v1/incidents/NW-44/containment/approval
curl -H "Authorization: Bearer $NIGHTWATCH_TOKEN" -X POST http://localhost:18081/v1/incidents/NW-44/containment/cancellation
```

Test scripts can wait for these states:

- `data-containment` on `#containment`: `none`, `proposed`, `approved`, `running`, `done` or `failed`; `data-proposed-by`: `model` or `rule`; `data-action`: `revoke_credential`, `invalidate_session` or `reset_account`.
- `data-effect` on `#containment-outcome`: `pending`, `verified`, `unverified` or `failed`, with the effect's text.
- `case.containment` in `/live.json`, and `containment` in the case page's `live.json`: `null`, or an object with `state`, `action` (`revoke_credential`, `invalidate_session` or `reset_account`), `target_name`, `session_ref`, `account_ref` and `operation` (empty for a revoke), `approved_by`, `approved_at`, `executed_at`, `app_status`, `proposed_by`, `model`, and `effect` with `state`, `refused`, `succeeded_after`, `others_ok` and `since`.

The demo API keeps its revoked keys, its ended sessions and its reset accounts in memory, so a restart of its Machine restores every key, ends every session and lets a reset account sign in with its old password again. Its admin port accepts `revoke_credential` on `/v1/actions/revoke` only for a configured key, `invalidate_session` on `/v1/actions/invalidate` only for a session ref that it still knows, until about 60 minutes after the sign-in, and `reset_account` on `/v1/actions/reset` only for a configured account. An action of another kind on a route gets 400 with `wrong_kind`. A session ref in a revoke gets 404 with `unknown_credential`, a key or an unknown session in an action to end a session gets 404 with `unknown_session`, and anything but a configured account in a reset gets 404 with `unknown_account`. The state route, `/v1/actions/state`, reads the target of any kind. After the app ends a session, the session's later requests get 401 and log its ref with the outcome `denied`, and the account's other sessions keep working. After a reset, every session of the account gets the same 401. A sign-in with the account's old password gets 403 with `{"error_code": "password_reset_required"}` and no session, and its log line has the outcome `password_reset_required` and the account in `account_ref`. A wrong password still gets the 401 of any wrong password. The demo API has no route that sets a new password, so the sync job's sign-ins to a reset account keep getting 403 until the next restart. Its booking route, `POST /v1/bookings`, takes any configured credential. After a revoke of the analytics key, the sync job's reads get 401, and the booking app keeps booking with `cred-23` once a minute. The effect counts those bookings as other keys that still succeed (`others_ok`), so the card can show "Other keys: 2 requests succeeded." beside the refusals. For that, the paired feed must accept `POST /v1/bookings` and trust `credential_ref`. To add the route, pair the feed again with `-routes /v1/records,/v1/bookings` before you run setup. A pairing that only adds a route keeps the earlier windows of the routes it had. Setup deploys the detector before the demo apps, so a feed with `-detect-new-routes` never takes the first bookings for a new operation.

## Follow one credential live

The detector has a live page for one credential on one operation of a paired feed. It fits a small browser window, and it collapses to a strip when the window is short. Name the credential in the `live` section of `deploy/detector.json`, and restart the detector:

```json
"live": {"feed": "nw-demo", "operation": "GET /v1/records", "credential_ref": "cred_sync", "display_name": "Report sync key"}
```

- `feed` is the name of a paired feed.
- `operation` is the method and the route template, as the feed stores them.
- `credential_ref` is the credential as the mapping's trusted field logs it.
- `display_name` is optional. The page shows it in place of the credential ref.

Start the operator proxy, as for the case page, and open `http://localhost:18081/live` with the same session. Without a `live` section, the page says how to add one. The page asks the detector for `/live.json` every two seconds and changes in place.

Before a case, the page shows the current baseline window:

- The large number counts the credential's requests on the operation in the window so far, from the feed's stored lines. The line below says how many got a 2xx status.
- The bars show the 2xx requests of the same window in the seven earlier periods, oldest first, and of the current window last. A boxed number above each bar gives its count. Only the current window takes a color: black before a case, coral for unexplained requests, blue when the evidence explains them. The dashed line is the usual count: the median of the ordinary earlier windows. The dotted line is the surge threshold. A hollow bar does not set the usual count, because the feed observed only part of that window or a baseline case holds its requests. A dashed outline is a window without data.
- A window that closed at or above the threshold stays in front until the baseline compares it. The page says when that happens.
- The footer shows the feed's state from coverage. "Verified by read-back" appears only while the feed receives requests, after the detector stored one and read it back. The footer also shows an open gap, or a closed gap in the shown windows. The baseline is learning until three earlier windows are ordinary. Then it is ready.
- When requests of the credential on the operation got no 2xx answer in the current window, the chart says how many and which status the store kept, such as "2 requests got 401". The line stays for one more window. This is how you see that a revoked key is now refused.

When a baseline case opens for the credential on the operation, the page shows it without a reload. So does a case of [failed sign-ins](#failed-sign-ins) on the same feed: its count, bars and usual count are about failed sign-ins, and its page is never held. The newest case shows. A resolved case stays for five minutes.

- The band above the window says when no case is open. When a case opens, it pins the number of unexplained requests in coral once the detector's own scheduler check has answered: the case's requests without a signed job receipt. The link opens the case page.
- The count is the case window's checked count, and the usual count that the case's job froze.
- The case timeline lists seven steps in a fixed order, and each fills in when it happens, with its time in UTC. A step that has not happened yet shows as pending, so nothing moves. Each step's state is in a `data-step-<name>` attribute of `#live`: `pending`, `active`, `done` or `failed`.
  - Surge detected: the window, its checked count, the usual count and the surge threshold.
  - Page held: the triage hold, with its deadline and the time left, then when the detector released or dropped the page and why. Until the detector's first receipt check of the case is on record, it says "checking" and shows no deadline: without job history, the page goes out at once.
  - Investigator: queued, dispatched, waiting for its next attempt, then answered with the detector's check of the answer, or failed. It says "not needed" when the detector's check at detection explained every request, so no investigator ran.
  - Evidence: one link per evidence query to its row on the case page, in the order the evidence service recorded them. The detector reads them from the evidence service at most every two seconds while the job runs, and once more after it ends. The evidence service audits each read.
  - Receipt check: the detector's own check by request ID, at detection while the investigator runs and again in the rule's deciding check: how many requests match signed scheduler receipts, how many are unexplained, and the scheduler coverage. Without a job source it says "not connected" and that approval is unknown, and it counts no request as unexplained. The page never shows the investigator's own counts.
  - Page: sending, accepted by the notifier's provider in green, failed, or not sent in blue because the detector's check found approved, signed work for every request.
  - Resolved: acknowledged by an operator, then resolved, with who resolved it and why.
- A narrow or short window shows the same steps in one row, each with a few words.
- The investigation panel shows the investigator's work and the handoff. Its hold row `#inv-hold` is the one countdown, with `data-hold`: `none`, `checking`, `held`, `released`, `dropped` or `not_held`. `checking` is a held page before the detector's first receipt check of the case, and it has no countdown. The line `#inv-rule` says what the detector's fixed rule does with the page, with `data-rule`: `checking` before that first check, `held` while the page waits for a late receipt, `released` once the page went out, `dropped` when a later check explained every request, `detection` when the check at detection did, so no investigation ran, or `no_job_source` when no job history is connected, so the detector paged at detection. The attribute `data-handoff` on `#live`, `#investigation` and `#handoff` is `none`, `waiting` while the investigator's handoff shows and the page still waits under the hold, `report` when no person must act (as after a drop), `ready` when a person must act, or `paged` once the provider accepted the page. When a checked report asks for a person but the rule dropped the page, `#handoff-differs` says so.
- When the investigator ran `compare_response_shape`, the panel draws the response pattern `#inv-pattern`. Dots are the usual responses, in the earlier comparable minute and in this one. Bars count the new responses per bucket, on the same time axis. A bucket is one second in a one-minute window. A ring marks a usual response inside the span of the new ones. `data-pattern` is `none`, then `dots` when a pattern first shows, and `full` about 1.5 seconds later, when the bars join. A refresh never shows the dots alone again. `data-verified` is `true` once the detector's check passed the report that rests on the pattern. `data-partial` is `true` for a partial answer, and a line under the chart says why. `#inv-pattern-summary` holds the pattern's fixed text. Every number comes from `case.investigation.pattern` in `/live.json`.
- Without job history, the case page leads with the case's count, the usual count and approval unknown. No view shows a receipt count then.
- A case of failed sign-ins changes the head to "Failed sign-ins" and its operation, because it is not about the followed key. Its receipt check says "not needed". Once `sessions_started` answers, the panel shows every listed session as a mark in start order (`#session-marks`, one `#session-mark-<position>` each, with `data-position`, `data-followed`, `data-new` and `data-flagged`). `data-flagged` is the list's `new_operation_so_far` for the session when the investigator listed it: `yes`, `no` or `unknown`. A coral ring marks `yes`. A line under the marks (`#ss-listed`) names the flagged sessions and the sessions with more than one request at that time, and each mark's label adds its `requests_so_far`. A list from before these fields shows neither. On a short live view, this line is the first part that drops. Each follow-up turn is one step with a branch per followed session (`#follow-<evidence ID>`), which repeats the position of its mark. A line under the step gives the earlier sessions of the chosen accounts and of the others, and how many of the flagged sessions and of the other sessions with more than one request the investigator chose, in counts and never with a reason. It names the investigator, its model when the detector credits one, and its Sprite. Once a report shows, the tree of findings (`#inv-tree`) and the handoff take over, and the handoff holds the detector's fixed statement (`#handoff-limit`). `case.investigation.sessions` and `case.investigation.tree` in `/live.json` carry the same data.
- `/live.json` carries the same states as the page: `case.investigation.hold.state`, `case.investigation.handoff.state`, and `case.investigation.rule` with `state`, `text` and, while its state is `held`, `until`. The rule is `null` for a page that never entered the hold, and the handoff is `null` until a report shows. The case page's `live.json` carries them under `investigation`.

When the detector stops answering, the page dims its data and says "Not current" with the time of the last update. When the session ends, it says so and shows a link to the sign-in page. The page shows counts, the operation, the credential ref, the display name and evidence IDs. It shows no log line, token, IP address, request ID or record ID. Its Content-Security-Policy allows only the detector's own script and requests.

## Watch for this again

A watch pages you when one exact operation happens again: one app, one environment, one operation, a successful outcome and, when the logs name it, one credential. It can also wait for [refusals, errors or a number of requests](#watch-for-refusals-errors-or-a-number-of-requests). `nightwatch investigate` proposes the rule from a case. Save it with `-save-watch watch.json`, or with the watch action at the end of the case.

Bind it to the live app and environment, and add it:

```sh
nightwatch watch add watch.json -app my-api -environment production
```

The preview shows the binding, the operation, the credential and the operations that the watch leaves out. Confirm it in the terminal, or pass `-yes`. A file that still names a local import label needs `-app`. The watch starts in observe-only mode: a match opens or updates a case, and nothing pages. Observations from before the watch never match it.

Send a test page with `nightwatch watch test W-1`, and wait for the receipt. Then run `nightwatch watch enable W-1`. The detector refuses to enable without an accepted test page on the current route. Only a match stored after enabling pages, once per case. A single match is enough, and the page needs no model. The enable receipt says what wakes you and what you must check yourself, with the counts of your `watch_health` section:

```text
Wakes you  A match pages the approved recipients once per case. A notice goes to them when 10 of the last 20 successful requests to GET /v1/records lack caller identity.
Check      A gap from the first successful request without caller identity sends no message. Check nightwatch coverage for it.
```

Your consent covers only the recipients that the test page reached. If you change them in the notifier config, such as the Resend `to` list, the Slack channel or the request of [your own channel](connectors.md#your-own-channel), the notifier refuses the watch's pages and sends nothing. The page waits, and the watch shows a delivery warning until you send a new test page and enable the watch again.

When you enable again and pages wait, `nightwatch watch enable` shows each kind that waits and its count: pages, case files and evidence notices (see below). For each kind it names the route a release would use and the test page that approved its recipients. It also prints the recipients that your local notifier config names for that route. Then it asks whether the waiting ones go to the new recipients too. Answer no, or pass `-keep-private`, to resume future pages only: what waits stays private, and the watch shows it. Pass `-release` to send it now. An enabling covers the waiting pages and evidence notices, and the waiting case files only when its test page went by email. Without a backlog, enabling asks nothing.

After an approval of new recipients, a case that is still open pages them once more at its next match, or, for a watch with a count, once the matches since the approval reach the count. That page counts only the matches since the approval. Later matches update the case without paging, as before.

`nightwatch watch release W-1` sends a backlog later, one kind at a time. It shows each kind with its count and route first. Pass `-pages`, `-case-files`, `-notices` or a mix, or answer its questions in a terminal. A release sends only what a current approval of its kind covers. Evidence notices go under the page approval.

The detector asks the notifier every 10 minutes whether the tested recipients are still the configured ones, so the warning shows in `nightwatch watch list` and `nightwatch coverage` before any match. When a watch needs a new test page, the detector sends one notice through the primary route. The notice holds no case data: it names the watches and the two commands that recover them. The detector sends it again only when another watch needs a new test page.

A case file holds more than a page, so the case file of a watch case goes by email only to recipients approved for it. A test page that went by email approves them when you enable the watch. When the watch pages through Slack or your own channel, or only observes, approve the email recipients on their own:

```sh
nightwatch watch test W-1 -route resend
nightwatch watch case-files W-1
```

Until then, and after the Resend recipients change, the watch's case files stay private, and the watch shows them. `nightwatch watch case-files` asks whether the waiting case files go to the tested email recipients. It never sends a waiting page: those need `nightwatch watch enable` or `nightwatch watch release -pages`. The pages and case files of the built-in alert rules need no test page, so they keep going to the configured recipients, as before.

`nightwatch watch pause W-1` stops matching, and `nightwatch watch disconnect W-1` stops the watch for good. Matches stored before the change still count in the mode the watch had. Both commands print what stopped and what data stays. A disconnect cancels the pages and case files that wait, because a disconnected watch cannot get a new approval. `nightwatch watch list` shows each watch, the other alert rules and the evaluation progress.

### Watch for refusals, errors or a number of requests

One successful request opens a case by default. Three fields of `rule` in the watch file change that. This file opens a case when callers are denied the export five times within ten minutes:

```json
{
  "version": 1,
  "name": "Refused exports",
  "mapping_version": 1,
  "scope": {"source": "my-api", "service": "my-api", "environment": "production"},
  "rule": {
    "match": "exact_operation",
    "operation": "GET /v1/items/:id/export.csv",
    "route_only": true,
    "outcome": "denied",
    "count": 5,
    "within": "10m",
    "mode": "observe_only"
  }
}
```

- `outcome` is `success` (2xx), `denied` (401 or 403), `client_error` (any other 4xx), `server_error` (5xx) or `any`. Without it, the rule counts successful requests.
- `count` is how many such requests open a case, from 1 to 1000. Without it, one is enough.
- `within` is the time in which they complete, in whole minutes from `1m` to `60m`. A count of more than 1 needs it, and a count of 1 refuses it.

Change `scope`, `operation` and `mapping_version` to yours, and add the file with `nightwatch watch add`. The preview says how often your stored requests would have reached the count.

The count includes requests of every caller that the rule matches. To count one caller, set `route_only` to `false` and add its `credential_ref`. An app often logs no caller for a request that it denied, and such a watch then misses the request. The preview warns you when most of the stored requests that count and did not succeed name no caller.

The detector counts by completion time, so neither late log lines nor a restart change which requests the case holds. The case holds every request of the span that reached the count and every later match. A request belongs to at most one case of a watch: after you resolve the case, the count starts again. It also starts again when you enable or pause the watch, or set it to observe only. An enabled watch pages when the requests since the enabling reach the count.

One app can have several watches on the same operation and caller when their outcomes differ. `any` covers every outcome, so it stands alone. The detector refuses a second watch that would match the same requests, also when its count differs.

### Ask a question about a match

A watch covers one operation in HTTP request logs. It sees no database query, no background job and no file access that the app does not log as a request. You can give it a question. When it opens a case, the AI investigator answers the question from the request logs, and the detector checks every number in the answer.

Put the question in the watch file. `name`, `investigate` and `notify` are optional, and the rest is what `nightwatch investigate -save-watch` writes:

```json
{
  "version": 1,
  "name": "Thumbnail worker reads guests",
  "investigate": "Why did the thumbnail worker read guest data?",
  "notify": "oncall",
  "mapping_version": 1,
  "scope": {"source": "my-api", "service": "my-api", "environment": "production"},
  "rule": {
    "match": "exact_operation",
    "operation": "GET /api/v1/hotels/:hotelId/guests",
    "credential_ref": "key_thumbnails",
    "route_only": false,
    "outcome": "success",
    "mode": "observe_only"
  }
}
```

- `name` is at most 60 characters. It shows in the case and in the update message.
- `investigate` is the question, on one line of at most 500 characters. **It goes to the model provider**, with bounded facts from the request logs. Put no secret and no customer data in it.
- `notify` is the notifier route that `nightwatch watch test` uses when you pass no `-route`: `resend`, `slack` or the name of a channel. It approves nothing. Only an accepted test page does.

Add the file with `nightwatch watch add`. The preview also shows how often the rule would have matched so far, the test page's route and the limits. To change the question of a watch that you already have, or to take it away:

```sh
nightwatch watch question W-1 "Is this read new for the thumbnail worker?"
nightwatch watch question W-1 -remove
```

A case that is open keeps the question that it opened with.

To test it, leave the watch in observe-only mode, send one request that matches, and open the new case. The investigation starts when the minute of the match is over (with a count, the match that reached it) and the detector's `lateness` has passed, which is 10 seconds by default. The case page then shows the question, the queries that the investigator chose, its answer with links to the evidence, and what the detector checked. For another test, resolve the case first: later matches join an open case and start no second investigation.

The page never waits for the answer. An enabled watch pages at the match, as before. After the investigation, the same recipients get one update with the detector's count, the watch's name, a fixed sentence and the case link. With a count, the update says instead that the watch reached it, such as "after the watch reached its count of 5 denied requests within 10 minutes". Only the page gives the number of requests at that time, which can be higher. The update waits while the page can still go out, and it goes out when the page has failed for good. It holds no text of the model. The update follows the approval of the case's page, so a change of recipients holds it too. An observe-only watch stores the answer in the case and sends nothing. If the detector restarts while the investigator still works, the answer can come later by up to the job deadline plus 30 seconds. The case then shows that the next attempt is due, and nothing hangs.

The investigator works from a copy of at most 2,000 requests, which the detector takes once per case:

- The periods are the minute of the first match (with a count, of the match that reached it), the hour before it, and the 61 minutes that end at the same clock time on each of the 7 days before.
- The copy holds every request for the watched operation, and every other request of the callers that matched (with a count, of every caller whose requests reached it). An operation that you did not approve shows only as "other".
- The copy takes the requests for the watched operation first: those of the minute, and then those of the other periods. Other requests of the callers fill what is left, so a busy caller does not hide whether the match is new.
- The model sees times, counts, approved operations, outcomes, statuses and regions. It sees callers and tenants as refs such as C1 and T1, and it never sees a record ID. The case page shows you the real names.
- Beside each finding, the case page and the case file show the query that it cites and the largest groups of its answer. Compare the two: the detector can check that a number is real, but not that the sentence uses it for the right thing.
- A period with a gap in the feed counts as partial. The investigator calls something new only when at least 3 earlier periods are complete, so a feed that you paired today cannot say much yet.

The answer is one of three: the match needs attention, it fits the earlier use, or the logs cannot tell. The logs show requests, not reasons, so expect facts that narrow the question down. Before you see an answer, the detector computes each query again from its own copy. If one number differs, it rejects the report and shows a rule-based one. No answer closes a case.

One watch starts at most 10 investigations in one UTC day, and all watches together at most 20. After that, cases open and page as before, and each one says which limit stopped its investigation. One run of an investigation spends at most `cost_cap_usd` of the investigator's config, which is $1.00 by default. A run that fails or is lost can start again, up to 3 runs, so the worst case with the default is $30.00 per watch and $60.00 for all watches in one day. In rules-only mode, a question starts nothing.

### Check that a watch can still see a match

A healthy feed is not enough. A watch for one credential matches only when the logs name the caller, so the detector also checks the evidence that each watch needs. It does this for every watch in observe-only or enabled mode. It keeps a window of the latest 20 successful requests to the watch's operation, in arrival order, and counts those that lack caller identity. For a watch on another outcome, the window holds the requests with that outcome, and every text below names them, such as "denied requests". The first check fills the window from the requests that the detector already holds, so a watch whose logs already lack identity shows it at once.

A watch for one credential has a gap from the first successful request without caller identity. A watch installed to catch one rare read cannot wait for ten of them, so the gap shows in `nightwatch coverage` at once, as "1 of the last 1", with the time it started. It tells you to check the application's authentication logging. A gap sends no email. It closes when none of the last 20 requests lacks caller identity, so one request without identity stays visible until 20 more requests arrive. Coverage keeps the latest gap, from when to when, until the next one opens.

When 10 of the 20 lack caller identity, the watch is degraded: it cannot reliably detect a match, and its recipients get a notice. A loss that comes and goes counts too, so 9 requests without identity in every 10 degrade the watch at the tenth of them. A degraded watch recovers only when 2 or fewer of the last 20 lack identity, so a few requests with identity do not end the episode. After the recovery, the gap lasts until the window holds no request without identity. Requests with identity from any credential count, but only requests to the watch's own operation. A route-only watch matches any caller, so it never has a gap and never degrades, and coverage shows its count only for information.

`nightwatch coverage` lists each watch with its evidence state: ok, gap, degraded, or unknown before the first successful request to the operation. It shows how many of the last 20 requests lack caller identity, with their share, the latest gap and the latest degraded episode: since when, or from when to when. It warns at the top about each watch with a gap or a degraded state. It shows the watch ID, the operation and counts, never a credential, a request ID or another log value. The same counts and times are in the `watch_evidence` list of `GET /v1/coverage`: `state`, `missing`, `window`, `missing_start` and `missing_end` for the gap, and `last_gap_start` and `last_gap_end` for the degraded episode.

An enabled watch that becomes degraded sends one notice through the route of its accepted test page, to the recipients that the test page reached. The counts follow the window:

```text
Monitoring degraded - W-1

10 of the last 20 successful requests to GET /v1/records lack caller identity. The feed is connected, but this watch cannot tell whether the watched credential made those requests. Check the application's authentication logging.
```

When 2 or fewer of the last 20 lack caller identity, one more notice says that the warning threshold has cleared, with the counts and the time of the request at which it cleared. It never says that the watch can tell who called while a request in the window lacks caller identity. Those requests stay unattributed, and the notice says how many there are. Its subject and first line are "Warning threshold cleared - W-1" then. Only when none of the last 20 lacks caller identity, and the notice leaves nothing out, do they say "Monitoring recovered - W-1". Coverage says the same at that moment: the warning threshold cleared, the gap is still open, and 2 of the last 20 lack caller identity. When the gap closes, coverage keeps it, with the count of its requests without caller identity. Later requests never count those as attributed. Each degraded episode gets one notice and one recovery notice, and a restart repeats neither. The watch's own pages do not change: a match still pages as before, also during an episode, and with the evidence service or the investigator down. An observe-only watch shows the state and sends nothing. Enabling a degraded watch sends the notice then.

While the watch's pages wait for a new test page, its notices wait too. A notice holds no case data, but it names the operation, request counts and gaps from before the new approval. So it follows the backlog choice of the pages. `nightwatch watch enable` lists the waiting evidence notices as their own kind, with their count. With `-keep-private`, none of them ever reaches the new recipients, also after a restart. With `-release`, they go out with the pages, and the current notice below comes on top. `nightwatch watch release W-1 -notices` sends them later. If the watch is still degraded at the enabling, the new recipients get one current notice. If it has recovered, they get nothing about the old episode. A disconnect cancels the waiting notices.

After `-keep-private`, the window still holds requests from before the approval for a while. So every notice under that approval counts only the requests that the detector stored after the approval, and it shows a time only when that request came after the approval. It says so: "3 of the 5 successful requests to GET /v1/records since your approval". The current notice at the enabling therefore names only the watch, the operation and the degraded state, and it tells the recipients to check the application's authentication logging. When the warning threshold later clears, the notice counts only the requests since the approval, and it says that it leaves out the earlier ones. Once the window holds only requests from after the approval, the notices show the whole window again. With `-release`, the notices show the whole window at once. A later `watch release -notices` sends the old notices, and it does not change the counts of new ones.

Setup asks nothing about this check. The `watch_health` section of `deploy/detector.json` can change the counts. These are the defaults:

```json
"watch_health": {"window": 20, "degraded_missing": 10, "recovered_missing": 2}
```

- `window` is how many of the latest successful requests the detector counts, from 2 to 1000.
- `degraded_missing` is how many of them must lack caller identity to degrade a watch, at most `window`.
- `recovered_missing` is the most that may lack it before a degraded watch recovers. It must be below `degraded_missing`.

### Upgrade to recipient-checked watches

A watch that you enabled before this version has no record of which recipients its test page reached, so after the upgrade it does not page. Before the cutover, run `nightwatch watch list` with the new CLI against the running detector. It lists the enabled watches without recorded recipients, and it counts the commands that recover them: two per watch.

The notifier must update before the detector, because a new detector cannot enable a watch through an older notifier. `nightwatch setup` installs both Sprites before it deploys the detector, so it keeps this order for you. After the cutover, each listed watch shows a delivery warning, and the detector sends one notice. Send a new test page and enable each watch again:

```sh
nightwatch watch test W-1
nightwatch watch enable W-1
```

Paging for a watch stays off from the start of the new detector until its enabling. The enable receipt shows how long that was and how many recovery actions it took: the test pages, the enabling, and the choice for a waiting backlog when one waited. Do this right after the cutover to keep the gap short. The built-in alert rules keep paging during the upgrade. A watch that pages through Slack also needs the case-file approval above before its case files go by email.

An earlier version gave each waiting page and case file of a watch case the watch's approval at the upgrade. When you had approved new recipients after the detector queued it, those recipients could get it. This version takes that approval back from every waiting page and case file that the detector queued before the watch's latest enabling, or in the same millisecond. Each one stays private until you release it with `nightwatch watch release`. A page or case file that you released already keeps its release.

An earlier version sent a waiting evidence notice to the newly approved recipients by itself, after the enabling. This version keeps every waiting evidence notice private until you release it with `nightwatch watch release -notices`. A notice that went out already stays sent. An earlier version also recorded no gap times. After the upgrade, a watch whose window already holds a request without caller identity shows its gap as "open, start not recorded" in coverage. Its next gap gets a start time.

An earlier version recorded no approval boundary, so this version cannot tell which counts the current recipients may see. It does not guess. At the upgrade, every watch gets a boundary: its notices count only the requests that arrive after the upgrade, until the window holds only those. An evidence notice that waited to go out under the watch's current approval, such as a current warning that the notifier did not take yet, is replaced. The detector queues the current notice again without the earlier counts and times. The replaced one ends with a fixed error that health does not count. A held notice keeps its counts, because only your release sends it. The notifier must update before the detector, because an older notifier refuses a notice without counts.

The notifier keeps the key of the recipient versions in `recipient-key` in its state directory. A key file with the wrong size stops the notifier at start. To recover, delete the file and start the notifier again: it writes a new key, every recipient version changes, and every enabled watch needs a new test page.

## Pair a live feed

The detector can read one Fly app's live log stream. Pairing reuses the mapping that `nightwatch investigate -save-mapping` wrote, without an edit:

```sh
nightwatch pair-feed -mapping mapping.json -export api.jsonl \
  -fly-app nw-demo -environment production -org personal \
  -mapping-at /data/mapping.json -config deploy/detector.json
```

One preview shows the app, the environment, the route templates from the export and the operations that the feed leaves out. A line on another route is counted and never stored, and `nightwatch coverage` shows the count in its EXCLUDED column. The preview shows a left-out operation with only the words and placeholders of the accepted templates. `{unknown}` stands for every other part, so the list never shows a word that you did not accept. Confirm the preview in the terminal, or pass `-yes`.

An app can log a raw path in its route template field by mistake. Examples are `/v1/acme/guests`, `/v1/:acme/guests` and `/v1/{acme}/guests` beside the accepted `/v1/:tenant/guests`. Such a route fits an accepted template but holds another segment where the template has a placeholder. The route field carried a value. The feed counts such a line as excluded and stores no part of it. The preview counts these lines on their own. When the routes come from the export, pairing never offers such a template.

To let the baseline see a new operation, add `-detect-new-routes`. The feed then stores a line on any other route template, marked as unapproved. The stored route keeps only the words and placeholders of the accepted templates. A placeholder stays only when an accepted template holds the same one, so `:tenant` can stay and `:acme` cannot. `{unknown}` stands for every other part. So `/v1/acme/rooms` and `/v1/:acme/rooms` both become `/v1/{unknown}/{unknown}` when no accepted template holds `rooms`. A word also becomes `{unknown}` where an accepted template has a placeholder after the same start, even when another accepted template holds the word. With `/v1/:tenant/guests` and `/v1/admin/status` accepted, `/v1/admin/guests/export` becomes `/v1/{unknown}/guests/{unknown}`, because a tenant can be named `admin`. You still learn that a new operation exists, and the store holds no word that you did not accept. Watches ignore such a line, and the detector refuses a watch on its route. To approve the new operation, add its template to the mapping on your computer with `nightwatch investigate`. [Its guide](investigate.md#routes-outside-the-mapping) explains how. Then pair the feed again. The option needs a mapping with a route template field: raw paths never become templates. Pairing writes the feed into `deploy/detector.json` and changes nothing else in that file. Setup keeps the entry when it renders the config.

The detector reads the mapping on its own Machine. Copy `mapping.json` to the path in `-mapping-at`, such as the `/data` volume. The detector refuses to load its config if that file differs from the one you previewed.

The stream password is a read-only token from `fly tokens create readonly personal`. Store it as the detector secret `NIGHTWATCH_FLY_LOGS_TOKEN`. The token can read every app in the organization, but the detector subscribes to the paired app only.

`nightwatch coverage` shows each feed's state, its gaps, the last page and the evidence of each watch. "Waiting for first verified request" lasts until the detector stores a completion and reads it back. The private evidence check of that request is not built yet. "Receiving requests" means a valid request in the last 10 minutes, and "Connected, activity unverified" means none since then. "Coverage impaired" means a disconnect, a stale subscription check or an open gap. "Watch missing required fields" means that lines arrive without the mapped fields. An empty case list proves nothing while a feed is impaired, or while a watch is degraded: a feed can receive requests that no watch can match.

## Compare a feed with its own history

The detector compares every paired feed with its own history. When a window closes and a short allowance for late lines has passed, the detector takes the window's live completions. It compares them with the same window one period earlier, two periods earlier and so on, seven times. It checks every number of the comparison, as `nightwatch investigate` does. A break opens a baseline case:

- a new operation is critical, on an approved route or, with `-detect-new-routes`, on an unapproved one;
- a volume surge is critical;
- a breadth change is moderate;
- a new caller or a caller change on a familiar operation is moderate;
- a surge of failed sign-ins on the feed's sign-in operation is critical. [Failed sign-ins](#failed-sign-ins) explains it.

Each break in a window opens or updates its own case, with its own members. One window can open a surge case and a new-operation case at the same time. One window opens at most 10 cases. A window with more breaks keeps its surges first, then its new operations, then its breadth changes, then its caller breaks. Coverage then shows the baseline as impaired, with the number of dropped breaks.

A volume surge is one credential on one operation that reaches the threshold. The operation as a whole surges too when the completions outside the surging credentials reach the operation's threshold. So a crawl stays visible when the logs name no credential, or when it spreads over many new credentials. Its case shows how many completions name no credential and never puts them on a known credential. When the operation does not surge as a whole, its completions that name no credential still surge against their own prior windows. So 900 unnamed reads beside a credential that makes 1,000 reads in every window open a case of their own.

The threshold is `surge_factor` times the median of the ordinary prior windows, and at least `surge_floor` completions. A prior window is ordinary when the feed observed all of it and no baseline case holds its completions. A window that a baseline case holds is an exception. The case shows its count, but it does not set the threshold, so one or two spikes never move the median. An exception never counts as ordinary, so a backfill repeated each period keeps its credential learning. That holds for a signed backfill too, after the detector explained it and closed its case. While fewer than three prior windows are ordinary, the threshold is `surge_floor` alone. A crawl above the floor therefore opens a case even then.

A later window with the same break adds its completions to the open case. A volume surge or a breadth change joins an open case of the same break when that case's latest window ended at most three windows earlier. A later one opens a case of its own.

A baseline case gets the work of its severity, as a case of the built-in rules does. A critical case holds its first page until `notifier.triage_deadline`, and the Expert investigates the window during the hold. A moderate case gets the Guard's triage, and it pages when the triage needs a person. A case with one member gets the access investigation and always pages. The detector's fixed rule drops a page only when its own check finds a response receipt and a signed job receipt for every member of the case, by request ID, before the rule's final check; the investigator's report never drops a page. The members are the feed's own lines, never audit events. So the sync's ordinary reads in the window of a backfill need signed receipts of their own, and a crawl beside them pages.

For a drop, the evidence service must know the feed's credential: list it under `credentials` in the evidence config, with its dataset scope. The evidence case names the feed as its integration. The request IDs must be unique: a line without one, or two lines with one ID, make the page go out. Three kinds of case always page. A break that names no single credential, such as a new operation, gets no investigation and pages at once, because every evidence check is scoped to one credential. A case with a window over `max_rows` pages with the reason `counted_window`, because no checked case stands behind its members. A case about one read pages whatever the access investigation finds. A case of [failed sign-ins](#failed-sign-ins) pages at once too, and it still gets an investigation.

A window that may hold a break that no checked case covers sends one notice per window and reason through the primary route: a case of the window failed its check, the window held more rows than `max_rows`, or it held more breaks than one window opens cases for. The notice holds the feed, the window and the reason, and no case data.

A breadth change catches scraping that keeps the request rate flat. It needs record refs in the feed's mapping. It is one credential on one operation, or an operation's completions that name no credential, that reads at least `breadth_floor` distinct records and at least `breadth_factor` times the median distinct records of the ordinary prior windows. The rule needs at least three ordinary prior windows, and it compares only when every successful completion in the window and in those prior windows carries record refs. Otherwise breadth is unknown, and the detector opens no breadth case. When no break of such a window opens a case, and the refs that it holds still reach `breadth_floor`, `nightwatch coverage` shows the window, the pair and how many completions carry no record refs. Logs without record refs never show it.

A breadth change never repeats another break on the same completions. A new operation has no earlier windows to compare. A credential that the prior windows do not show on the operation is a new caller or a caller change, never a breadth change. A window over `max_rows` opens no caller case, so such a credential opens no case there at all, however many records it reads. When a surge covers completions that broaden, the surge case holds the comparison of every caller that broadens, the surging credential included, and no second case opens. So a surge of the whole route never hides a caller's broader access. Each comparison names the breadth rule, and a comparison that lacks record refs says so. An approved job, such as an indexer that reads every record, still opens a breadth case. There is no allowlist. The case asks for review and does not call the reads misuse. Whether a case pages is the paging rule's decision. A breadth case is moderate, so it gets a triage, and its job expects the requests of an ordinary window, not its distinct records. The case shows each window's distinct count and never a record ref. Over `max_rows`, the detector counts distinct refs in SQL from the stored refs and copies no row.

A new operation, a new caller and a caller change open a case only when at least three prior windows are fully observed. `nightwatch coverage` counts the ordinary prior windows of the last window and lists each credential and operation whose baseline is still learning. The evaluation starts with the window in which the detector first sees the feed. After a restart it goes on from the last evaluated window, so it never skips or repeats one.

Missing data never counts as zero. A window is partly observed, and its case says so, when one of these overlaps it:

- a gap of the feed;
- the time from a subscription check that grew too old up to the time when the detector saw it fresh again: the detector keeps that time as a gap;
- the time before the pairing's first live observation that no history covers;
- a hole in a history import.

A pairing that keeps the app, the environment and the mapping and only adds routes extends the pairing before it. The routes that were approved already keep their earlier windows, live and history. Each added route counts from the new pairing on, so its earlier windows are not observed, and a new-operation case waits until it has three of its own. Any other change starts the baseline over: after `pair-feed` changes the app, the environment or the mapping, or removes a route, the baseline reads only the live completions of the new pairing and only history imported under it. The windows before it are not observed. They do not count as zero.

The detector counts the rows of a window and its seven prior windows in SQL before it copies any. Up to `max_rows`, it copies them into a temporary snapshot and checks every case. Over `max_rows`, it takes grouped counts per operation and credential in SQL instead and copies no row. It still opens the surge, new-operation and breadth cases, and the store selects their members. These cases hold the counts, and no checked case stands behind them. No caller check runs for such a window. Coverage shows the baseline as impaired, with the reason and the number of such windows. With the defaults, 20,000 rows over eight 10-minute windows is 2,500 completions per window, about 4 requests per second. A busier feed gets counted cases. Raise `max_rows`, or shorten `window`, to keep checked cases. A window whose case fails its check is impaired too, and the detector counts it. Coverage also warns when the next window starts after the current time, as after a clock jump back.

The `baseline` section of `deploy/detector.json` holds the settings. These are the defaults:

```json
"baseline": {"window": "10m", "period": "24h", "allowance": "1m", "surge_factor": 10, "surge_floor": 500,
             "breadth_factor": 5, "breadth_floor": 50, "max_rows": 20000}
```

- `window` is the length of each compared window, at least `1m`.
- `period` is how far apart the compared windows are. It must be a whole number of windows and at most `168h`. The demo uses `"window": "5m"` and `"period": "1h"`.
- `allowance` is how long the detector waits after a window closes before it compares it.
- `max_rows` bounds the rows of one evaluation, from 100 to 50000. One evaluation needs about 1.3 KB of memory per row, near 30 MB at the default.

A new feed can get its history at once from a log export of the app. The export stays on your computer. The command reads it with the feed's approved mapping and routes, from the detector config and the mapping file:

```sh
nightwatch history import api-export.jsonl -feed nw-demo \
  -config deploy/detector.json -mapping mapping.json -by jon
```

A preview shows the destination, the period of the export, the completions to send and the lines it leaves out: lines on other routes, rejected lines and lines from other apps. After you confirm, or with `-yes`, it sends only the approved fields of each completion. No raw line, path, header or unmapped field leaves your computer. The detector checks every completion against the feed's binding again. One import holds at most 100000 completions; split a larger export by date.

The detector stores only the completions before the pairing's first live observation, or before now when the pairing has none. It refuses an export that overlaps history that the pairing already holds. A stretch of more than one window without a line is a hole in the history, so a quiet night in an export counts as not observed. A completion that an earlier pairing already stored is a hole too. History counts for the baseline only. It never opens a case, never matches a watch and never verifies the feed.

One edge remains. When request IDs are not confirmed unique, a live line that completes before the cutoff but arrives after the import counts twice in its window. Only a line that the stream delays across the import can do that.

`nightwatch incidents` lists each baseline case with its break, its latest window, the period and its members. `nightwatch inspect NW-42` shows the checked case of the latest window, with the raw count of every prior window.

### Failed sign-ins

A feed can name the app's sign-in operation and the session refs that the app logs after a sign-in, in its `sign_in` section in `deploy/detector.json`:

```json
"sign_in": {"operation": "POST /auth/login", "session_prefix": "sess-"}
```

`operation` is a method, one space and a route template. Its route must be one of the feed's `allowed_routes`, or one of the mapping's when the feed lists none. Every completion of the operation is a sign-in attempt. An attempt with status 401 or 403 is a failed sign-in, and a 2xx answer is a successful sign-in.

For each window, the detector counts the attempts, the failed sign-ins and the successful sign-ins in SQL, in the window and in its seven prior windows. `max_rows` does not limit these counts. The window breaks when its failed sign-ins reach `surge_factor` times the median failed sign-ins of the ordinary prior windows, and at least `surge_floor`. A prior window is ordinary when the feed observed all of it and no sign-in failure case holds its attempts. While fewer than three prior windows are ordinary, the rule is learning and opens no case, so a burst of failed sign-ins in a feed's first minutes opens none. Refused requests on other operations, such as the requests of a revoked key, never count.

A break opens a critical case for the operation. The case names no credential, because a failed sign-in has none. Its members are every attempt of the window. A surge that goes on in the next window joins the case, as a volume surge does. The case shows the attempts, failed sign-ins and successful sign-ins of each window, the median and the threshold. Its first page goes out at once, with the counts, such as "Failed sign-ins on POST /auth/login rose to 2,844 in one minute. Usually 1. 3 sign-ins succeeded. An investigation runs." No signed job receipt can explain a failed sign-in, so the page never waits under the triage hold. The case still gets an investigation, although it names no credential. The investigation lists the sessions that started in the case window and follows up to four of them, the unusual ones first. It reads only the session records of the receipt source that the evidence config binds to the feed's app and environment. When a followed session used an operation that no earlier session of its account used, and the app returned records to it, the report names that session for review. The checked report goes out as the next page.

A report may say that the sessions show nothing unusual only when the app had delivered every session record of the window, at least as many sessions arrived as the detector counted successful sign-ins, and the investigation followed every session. Otherwise it says that the session activity is unknown and how many sessions it examined, such as "1 of 2 sessions examined". When fewer sessions arrived than sign-ins succeeded, the detector records that on the case, such as "3 sign-ins succeeded, but no corresponding session records arrived. Nightwatch cannot determine what those users accessed." A gap names the reason when the session records may be incomplete: `session_source_silent` when no heartbeat of the app reaches the window, `session_records_behind` when the app has delivered only part of it, `session_delivery_interrupted` when the app restarted without a clean stop or lost records in it, and `session_source_not_bound` when no session source answers for the case's app.

The case page leads with the counts of the window, then the findings (`#sign-in-story`), in the order a person reads them: the sessions that started in the window, the sessions that the investigator followed as a small tree, and for an operation that was new for an account, its beats: first observed for this account, the distinct records, or the rows when not every request listed its records, and the detector's check. Beside the findings stand the assessment, the detector's fixed statement (`#story-limit`) and the next step (`#story-next-step`), and the containment card follows. Between the statement and the next step, "The detector found" (`#story-detector`) lists what the detector found itself when it checked the answer: evidence rows of another session source that it did not use, a count of successful sign-ins that it could not take, fewer sessions than successful sign-ins, a session of another application, and the session coverage when it is not complete. No model writes these lines. Each code shows once: when the detector left out several rows of another source, the first line counts the others, and `sign_in.detector_unknowns` in `GET /v1/incidents/{id}` keeps every one. `data-unknowns` counts the lines, `data-coverage` holds the coverage, and each line has its code in `data-code`. The handoff of the live view and of the case page's investigation shows the same as `#handoff-detector`. A report's unknown with the same text shows there only once, as the detector's. The case page builds its facts with the same session source check as the detector's verification, so rows of another source give the gap "No usable sessions_started result for the signal window." there too. The byline (`#story-byline`) says who wrote the report: the investigator with its model, or the rule-based report and why. `data-report` on `#sign-in-story` is `model`, `deterministic`, or `none` while the report is pending; then each finding says "Pending".

`session_prefix` is the start of the session refs that the app logs as `credential_ref` on the requests after a sign-in, such as `sess-`. It is 2 to 16 lowercase letters and digits that start with a letter and end with `-`. Every sign-in issues a new session ref, so the baseline leaves out every completion whose credential ref starts with the prefix. A new session therefore never opens a new-caller or caller-change case. The detector still stores those completions. Each part of the section is optional.

With the demo, setup writes this section into the paired feed of the demo app; see [Values that setup supplies](#values-that-setup-supplies).

## Publish a public replay

A public replay is a static copy of the pages that replays a real run, on a Sprite of its own with a public URL. Before the URL goes public, `nightwatch demo check-sprite` checks that the Sprite holds no secret and that no connector, grant or network policy lets it reach anything; the guide recommends an organization of its own. `nightwatch demo serve` serves the site from memory, and `nightwatch demo verify-site` checks the public copy from outside. The [public replay guide](public-replay.md) has the site format, the steps to publish and how to shut the site down at once.

## Cost

Nightwatch aims for less than $3 a month to watch one small application. The current layout costs more, and the plan screen says by how much.

At December 2026 prices, a shared-cpu-1x Machine with 256 MB costs about $2.19 for 30 days in iad. Without the demo, the two always-on Machines cost $4.38; with it, the four cost $8.76. The two 1 GB volumes add about $0.30. Each crawl Machine lives for about a minute. A Sprite costs about $0.06 for each hour it is awake, and both Sprites sleep between cases. Setup assumes 180 awake minutes a month. Machines and volumes bill for every day, so a 31-day month costs a little more.

Model calls come on top. One Expert investigation with Claude Opus 5.5 costs about $0.30 in OpenRouter credits; with a small model such as DeepSeek V4.1 Flash, one investigation and one Guard call cost about $0.0017 together. A retry costs its call again. The investigator config caps the spend of one case, but it sets no monthly limit, so a noisy source can still add many cases. The plan screen shows these figures, and the cost of 100 and 1,000 cases, for the models you choose.

## Teardown

First note the ID of the private network connection that setup created, because the last command deletes the file:

```sh
head -n 1 deploy/generated/fly-connection.id
```

Then destroy the apps:

```sh
for app in nightwatch-demo-crawl nightwatch-demo-sync nightwatch-demo nightwatch-detector nightwatch-evidence; do
  fly apps destroy "$app" --yes
done
rm -r deploy/generated
```

Destroying an app also deletes its Machines, volumes and secrets. Then do these steps in the Sprites dashboard:

1. Revoke the `nightwatch-detector` token.
2. Delete the Fly private network connection with the ID that you noted, but only if setup created it.
3. Remove the Nightwatch labels from the connector access policies.
4. Delete the Sprites, the responder too if you turned containment on, if you no longer need them. If you keep them, remove their egress policies with `fly sprites network-policy reset -o <org> <sprite>`. That restarts each Sprite from its files, ends its sessions, and asks before it acts.

Delete the operator token file last: `${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/<prefix>.operator-token`.

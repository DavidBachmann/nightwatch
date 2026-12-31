# Connectors

Nightwatch keeps every third-party credential out of its Sprites. Each key lives in a Sprites connector, and the connector gateway adds it to outbound requests. This page lists each connector, which Sprite may use it, and how to set it up and check it. For the full installation, see [deploy.md](deploy.md).

## Summary

`nightwatch setup` names the Sprites `<prefix>-investigator` and `<prefix>-notifier`, with the prefix `nightwatch` by default. It gives them the labels `nightwatch-investigator` and `nightwatch-notifier`. With [containment](contain.md), a third Sprite, `<prefix>-responder`, gets the label `nightwatch-responder`, and the investigator and the responder both carry `nightwatch-network`.

| Connector | Sprite | Used for | Required |
| --- | --- | --- | --- |
| OpenRouter | investigator | Guard and Expert model calls | Yes, or Anthropic |
| Anthropic | investigator | The same role as OpenRouter, behind the same model interface | No |
| Fly private network | investigator, and the responder with containment | A route to the evidence service, one host and one port; with containment also the demo API's admin port | Yes |
| Resend | notifier | Pages, updates and the case-closed email | Yes, unless Slack or a channel of yours takes pages |
| Slack (Bot) | notifier | Pages and updates in one channel | No |
| Telegram bot, through `nightwatch channel add telegram` | notifier | Pages and updates in [Telegram](#telegram) | No |
| Any connector that takes a JSON POST | notifier | Pages and updates through [your own channel](#your-own-channel) | No |

Three rules hold for every connector:

1. Each provider connector admits exactly one Nightwatch Sprite. Turn off "Allow all sprites". With containment, the investigator and the responder share the Fly private network connection, because an organization can have only one.
2. The investigator never gets a delivery connector, and the notifier never gets a model or network connector. The responder gets no connector but the Fly private network. `nightwatch doctor` fails if any of this happens.
3. A Sprite reaches its connectors only through the gateway at `sprite.internal`. Its [egress policy](#egress-policy) denies every public domain, so the Sprite cannot call a provider or any other public host directly.

## Access policies

The Sprites dashboard sets a connector's access by label or by name prefix. Use the label, for example `nightwatch-notifier`. The doctor also accepts a prefix that is the exact name of the Sprite, with a warning, because any later Sprite whose name starts with the same text also gets access. Every other prefix fails the doctor.

A label policy admits exactly the Sprites that carry the label. When `nightwatch setup` finds a name prefix on one of Nightwatch's connectors, it offers to switch the policy to the label through the Sprites API. It changes the policy only after you say yes. It offers no switch when more than one Sprite matches the prefix, because the switch would cut off the other Sprite.

The Fly private network connection is the exception: setup creates it through the API with the label `nightwatch-investigator` alone, or `nightwatch-network` alone with containment, and the doctor fails any name prefix on it.

## How Nightwatch finds a connector

At startup, each Sprite runs `sprite-env connectors find <lookup name>` and reads the `match`:

| Match | Meaning | What Nightwatch does |
| --- | --- | --- |
| `connected` | This Sprite may use the connector | Calls its `gateway_base_url`, with no authorization header |
| `restricted` | The connector exists, but its access policy denies this Sprite | Refuses that feature and logs the reason and the manage link |
| `available` | Nobody has set the connector up | Refuses that feature and logs the setup link |
| `none` | The catalog has no match | Refuses that feature |

The lookup names are settings, because an organization can connect a service in more than one way: `model.connector` in the investigator config, and `resend.connector`, `slack.connector` and the `connector` of each channel in the notifier config.

## Egress policy

`nightwatch setup` gives each Sprite an egress policy through the Sprites API. The notifier gets this one:

```json
{"rules": [
  {"domain": "sprite.internal", "action": "allow"},
  {"domain": "*", "action": "deny"}
]}
```

The investigator gets the same rules plus `{"domain": "<prefix>-evidence.internal", "action": "allow"}` before the deny. The responder holds no connector, so it gets only `{"domain": "<prefix>-demo.internal", "action": "allow"}` and the deny.

Fly enforces the policy on the host, outside the Sprite. With any rule in place, a Sprite reaches only the domains that a rule allows. Nightwatch allows the connector gateway, and every connector in the table above sits behind it. No rule names a provider such as `openrouter.ai` or `api.resend.com`. Such a rule would let a taken-over Sprite call that provider with a key of its own.

The Fly private network connection is outside the egress policy: Fly governs it only by the connection's access policy and destinations. The evidence rule is a precaution in case the policy's DNS proxy answers for `.internal` names after all. A domain rule covers only DNS, HTTP and HTTPS, so it cannot open port 8080 by itself.

The first rules restart the Sprite. After each write, setup wakes the Sprite with a command and waits up to 90 seconds until the Sprites API shows it running. On hosts that cannot suspend a Sprite with a policy, the Sprite stops instead when it sleeps, and its services start again at the next wake.

Setup writes the policy only where a Sprite has no rules, or where it holds rules that setup sent before or that the API showed after such a write. `deploy/generated/setup-state.json` records those rule sets, and an `exists` plan records the current rules too. A new policy replaces the old one whole, so any other policy stops setup. The stop message shows the rules and the command that removes them, `fly sprites network-policy reset -o <org> <sprite>`. That command restarts the Sprite from its files, ends its sessions, and asks before it acts. After each write, setup reads the policy back and stops if the API holds other rules. The next run then plans a change and reports the same difference again.

Inside a Sprite, a domain that the policy does not allow does not resolve. An allowed domain that a method or path rule denies gets HTTP 403 with the header `x-sprite-egress-error: policy_denied`.

The doctor checks the policy in three ways:

| Check | Role | Passes when | Fails when |
| --- | --- | --- | --- |
| `egress policy of <sprite>` | org | The Sprites API shows exactly the role's rules above | The Sprite has no rules, other rules, or the API gives no policy |
| `no public egress` | investigator, notifier, responder | A DNS answer says that `example.com` has no address, and `GET https://1.1.1.1/` fails or gets the egress proxy's refusal | `example.com` resolves, or `https://1.1.1.1/` answers without the proxy's header |
| `gateway through egress policy` | investigator, notifier | Each of the role's own connectors answers through the gateway | The request does not get out, or the egress proxy refuses it |

The name alone proves little, because a resolver that refuses every query would pass on a Sprite with no policy. So the check also sends one HTTPS request to a public address. Fly sends only DNS, HTTP and HTTPS through the policy proxy, and the proxy matches domains, so a request to an address ends in an error or in the proxy's refusal. A lookup or request that times out, or a temporary DNS error, proves neither a refusal nor a route, so `no public egress` warns. The org check, which reads the stored policy, settles it. A gateway answer of HTTP 500 or more also warns, because the gateway or the provider failed after the request got out.

## OpenRouter

1. In the Fly.io dashboard, open your organization, then Sprites, then Connectors, and add OpenRouter. Use your own key or managed credits.
2. Set the access to the investigator Sprite.
3. In the investigator config, keep `model.connector` as `openrouter` and `model.path_prefix` as `/v1`. The first-class connector maps to `https://openrouter.ai/api`, so the model list answers at `<gateway>/v1/models`.

If you connect OpenRouter as a Custom API connector with the base URL `https://openrouter.ai/api/v1`, set `model.path_prefix` to `""` and `model.connector` to the connector's name.

Nightwatch sends every request with `provider: {"allow_fallbacks": false, "data_collection": "deny", "require_parameters": true}`. OpenRouter then skips providers that keep your data and may train on it, and it never uses a fallback that you did not approve. This is not zero retention: a provider may still keep prompts for a time. To allow only providers with zero data retention, turn that on in your [OpenRouter privacy settings](https://openrouter.ai/settings/privacy). First check that your model has such a provider. A credit limit on the key is a hard spending cap.

`nightwatch setup` reads the model prices from OpenRouter's public model list. It refuses a model that the list does not have, or that cannot call tools.

## Anthropic (alternative)

Add the Anthropic connector with a key from the Anthropic Console, set its access to the investigator Sprite, and set `model.provider` and `model.connector` to `anthropic`.

## Fly private network

This connector gives the investigator a route to one host and one port: `<prefix>-evidence.internal`, port 8080. It carries no credential. `nightwatch setup` creates it, and it stops instead of changing anything when the situation is unclear:

- An organization has one such connection, and a new one replaces the old token, policy and destinations. So setup refuses when any connection with a Fly provider exists that it did not create itself. It mints its Fly token before its last look at the list, so nothing slow sits between that check and the create.
- It records the ID and the destination host of the connection it creates in `deploy/generated/fly-connection.id`. On a later run, it accepts only that connection, with exactly the investigator label and the same host.
- It always sets the destination host and port. Without them, the connection would open the whole private network.

The Fly token that creates the connection can expire later; the connection stays up.

With containment, the investigator and the responder share this one connection, because Fly allows no second one. Its policy then names the label `nightwatch-network` alone, and its destinations are the evidence host on port 8080 and `<prefix>-demo.internal` on port 8081. The file holds the admin host on its third line. [The deploy guide](deploy.md#the-fly-private-network-connection) gives the order in which setup changes an existing connection. The network path no longer separates the two Sprites from the two ports; the signatures do. The admin port acts only on an action that the detector signed, and the evidence service answers only a signed case grant.

## Responder

The responder runs only with containment. It holds no model key, no write credential and no connector but the Fly private network. Its config holds the detector's public wake key and the admin URL of each application, such as `http://nightwatch-demo.internal:8081`.

The detector wakes it through its Sprite URL with the Sprites token, and signs the request for the audience `responder`. The request carries the approved action, which the detector signed with the same key under its own version line, so a wake signature never passes as an action. The responder checks both signatures, finds the application's admin URL in its own config, and forwards the action unchanged. It runs one action per wake:

1. It records the approval ID in a journal on the Sprite's disk before the first request.
2. It posts the action to the admin route of its kind: `/v1/actions/revoke` for `revoke_credential`, `/v1/actions/invalidate`, the route that ends a session, for `invalidate_session`, and `/v1/actions/reset`, the route that ends every session of an account and requires a password reset, for `reset_account`. It refuses any other kind, and it never sends an action to the route of another kind.
3. When the answer is a timeout, a broken connection or HTTP 500 and above, it posts the same action to the state route, which never uses the approval. When the state shows the approval applied, the result is accepted. Only when it shows the approval unused does the responder send the action once more. When the state read fails, the result is unknown, and nothing more goes out. An answer in the words of another kind, such as `revoked` for a session or `invalidated` for an account, never counts as applied.
4. It records the result and answers the detector with the application's status.

A wake for an approval that the journal holds as done gets the stored result. A wake for one that a lost run started reads the state first. The admin port refuses a second use of an approval ID, so even a repeated request cannot act twice.

## Resend

1. Create a Resend API key with sending access only, then add the Resend connector with it.
2. Set the access to the notifier Sprite.
3. In the notifier config, set `resend.from` and `resend.to`. The notifier sends only from that address and only to that list. It ignores any address in a request.

To try Nightwatch with no domain of your own, use Resend's test sender `onboarding@resend.dev`. It delivers only to the address of your own Resend account.

Use a key that cannot send as anyone who matters. If your Resend account holds a domain that belongs to someone else, create a separate Resend team with no domain for Nightwatch. A compromised notifier Sprite can then only email you.

## Slack (Bot), optional

1. Add the Slack (Bot) connector, pick the workspace and approve the bot permissions.
2. Set the access to the notifier Sprite.
3. Invite the bot to your alerts channel, add a `slack` section with the channel ID to the notifier config, and set `primary` to `slack`.

The notifier posts with `chat.postMessage` to that one channel.

## Telegram

You need the Telegram app, and a Sprites organization token from the Sprites dashboard.

1. In Telegram, open [@BotFather](https://t.me/BotFather) and send `/newbot`. Choose a name, and copy the token that BotFather answers with.
2. In your Nightwatch checkout, run this command and paste the token:

   ```sh
   nightwatch channel add telegram
   ```

3. Open the link that the command shows, and press **Start**.

The command finds your chat, puts the token into a Sprites connector and offers to run setup, which installs the channel on the notifier. It also asks whether every alert goes to Telegram. With no, send the alerts of one watch there:

```sh
nightwatch watch test W-1 -route telegram
nightwatch watch enable W-1
```

For a group, use `nightwatch channel add telegram -group`. The link then asks which group gets the bot.

The link holds a random code, so a stranger who finds the bot cannot connect a chat of their own. The token goes only to Telegram and to the connector `nightwatch-telegram`, which admits only the notifier Sprite and only the call that sends a message. No file holds it. To change the bot or the chat, run the command again.

## Your own channel

A channel sends Nightwatch's messages to any service that takes a JSON POST, such as a push service, a chat or a webhook. You describe the request in the notifier config, and a Sprites connector adds the credential. Telegram is the only service that we have tested with it, so send a test page before you rely on another one.

This example follows the documented [ntfy](https://docs.ntfy.sh/publish/#publish-as-json) API:

1. In the Sprites dashboard, add a Custom API connector with the name `ntfy`, the base URL `https://ntfy.sh` and an ntfy access token. By default, it sends `Authorization: Bearer <token>`. For another service, you can choose another header, or a place in the URL path.
2. Set the access to the notifier Sprite.
3. Copy `deploy/notifier.example.json` to `deploy/notifier.json`. Replace its `primary` line and add the channel:

```json
"primary": "push",
"channels": {
  "push": {
    "type": "http",
    "connector": "ntfy",
    "path": "/",
    "body": {"topic": "my-alerts", "title": "{title}", "message": "{text}\n{link}", "priority": 4},
    "receipt": "/id"
  }
}
```

4. Check the file. This needs no network, and an error names the setting:

```sh
nightwatch notifier -check -config deploy/notifier.json
```

5. Run `nightwatch setup` again. It puts the new config on the notifier Sprite.
6. Send a test page: `nightwatch test-page` for the primary route, or `nightwatch watch test W-1 -route push` for one watch. The second one lets you enable the watch on this channel.

ntfy takes a JSON message only at its root URL, so the path is `/` and the topic is in the body. Use a topic that only your account can read. On an open topic, everyone who knows the name can read your pages.

The name `push` is the route. It holds 1 to 32 lower-case letters, digits and dashes, and `slack` and `resend` are taken. When `primary` names a channel, that channel gets the pages of the built-in alert rules and the notices. Case files go only by email. Without a `resend` section, setup turns the export off and nobody gets case files.

### Settings

**A secret belongs in the connector, never in `path` or `body`.** The notifier config is a plain file, and setup makes it readable for everyone on your computer. For a service whose webhook URL is itself the secret, choose an API that takes a token instead.

| Setting | Meaning |
| --- | --- |
| `type` | `http`. Required. |
| `connector` | The connector's lookup name. Two channels may share one connector. |
| `path` | The path behind the connector's base URL, without a query. It may be `/`. |
| `body` | A JSON object of at most 8 KiB and 8 levels. At least one string must hold `{text}` or `{title}`. |
| `text_limit` | The most characters that `{text}` may have, 1000 by default and 4000 at most. A longer text ends in an ellipsis. |
| `receipt` | Optional. A JSON pointer to the message's ID in the answer, a string or a whole number. |
| `ok` | Optional. A JSON pointer to a value that is `true` when the service took the message. Set it for a service that answers HTTP 200 to a refused request. |
| `idempotency_header` | Optional. The header in which the service expects an idempotency key, such as `Idempotency-Key`. Its name must contain `idempotency`, `request-id` or `dedup`. |

The title of a page holds the main sentence of its text, so use `{title}` only where the service shows a title of its own. A string in the body may hold these placeholders. The notifier fills only values, never the names of fields. It refuses a config with any other name in braces, such as `{case-id}`:

| Placeholder | Value |
| --- | --- |
| `{title}` | The subject of the email that the same message would be |
| `{text}` | The text of that email. For a page, it leaves out the link. |
| `{severity}` | `Critical` or `Moderate` |
| `{case_id}` | The case ID, such as `NW-42` |
| `{link}` | The private case link, or nothing while it [opens only on one computer](#where-the-link-opens). |

A test page and a notice belong to no case, so `{severity}`, `{case_id}` and `{link}` are empty there. The notifier drops a line of your text when every placeholder on it is empty. So `Case: {link}` on its own line shows in a page and leaves a test page. A field that holds nothing but `{link}` becomes an empty string on a test page, and some services may refuse that. Put the link on a line of the text instead.

Numbers, lists, `true`, `false` and `null` in the body go out unchanged. The notifier also fills the strings inside lists and nested objects.

### Where the link opens

The case page opens only on a computer that runs `fly proxy 18081:8081 -a nightwatch-detector`, at `http://localhost:18081/cases`, with the [operator sign-in](operate.md#open-the-case-page). Such a link is no use on a phone, so Slack and your channels get the message without it, and `{link}` is empty. An email keeps the link and says where it opens.

Page text can hold a name from your application. The notifier puts an invisible zero-width space after each `@` and `<` in `{title}` and `{text}`, so `@everyone` in a name notifies nobody. To mention people on purpose, write the mention in the body yourself.

### What counts as delivered

| Answer | Result |
| --- | --- |
| HTTP 2xx | Accepted. The receipt is the value at `receipt`, or `http-<status>` without that setting. |
| HTTP 2xx with `false` at `ok` | Failed. The detector tries again. |
| HTTP 2xx, but `ok` or `receipt` finds nothing usable, or the answer breaks off | Unconfirmed: it counts as failed and never goes out again, because the message may have arrived. A test page shows this mistake in the config at once. |
| Any other status, or a timeout or a lost connection before the status | Failed. The detector tries again, with a growing delay. |

Two error codes name an unconfirmed message. `bad_provider_response` means that the value at `ok` was missing or was neither `true` nor `false`. `bad_provider_receipt` means that the value at `receipt` was missing or was not a usable ID. Look at the message in the service, correct the pointer, and send a new test page.

**A timeout can repeat a message.** The service may have taken the first request, and the notifier cannot know. With `idempotency_header`, a service that supports such keys drops the second one.

A watch's consent covers the whole request: the type, the connector, the path, the body, `receipt`, `ok` and `idempotency_header`. After a change to any of them, the watch's pages wait until you send a new test page and enable the watch again. `text_limit` does not count.

## The detector token

The detector runs on a Fly Machine, so it cannot use connectors. It reaches the Sprites through their service URLs with a scoped Sprites token that `nightwatch setup` creates. The token allows only the `proxy` action, only on the Nightwatch Sprites, and only on port 8080. It can send an HTTP request that wakes a Sprite, but it cannot run a command on one. Every request also carries the detector's signature, and each Sprite holds only the public key.

## Check it

```sh
scripts/doctor.sh
```

The script runs `nightwatch doctor` for each role:

1. The organization check reads every connector's access policy and each Sprite's egress policy.
2. The script waits 45 seconds, so the Sprites fall asleep.
3. The detector check confirms that its token can wake a sleeping Sprite but cannot run a command on one.
4. Inside each Sprite, the doctor checks that the Sprite reaches only its own connectors, that a public name and a public address are out of reach, and that its connectors still answer through the gateway. With containment, it also checks that the investigator still reaches the evidence service and gets no action from the admin port, that the responder reaches the admin port and gets nothing from the evidence service, and that the notifier reaches neither.

`nightwatch setup` runs the same checks at the end.

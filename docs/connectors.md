# Connectors

Use this page to connect Nightwatch to a model, to your mail or chat service, and to its own evidence service. It says which Sprite may use each connector, how to set it up and how to check it. For the full installation, see [deploy.md](deploy.md).

A **connector** is a connection that Fly keeps outside the Sprite that uses it. For a provider, it holds the API key. The Sprite sends its request to the connector gateway, and the gateway adds the key. So no Sprite ever holds a provider key.

## Summary

`nightwatch setup` names the Sprites `<prefix>-investigator` and `<prefix>-notifier`, with the prefix `nightwatch` by default. It gives them the labels `nightwatch-investigator` and `nightwatch-notifier`. With [containment](contain.md), a third Sprite, `<prefix>-responder`, gets the label `nightwatch-responder`, and the investigator and the responder both carry `nightwatch-network`.

| Connector | Sprite | Used for | Required |
| --- | --- | --- | --- |
| OpenRouter | investigator | Model calls | Yes, or Anthropic |
| Anthropic | investigator | The same role as OpenRouter, behind the same model interface | No |
| Fly private network | investigator, and the responder with containment | A route to the evidence service. With containment, also to the demo API's admin port. | Yes |
| Resend | notifier | Pages, updates and case files by email | Yes, unless Slack or a channel of yours takes pages |
| Slack (Bot) | notifier | Pages and updates in one channel | No |
| Telegram bot, through `nightwatch channel add telegram` | notifier | Pages and updates in [Telegram](#telegram) | No |
| Box, or the storage that you describe | notifier | A PDF of each case in your [archive](archive.md) | No |
| Any connector that takes a JSON POST | notifier | Pages and updates through [your own channel](#your-own-channel) | No |

Three rules hold for every connector:

1. Each provider connector admits exactly one Nightwatch Sprite. Turn off "Allow all sprites". With containment, the investigator and the responder share the Fly private network connection, because an organization can have only one.
2. The investigator never gets a delivery connector, and the notifier never gets a model or network connector. The responder gets no connector but the Fly private network. `nightwatch doctor` fails if any of this happens.
3. A Sprite reaches its connectors only through the gateway at `sprite.internal`. Its [egress policy](#egress-policy) denies every public domain, so the Sprite cannot call a provider or any other public host directly.

## Access policies

The Sprites dashboard sets a connector's access by label or by name prefix. Use the label, for example `nightwatch-notifier`. The doctor also accepts a prefix that is the exact name of the Sprite, with a warning, because any later Sprite whose name starts with the same text also gets access. Every other prefix fails the doctor.

A label policy admits exactly the Sprites that carry the label. When `nightwatch setup` finds a name prefix on one of Nightwatch's connectors, it offers to switch the policy to the label through the Sprites API. It changes the policy only after you say yes. It offers no switch when more than one Sprite matches the prefix, because the switch would cut off the other Sprite.

The Fly private network connection is the exception. Setup creates it with the label `nightwatch-investigator` alone, or `nightwatch-network` alone with containment. The doctor fails any name prefix on it.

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

The investigator gets the same rules plus `{"domain": "<prefix>-evidence.flycast", "action": "allow"}` before the deny. The responder holds no connector, so it gets only `{"domain": "<prefix>-demo.internal", "action": "allow"}` and the deny.

Fly enforces the policy outside the Sprite. The Sprite reaches only the domains that a rule allows, and every provider sits behind the gateway. Do not add a rule for a provider such as `openrouter.ai` or `api.resend.com`. A taken-over Sprite could then call that provider with a key of its own.

The Fly private network connection is outside the egress policy. Only the connection's own access policy and destinations limit it.

**Setup never replaces rules that it did not write.** It stops, shows the rules and prints the command that removes them. That command, `fly sprites network-policy reset -o <org> <sprite>`, restarts the Sprite from its files and ends its sessions. It asks before it acts. Run it only when nothing else needs the rules, then run setup again. The [reference](reference.md#egress-policies-of-the-sprites) says what the doctor checks and how a refused request looks.

## OpenRouter

1. In the Fly.io dashboard, open your organization, then Sprites, then Connectors, and add OpenRouter. Use your own key or managed credits.
2. Set the access to the investigator Sprite.
3. In the investigator config, keep `model.connector` as `openrouter` and `model.path_prefix` as `/v1`. The OpenRouter connector leads to `https://openrouter.ai/api`, so the model list answers at `<gateway>/v1/models`.

If you connect OpenRouter as a Custom API connector with the base URL `https://openrouter.ai/api/v1`, set `model.path_prefix` to `""` and `model.connector` to the connector's name.

Nightwatch sends every request with `provider: {"allow_fallbacks": false, "data_collection": "deny", "require_parameters": true}`. OpenRouter then skips providers that keep your data and may train on it, and it never falls back to another provider. This is not zero retention: a provider may still keep prompts for a time. To allow only providers with zero data retention, turn that on in your [OpenRouter privacy settings](https://openrouter.ai/settings/privacy). First check that your model has such a provider.

Set a credit limit on the key. It is the only hard spending cap.

`nightwatch setup` reads the model prices from OpenRouter's public model list. It refuses a model that the list does not have, or that cannot call tools.

## Anthropic (alternative)

Add the Anthropic connector with a key from the Anthropic Console, set its access to the investigator Sprite, and change these settings in the `model` section of `deploy/investigator.json`:

- `provider` and `connector`: `anthropic`
- `path_prefix`: `""`
- `expert_model`, `guard_model` and the names under `prices`: Anthropic's own model IDs, without `anthropic/` in front

We have not tested this connector live. OpenRouter also offers Claude models.

## Fly private network

This connector gives the investigator a route to one host and one port: `<prefix>-evidence.flycast`, port 8080. A request to this Flycast address starts the evidence Machine when it sleeps. The connection carries no credential. You do not add it yourself: `nightwatch setup` creates it, and always sets the host and the port. Without them, the connection would open the whole private network.

An organization can have only one such connection, and a new one replaces the old one. So setup stops when it finds one that it did not create. [The deploy guide](deploy.md#the-fly-private-network-connection) says when it stops and how it recognizes its own. The Fly token that creates the connection can expire later. The connection stays up.

With containment, the responder shares this connection. It then also leads to `<prefix>-demo.internal`, port 8081. The network no longer separates the two Sprites from the two ports, but [signatures do](threat-model.md#one-network-path-for-two-sprites).

## Responder

The responder runs only with [containment](contain.md). It holds no model key, no write credential and no connector but the Fly private network, so you have nothing to connect. Setup writes its config. That holds the Detector's public key and the admin URL of each app, such as `http://nightwatch-demo.internal:8081`.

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

The notifier posts with `chat.postMessage` to that one channel. Fly's connector gives the bot the name "Sprites Bot".

To keep another primary route, such as email, and also show the alerts in Slack, see [a copy for your team](#a-copy-for-your-team).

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

A channel is a message template plus a Sprites connector. The template in the notifier config describes a JSON POST, and the connector adds the credential. So a channel works with any service that takes a JSON POST, such as a push service, a chat or a webhook. Telegram is the only service that we have tested as a channel, so send a test page before you rely on another one.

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

### A copy for your team

An alert goes to one route, the primary one. To show the alerts of the built-in rules in a second place as well, such as the team's Slack channel, add `"copy_to": "slack"` to `deploy/notifier.json` and run setup.

The name is `slack`, `resend` or one of your channels, and it must be configured. The primary route gets each alert first. Then one copy goes out, and nothing repeats a copy that fails, so the copy can never delay or stop the alert. In Slack, the findings answer the first message in its thread and also show in the channel.

Alerts of your watches have no copy, because you approved who gets them. Notices, test pages and case files have none either.

### Questions in the Slack thread

When one key makes far more requests than usual, people can ask about the case in its Slack thread, for example "@Sprites Bot has this key read from that region before?" The investigator looks at the logs, and the answer comes back in the thread. To turn it on, add `"questions": true` to `deploy/notifier.json` and run setup. Slack must be the `primary` route or `copy_to`.

- **Who can ask:** everyone in the channel. Its members are the only access control.
- **What to write:** a new reply in the thread that mentions the bot, with at most 300 characters. The bot ignores an edited message and a message with a file.
- **Where the text goes:** to the model provider. Never paste a secret or customer data into a question. Nightwatch does not send the name of the person who asks.
- **What an answer does:** nothing but inform. It never changes the case, sends an alert or offers an action. To act, open the case.
- **Which cases:** a surge by one key. For another kind of case, the bot says that it cannot help.
- **What your logs need:** a question about a place needs `caller_region` in the [mapping](investigate.md), and one about the usual requests is easier to answer with `rows`. Without them, the bot says that it cannot tell.
- **Where it stays:** the case page and the case file show each question and its answer. The case file also goes to your [archive](archive.md) and into the email of a resolved case.
- **Limits:** 5 questions for each case and 20 a day, one at a time for each case. The bot listens for 30 minutes after the last alert or answer.

The channel must be public, and the bot must be a member. Fly's connector gives the bot the scope `channels:history`, which does not cover private channels. `nightwatch doctor` on the notifier checks that the bot can read the channel.

With questions on and Slack as the primary route, the later alerts of a case answer its first message and also show in the channel.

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
| HTTP 2xx with `false` at `ok` | Failed. The Detector tries again. |
| HTTP 2xx, but `ok` or `receipt` finds nothing usable, or the answer breaks off | Unconfirmed: it counts as failed and never goes out again, because the message may have arrived. A test page shows this mistake in the config at once. |
| Any other status, or a timeout or a lost connection before the status | Failed. The Detector tries again, with a growing delay. |

Two error codes name an unconfirmed message. `bad_provider_response` means that the value at `ok` was missing or was neither `true` nor `false`. `bad_provider_receipt` means that the value at `receipt` was missing or was not a usable ID. Look at the message in the service, correct the pointer, and send a new test page.

**A timeout can repeat a message.** The service may have taken the first request, and the notifier cannot know. With `idempotency_header`, a service that supports such keys drops the second one.

A watch's consent covers the whole request: the type, the connector, the path, the body, `receipt`, `ok` and `idempotency_header`. After a change to any of them, the watch's pages wait until you send a new test page and enable the watch again. `text_limit` does not count.

## The Detector's token

The Detector runs on a Fly Machine, so it cannot use connectors. It reaches the Sprites through their URLs with a Sprites token that `nightwatch setup` creates. By default, the token allows only the `proxy` action, on the Nightwatch Sprites and on port 8080. That lets it send an HTTP request, which wakes the Sprite. It cannot run a command on one.

If the doctor says that the token may not wake a sleeping Sprite, [allow the `start` action too](deploy.md#check-that-it-works). Every request also carries the Detector's signature, and each Sprite holds only the public key.

## Check it

```sh
scripts/doctor.sh
```

The script runs `nightwatch doctor` for each role:

1. The organization check reads every connector's access policy and each Sprite's egress policy.
2. The script waits 45 seconds, so the Sprites fall asleep.
3. The Detector check confirms that its token can wake a sleeping Sprite but cannot run a command on one.
4. Inside each Sprite, the doctor checks that:
   - the Sprite reaches only its own connectors, and they answer through the gateway
   - a public name and a public address are out of reach
   - the investigator reaches the evidence service, and the notifier does not
5. With containment, it also checks that:
   - the admin port refuses an unsigned action from the investigator and the responder
   - the evidence service refuses the responder
   - the notifier does not reach the admin port

`nightwatch setup` runs the same checks at the end.

# Connectors

Nightwatch keeps every third-party credential out of its Sprites. Each key lives in a Sprites connector, and the connector gateway adds it to outbound requests. This page lists each connector, which Sprite may use it, and how to set it up and check it. For the full installation, see [deploy.md](deploy.md).

## Summary

`nightwatch setup` names the Sprites `<prefix>-investigator` and `<prefix>-notifier`, with the prefix `nightwatch` by default. It gives them the labels `nightwatch-investigator` and `nightwatch-notifier`.

| Connector | Sprite | Used for | Required |
| --- | --- | --- | --- |
| OpenRouter | investigator | Guard and Expert model calls | Yes, or Anthropic |
| Anthropic | investigator | The same role as OpenRouter, behind the same model interface | No |
| Fly private network | investigator | A route to the evidence service, one host and one port | Yes |
| Resend | notifier | Pages, updates and the case-closed email | Yes, unless Slack takes pages |
| Slack (Bot) | notifier | Pages and updates in one channel | No |

Two rules hold for every connector:

1. Each connector admits exactly one Nightwatch Sprite. Turn off "Allow all sprites".
2. The investigator never gets a delivery connector, and the notifier never gets a model or network connector. `nightwatch doctor` fails if either happens.

## Access policies

The Sprites dashboard sets a connector's access as a name prefix. Give the exact name of the Sprite, for example `nightwatch-notifier`. The doctor accepts that with a warning, because any later Sprite whose name starts with the same text also gets access. Every other prefix fails the doctor.

A label policy admits exactly the Sprites that carry the label. When `nightwatch setup` finds a name prefix on one of Nightwatch's connectors, it offers to switch the policy to the label through the Sprites API. It changes the policy only after you say yes. It offers no switch when more than one Sprite matches the prefix, because the switch would cut off the other Sprite.

The Fly private network connection is the exception: setup creates it through the API with the label `nightwatch-investigator` alone, and the doctor fails any name prefix on it.

## How Nightwatch finds a connector

At startup, each Sprite runs `sprite-env connectors find <lookup name>` and reads the `match`:

| Match | Meaning | What Nightwatch does |
| --- | --- | --- |
| `connected` | This Sprite may use the connector | Calls its `gateway_base_url`, with no authorization header |
| `restricted` | The connector exists, but its access policy denies this Sprite | Refuses that feature and logs the reason and the manage link |
| `available` | Nobody has set the connector up | Refuses that feature and logs the setup link |
| `none` | The catalog has no match | Refuses that feature |

The lookup names are settings, because an organization can connect a service in more than one way: `model.connector` in the investigator config, and `resend.connector` and `slack.connector` in the notifier config.

## OpenRouter

1. In the Fly.io dashboard, open your organization, then Sprites, then Connectors, and add OpenRouter. Use your own key or managed credits.
2. Set the access to the investigator Sprite.
3. In the investigator config, keep `model.connector` as `openrouter` and `model.path_prefix` as `/v1`. The first-class connector maps to `https://openrouter.ai/api`, so the model list answers at `<gateway>/v1/models`.

If you connect OpenRouter as a Custom API connector with the base URL `https://openrouter.ai/api/v1`, set `model.path_prefix` to `""` and `model.connector` to the connector's name.

Nightwatch sends every request with `provider: {"allow_fallbacks": false, "data_collection": "deny", "require_parameters": true}`. Prompts go only to providers that neither store nor train on them, and never to a fallback you did not approve. A credit limit on the key is a hard spending cap.

`nightwatch setup` reads the model prices from OpenRouter's public model list. It refuses a model that the list does not have, or that cannot call tools.

## Anthropic (alternative)

Add the Anthropic connector with a key from the Anthropic Console, set its access to the investigator Sprite, and set `model.provider` and `model.connector` to `anthropic`.

## Fly private network

This connector gives the investigator a route to one host and one port: `<prefix>-evidence.internal`, port 8080. It carries no credential. `nightwatch setup` creates it, and it stops instead of changing anything when the situation is unclear:

- An organization has one such connection, and a new one replaces the old token, policy and destinations. So setup refuses when any connection with a Fly provider exists that it did not create itself. It mints its Fly token before its last look at the list, so nothing slow sits between that check and the create.
- It records the ID and the destination host of the connection it creates in `deploy/generated/fly-connection.id`. On a later run, it accepts only that connection, with exactly the investigator label and the same host.
- It always sets the destination host and port. Without them, the connection would open the whole private network.

The Fly token that creates the connection can expire later; the connection stays up.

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

## The Watchman token

Watchman runs on a Fly Machine, so it cannot use connectors. It reaches the Sprites through their service URLs with a scoped Sprites token that `nightwatch setup` creates. The token allows only the `proxy` action, only on the two Nightwatch Sprites, and only on port 8080. It can send an HTTP request that wakes a Sprite, but it cannot run a command on one. Every request also carries Watchman's signature, and each Sprite holds only the public key.

## Check it

```sh
scripts/doctor.sh
```

The script runs `nightwatch doctor` for each role:

1. The organization check reads every connector's access policy.
2. The script waits 45 seconds, so both Sprites fall asleep.
3. The Watchman check confirms that its token can wake a sleeping Sprite but cannot run a command on one.
4. Inside each Sprite, the doctor checks that the Sprite reaches only its own connectors.

`nightwatch setup` runs the same checks at the end.

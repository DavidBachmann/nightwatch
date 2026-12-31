# Roadmap

This page lists what Nightwatch does today, what comes next and what we will never do.

The goal is a security agent that you can trust with the night. It wakes you when the evidence cannot explain what happened, and it tells you when it can no longer see. A quiet night should mean that nothing needed you, and that Nightwatch would have noticed.

## Works today

| You can | More |
| --- | --- |
| Search a log export for unusual access, offline and without an account | [Investigate a log export](docs/investigate.md) |
| Connect one Fly app's logs, and see every gap in them | [Pair a live feed](docs/deploy.md#pair-a-live-feed) |
| Write your own rule in one file, with a question for the AI | [Write your own scenario](docs/scenarios.md) |
| Hear about new callers, new operations, surges, wide reads and failed sign-ins without a rule | [What is usual](docs/usual.md) |
| Let an AI investigator work a case, and have code check its evidence | [How Nightwatch works](docs/design.md) |
| Get pages by email, Telegram, Slack or a channel that you describe | [Connectors](docs/connectors.md) |
| Hear when a watch goes blind | [Watch health](docs/operate.md#check-that-a-watch-can-still-see-a-match) |
| Let a signed job receipt explain approved work, so that it doesn't wake you | [Signed job receipts](docs/receipts.md) |
| End a session, reset an account or revoke a key after your approval, in the demo app | [Contain a case](docs/contain.md) |
| Install everything with one command, and test each boundary with another | [Deploy](docs/deploy.md) |
| Run the whole system on a laptop, and publish a replay of a case | [Simulate](docs/simulate.md) and [public replay](docs/public-replay.md) |

We have tested email and Telegram with real messages. Slack has not run in a real workspace yet.

## Next: less code, more freedom

1. **Every rule is a watch.** The built-in rules become watch files that ship with Nightwatch, so you can read, change and copy them. A watch first learns to say "ten times more than usual". Failed sign-ins move over first, as the proof.
2. **Logs are the only way in.** Today an app can also send events to the Detector. That path goes, so there is one way to connect an app.
3. **Watches with more reach.** One watch for a group of routes, a count for each caller on its own, and hours of the day.
4. **Ready-made channels.** Fly's list of Sprites connectors keeps growing. Turn most of its communication services into channels that one command adds, as with Telegram: Discord, SMS and WhatsApp first.
5. **Actions in a watch.** A watch names the action that its case may offer, such as revoking the key. A person still approves each one.
6. **One case for one burst.** Today two rules can open two cases for the same requests. You should get one case and one page.

## Next: easier to live with

- **A case link that opens on a phone.** The case page is private and opens only through a proxy on your computer. Give the reader a private way in, for example WireGuard, without a public address.
- **Under $3 a month.** Run the Detector and the evidence service on one small Machine. Measure memory, lag and the real bills over a quiet month and a busy one.
- **A monthly budget for the AI.** When it runs out, Nightwatch keeps watching and paging, and says which investigations it skipped. A spending limit never turns a critical case into an all-clear.
- **Nightwatch without AI.** Watches and pages work alone, for a team that wants no model provider.
- **Five steps to a tested watch.** Install, connect Fly.io, pair the app, save a watch and test it, without copying files or tokens by hand.
- **Releases.** Signed binaries and a published container image, so that setup needs no source checkout.
- **A day to try it.** Watch your app for 24 hours without paid calls or messages. Then stop and clean up, unless you continue.
- **A morning digest.** A list of what Nightwatch explained overnight, and what each explanation rests on.

## Later: a better investigator

- **Find the odd read in a busy minute.** Pick the one unexpected request out of many ordinary ones, without an ID that a person copies.
- **Follow one request through your app.** A job reference connects a request to the worker jobs and outbound calls that it caused. The investigator can then ask what else that job touched.
- **Know about releases.** An opt-in, read-only view of your repositories and releases, to check whether a deployment explains a case.
- **Follow an account after a reset.** A later sign-in updates the case, so you see each new attempt.
- **Harder tests.** Cases that somebody else writes, run with real models. When a fixed rule does as well as the model, we say so.
- **Learn from your feedback.** Nothing changes until a person approves it.

## Later: more to watch

- **Sensitive data in logs.** Find likely personal data and exposed keys in fields that you did not map. Only categories and counts leave the check.
- **Abuse of paid features.** Connect requests to text messages, email and AI usage, and compare them with real sign-ups.
- **Runaway automation.** Find retries that multiply paid work.
- **Stolen provider keys.** Compare your outbound logs with the usage that a provider reports.
- **More health checks.** Warn when request IDs stop being unique, or when a scheduler stops signing receipts. Watch Nightwatch's own jobs too.
- **More sources.** Log stores other than Fly's log stream.
- **Containment for your own app.** Setup connects actions to apps other than the demo.

## Later: a bigger team

- **Shared extensions.** Share watches, log mappings and investigation recipes with others. The core stays small and checks every extension's facts in the same way.
- **A fixer that proposes.** A separate Sprite drafts a fix and opens a pull request in a repository that you choose. The investigator never gets write access, and nothing merges without you.
- **Teams.** Escalation, roles and single sign-on.

## Not planned

- **Changes without a person.** Nightwatch recommends and proposes. A person approves before anything changes.
- **A hosted service.** You run every part in your own organization. We hold none of your data, and you need no Nightwatch account.

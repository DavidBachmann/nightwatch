# Roadmap

Nightwatch works today: it watches one Fly app's logs, pages you and investigates. [The README](README.md) shows what it does. This page is where it goes next, in order.

## Next

1. **Every rule is a watch.** The built-in rules become watch files that you can read, change and copy.
2. **Watches that reach further.** One watch for a group of routes, a count for each caller, and hours of the day.
3. **One case for one burst.** Two rules that see the same requests open one case and send one page.
4. **Ask about any case.** Questions in Slack work for surges today. Watches and sign-in attacks follow.
5. **A longer memory.** Know since when each key uses each route, and at which hours, over years. The record stays small, because its size follows your keys and routes, not your requests.
6. **More channels.** Discord, SMS and WhatsApp, each added with one command, as Telegram is today.
7. **A case link that opens on your phone.** Without a public address.
8. **Releases.** Signed binaries and a container image, so setup needs no source checkout.

## Later

- **Ask at any time.** "Which keys did something new this week?", in Slack or Telegram, without an open case.
- **A second reader.** Another model checks that an answer says what its numbers say.
- **Follow one request through your app.** See the jobs and outbound calls that it caused.
- **Know about deployments.** Check whether a release explains a case.
- **Actions in a watch.** A watch can offer to revoke a key. You still approve each one.
- **A fixer that proposes.** A separate Sprite drafts the fix as a pull request. Nothing merges without you.
- **Stolen provider keys.** Compare your outbound calls with the usage that a provider reports.
- **A monthly budget for the AI.** When it runs out, Nightwatch keeps watching and paging.
- **Logs from outside Fly.**

## Not planned

- **Changes without a person.** Nightwatch proposes, and you approve.
- **A hosted service.** It runs in your own organization, and we hold none of your data.

Is something missing? [Open an issue](https://github.com/DavidBachmann/nightwatch/issues).

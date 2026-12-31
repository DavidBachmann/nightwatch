# Publish a replay of an investigation

This page shows how to turn one Nightwatch investigation into a public website that anyone can replay in a browser. It also shows how to keep that website apart from your installation, check it from outside and shut it down.

A replay is a static site: HTML, CSS, JavaScript and JSON files. It shows Nightwatch's own pages, read-only, as they looked during the run. A separate Fly Sprite serves it. That Sprite must hold no secret and reach nothing of yours.

The work has three parts:

1. [Build the site](#build-the-site) on your computer, and review it.
2. [Isolate the Sprite](#isolate-the-sprite) and [publish the site](#publish-the-site) on it.
3. [Check it from outside](#check-the-site-from-outside), also later on a schedule.

## What a replay reveals

**Publish a replay only from a dedicated installation that holds synthetic data.** Never publish one from an installation that sees real users or real traffic. The [demo](deploy.md#run-the-demo) gives you such data.

A replay shows one incident as it happened, with its counts, its times and the order of its events. Sessions and accounts get names such as "Session 1" and "Account 1". Those names are pseudonyms, not anonymity. Someone who knows the app's accounts can recognize one by its counts, order and times. For example, only one account may have an export of that size.

The commands keep private fields out. They cannot tell whether an allowed value points to a real person. So a person must review these before the URL goes public:

- the counts: requests, sessions, sign-ins, exports and window totals
- the times, and what they say about when people worked
- the identifiers: case IDs, evidence IDs and the replacement names
- the routes that your `routes.txt` makes public
- the other traffic that the replay keeps: window counts, the session list and the state of the feed

A site leaves these out:

- operator names, delivery addresses, error texts and Sprite names
- the model's name and the model's own words
- session and account references, and names from the Detector's config
- the evidence data, except the counts and times of the investigator's checks

The report on the site shows its checked assessment, counts and evidence IDs.

## Build the site

You need the `nightwatch` command (`go install ./cmd/nightwatch` in a checkout) and [access to the Detector](operate.md#open-the-case-page). That means a running `fly proxy`, and `NIGHTWATCH_TOKEN` in the environment.

A replay can show two kinds of case: a surge of requests by one key, and a surge of failed sign-ins. Any other kind, such as a watch, stops the build.

### 1. Capture the run

Start the capture before the incident:

```sh
nightwatch demo capture -out ./capture
```

It follows the next case that opens and saves what the operator pages show. It stops 30 seconds after the case reaches a final state, or after 20 minutes. `-tail` and `-max` change those times. To capture a case that is already open, add `-case NW-12`.

Use a time without other open cases. If the live view shows another case after yours appears, the next step stops.

**The capture holds private case data.** Keep it on your computer and never publish it.

### 2. Convert it to public data

List the routes that the replay may name in `routes.txt`, one per line, such as `GET /v1/records`. Every other route shows as "another operation" or as the app's display name. Then name the case that you approve:

```sh
nightwatch demo publish -capture ./capture -case NW-12 -out ./public \
  -app-name "Booking API" -vendor-name "Acme Analytics" -routes routes.txt
```

This command uploads nothing. It writes a new directory that holds only approved fields and fixed sentences. If it cannot prove that a value is safe, it stops, writes nothing, and names the file and the field.

Two flags accept a weaker capture:

| Flag | When you need it |
| --- | --- |
| `-allow-incomplete` | The capture stopped before the case reached a final state. Every page of the replay then says that it is incomplete. |
| `-allow-no-live-case` | The live view never showed the case. |

The command prints how many frames it changed or left out. It writes the same counts into the review notes in `public-manifest.json`. Read them.

### 3. Render the site

Write an `about.json` for the About page:

```json
{"title": "About this demo", "banner": "Captured from our staging installation. Replayed in your browser.", "blocks": []}
```

```sh
nightwatch demo render -public ./public -site ./site -about about.json -routes routes.txt
```

| Input | Rules |
| --- | --- |
| `about.json` | A `title`, an `intro` and `blocks` of the kinds heading, paragraph, links, detail and question. At most 256 KiB, 64 blocks, and 32 paragraphs or links in a block. Text may use `**bold**` and `[label](url)`. A link is an https address or a page of the site, such as `/live`. |
| `banner` in `about.json` | One line of plain text for the top of every page, at most 160 characters. Without it, the banner says that the run comes from a live investigation on Fly.io. Change it if that is not true. |
| `-links links.json` | Optional. At most 8 links for the banner, as an array of `{"label", "url"}`, each with an https address. |

Render checks every value again. It also searches the pages for routes that `routes.txt` does not list. That search finds only the plain form `METHOD /path`, so it cannot prove that a site names no private route.

Do not edit the site directory afterwards. `site.json` holds the size and SHA-256 of every file, and the server refuses a site that does not match. A site can hold 50,000 paths, 16 MiB in one file and 256 MiB in all.

### 4. Review the site

```sh
nightwatch demo serve -site ./site -listen 127.0.0.1:8080
```

Open `http://127.0.0.1:8080/` and read every page. Go through the list in [What a replay reveals](#what-a-replay-reveals). Stop here if the site comes from an installation with real data.

Play the replay too, because visitors see more than the last state:

- Before a visitor starts, every page shows the end of the run. **Replay an incident** plays it from the start, on all pages.
- Quiet parts longer than 8 seconds play in about 3 seconds, and the banner says so.
- If an operator approved an action in the run, the replay stops there and asks the visitor to decide. Their click sends nothing. The replay continues as the real run did, also after 30 seconds without a click.
- An Activity list tells the run in fixed sentences. "Accepted" for an email means that the email provider took it, not that it arrived.
- The page of a sign-in case shows which sessions the investigator could follow, and which ones it followed.

## Isolate the Sprite

Treat the public Sprite as hostile, and assume that someone can run code on it. What that person can reach depends on what you set up here.

**Use a separate Fly organization that holds only this Sprite, where you can.** Connectors and grants belong to one organization, so nothing of your installation should be able to admit the Sprite. We infer that from the Fly.io docs, which do not say it as a rule. Create the organization in the Fly.io dashboard.

A grant is a permission for one Sprite to call a service of another. In a shared organization, one label, connector policy or grant can open a path to your installation.

### The six conditions

All of these must hold before the URL goes public:

| Condition | What the check looks for | Check name |
| --- | --- | --- |
| 1. No connector admits the Sprite | No connector allows every Sprite, matches this Sprite's name by prefix, or matches a label. The Sprite has no label. | `connectors`, `labels` |
| 2. No grant links it to another Sprite | No grant names the Sprite, except the one that Fly.io makes for a public URL. The platform lists nothing that it may call. | `service grants`, `discovery` |
| 3. No private network access | No Fly private network connector admits the Sprite. The egress policy does not cover that connection. | `private network` |
| 4. No path to your installation | Conditions 1, 2, 3 and 5 close each path. | none of its own |
| 5. No way out to the internet | The egress policy is exactly `{"rules":[{"domain":"*","action":"deny"}]}`. | `egress policy` |
| 6. No secret on the Sprite | It runs only its `http` service, with no environment variable. No other service has a public URL. Nobody can check files from outside; see [below](#files-on-the-sprite). | `services` |

This command reads all of it from the Sprites API. It changes nothing and runs nothing on the Sprite:

```sh
SPRITES_TOKEN=... nightwatch demo check-sprite -sprite public-replay -org replay-org
```

`SPRITES_TOKEN` is an organization token of the organization that holds the Sprite. Keep it on your computer, and never put it on the Sprite.

Each check ends as PASS, WARN or FAIL. A FAIL makes the command exit with an error. A detail that starts with `unverified:` means that the API did not give clear evidence. In the six conditions, that counts as a FAIL. The command also checks the organization, the spend limit and the URL setting. The check `organization of its own` warns when the organization holds other Sprites. That is the only warning to accept, and only when you share an organization on purpose.

Run the command from your own computer, never from inside the Sprite. A program that controls the Sprite can lie about what it sees. **Run it again after every change** to the organization's connectors, grants, labels or egress policies.

### Files on the Sprite

No outside check sees the files on a Sprite. So start with a fresh Sprite, and copy only the program and the site onto it. Never log in to Fly, GitHub or another service on it. Never pass a token to `fly sprites exec`.

You may look inside once, before the URL goes public. This prints only names, first of the environment variables and then of the files in the home directory:

```sh
fly sprites exec -o replay-org -s public-replay -- sh -c 'awk "BEGIN { for (k in ENVIRON) print k }" | sort; ls -A ~'
```

Look for `SPRITES_TOKEN`, `FLY_API_TOKEN`, `GITHUB_TOKEN`, and any name with `TOKEN`, `KEY`, `SECRET` or `PASSWORD`. Do not print a value to check it, because your terminal then holds a copy of the secret. We did not check that the Sprite's image has `awk`. After the URL goes public, trust only outside checks.

## Publish the site

These steps are the checklist for the launch. Run them in order, and stop at the first one that fails. The examples use the organization `replay-org` and the Sprite `public-replay`.

Choose a Sprite name that no connector's name prefix matches. A name such as `nightwatch-replay` could match a Nightwatch connector.

1. **Review the site**, as in [step 4 above](#4-review-the-site).

2. **Pack the site.** The archive must not exist yet:

   ```sh
   nightwatch demo pack -site ./site -out ./site.tar
   ```

   It refuses a directory with extra files, such as `.DS_Store`. It prints the release name, such as `3f2a9c1b07d4`. Use your own release name in steps 7 and 8.

3. **Build the program for Linux.** Run this in the Nightwatch checkout:

   ```sh
   GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o nightwatch-linux ./cmd/nightwatch
   ```

4. **Create a fresh Sprite without labels:**

   ```sh
   fly sprites create -o replay-org public-replay --skip-console
   ```

5. **Set a spend limit.** This sets $10 for the month and shows it:

   ```sh
   fly sprites spend-limit set public-replay 10
   fly sprites spend-limit public-replay
   ```

   The Fly.io docs show these commands without `-o`. Step 9 confirms that the limit is on the right Sprite.

6. **Deny all egress.** This cuts the Sprite off from the internet. The first rules restart it, so `fly` asks you to confirm, unless you pass `--yes`:

   ```sh
   echo '{"rules":[{"domain":"*","action":"deny"}]}' | fly sprites network-policy set -o replay-org -s public-replay --file - --yes
   fly sprites network-policy show -o replay-org -s public-replay
   ```

7. **Copy the program and the site** into a new directory for this release:

   ```sh
   fly sprites file push -o replay-org -s public-replay ./nightwatch-linux /tmp/nightwatch
   fly sprites file push -o replay-org -s public-replay ./site.tar /tmp/site.tar
   fly sprites exec -o replay-org -s public-replay -- sh -lc \
     'set -e; d=~/replay/3f2a9c1b07d4; mkdir -p ~/replay; mkdir "$d" "$d/site"; tar -xf /tmp/site.tar -C "$d/site"; install -m 0755 /tmp/nightwatch "$d/nightwatch"; sudo -n rm -f /tmp/site.tar /tmp/nightwatch; cd "$d" && pwd'
   ```

   The last command prints the directory, such as `/home/sprite/replay/3f2a9c1b07d4`. It fails if the release directory exists already, so two releases never mix.

8. **Start the server** as the Sprite's `http` service, with the directory from step 7. Pass no environment variable:

   ```sh
   fly sprites services register -o replay-org public-replay http \
     --port 8080 --protocol http --restart always -- \
     /home/sprite/replay/3f2a9c1b07d4/nightwatch demo serve -site /home/sprite/replay/3f2a9c1b07d4/site -listen :8080
   ```

   Register no other service on this Sprite. To see whether the server runs, use `fly sprites services status -o replay-org public-replay http`.

9. **Check the isolation** with [`check-sprite`](#the-six-conditions). The URL must still be private. Fix every failed check and run the command again before you go on.

10. **Make the URL public:**

    ```sh
    fly sprites config update -o replay-org public-replay --url-auth public
    fly sprites info -o replay-org public-replay
    ```

    The second command shows the URL, such as `https://public-replay-abcd.sprites.app/`. Run `check-sprite` again. Now `url` says that the URL is public, and `service grants` names only the grant for that URL.

11. **Check the site from outside**, as the next section shows. Also open it on another network, such as a phone on mobile data, and compare it with your review.

The Sprite goes to sleep after 30 seconds without use, and a request to its URL wakes it. On some hosts, a Sprite with an egress policy stops instead of pausing. The server then starts again at the next request, and it reads and checks the whole site first.

### Publish a new version

Pack the new site, copy it, and register the service with the new directory: steps 1, 2, 7 and 8. Then run steps 9 and 11. Build the program again first if you updated Nightwatch.

The old release stays in its own directory until you delete it. The Fly.io docs do not say whether a second `register` replaces the old service, and we did not check it. If a file is wrong, the server refuses to start, and the site stays down until you fix it.

## Check the site from outside

`verify-site` compares the public site with the site directory on your computer:

```sh
nightwatch demo verify-site -site ./site -url https://public-replay-abcd.sprites.app
```

It fetches every file twice, once under its own name and once as a common browser. It checks these things:

- Each file has the right content, type, caching headers and security headers.
- No header sets a cookie, redirects the visitor or opens the site to other sites.
- Private paths such as `/v1/incidents` and `/sign-in` answer 404.

It prints one line for each difference and exits with an error when there is any:

```text
/live: the body has SHA-256 06ae4abb8bb1f09b, want 5b9a2c2980d022b0
/live: browser: the body has SHA-256 06ae4abb8bb1f09b, want 5b9a2c2980d022b0
/sign-in: status 400, want 404
/sign-in: browser: status 400, want 404
nightwatch: demo verify-site: 4 differences; the public site is not the one in ./site
```

The command needs no token. It sends only GET requests, uses https only and follows no redirect. It never prints a value from the remote site. The whole check may take 5 minutes, and `-timeout` changes that.

Run it after each publish. Also run it on a schedule from another machine, for example every 15 minutes with cron. That machine needs a copy of the site directory. Send yourself an alert when it exits with an error.

**A clean result is evidence, not proof.** An attacker who controls the server can recognize the checker and give it the right files. So look at the site in a browser on another network from time to time.

## If someone takes over the Sprite

They can do this:

- Change what the site shows, or serve other pages and scripts from its URL.
- Replace the server with their own program.
- Show the right files to `verify-site` and other files to visitors.
- Read what visitors send, such as paths and browser headers.
- Use the Sprite's CPU and bandwidth until the spend limit stops it.

They cannot do this, while the six conditions hold:

- Read a secret of yours, because the Sprite has none.
- Reach your installation, a connector, another Sprite or the internet.
- Change the egress policy. The Fly.io docs say that a Sprite cannot change its own.
- Change the expected hashes, which are on your computer.
- Raise the spend limit, which needs an organization admin or a token with full access.
- Stop you from making the URL private or destroying the Sprite.

We did not check whether a program on the Sprite can make its own URL public again. So destroy a Sprite that someone took over. Do not only make its URL private. The [threat model](threat-model.md#if-the-public-replay-sprite-is-compromised) says how to notice an attack and what to do next.

## Shut the site down

Run these from your own computer, with your own Fly account.

To stop public access at once, make the URL private. The server keeps running, but a request then needs a Sprites token:

```sh
fly sprites config update -o replay-org public-replay --url-auth sprite
```

To remove the site for good, destroy the Sprite. `fly` asks first, and you cannot undo it:

```sh
fly sprites destroy -o replay-org public-replay
```

The spend limit also stops the Sprite. Its URL then answers 503 until the month ends or you raise the limit.

## What the server does

`nightwatch demo serve` reads the whole site into memory at start and checks every hash. It refuses to start on any problem, such as a changed or missing file. After that it never reads the disk again.

It answers GET and HEAD for the exact paths in `site.json`, and `ok` at `/healthz`. Every other path gets 404. It reads no secret and no environment variable. Its security headers let a page run only the site's own scripts. A page cannot contact another site, submit a form or appear in a frame.

| Limit | Value | Beyond it |
| --- | --- | --- |
| Open connections | 256 | New ones wait until one closes. |
| Requests in progress | 64 | More get 503. |
| Bandwidth, all answers together | 8 MiB/s | Answers wait. |
| Request body | None | The request gets 400 or 405, and the connection closes. |
| Time to read a request | 10 seconds, 5 of them for the headers | The connection closes. |
| Time to send an answer | 60 seconds | The connection closes. |
| Request headers | 16 KiB | The request gets 431. |
| Log lines | 50 a second | The log says how many it left out. |

These limits protect memory, the log and bandwidth. They do not keep a flood from making the site slow or unavailable. Someone who holds 256 connections open delays everyone else. The spend limit bounds what a flood costs.

Each request gets one log line with the method, the path, the status and the duration. The log never holds a query, a header or a visitor's address.

## What we did not check

We checked the Fly.io commands and facts on this page against the [Sprites docs](https://docs.fly.io/sprites/quickstart.md) on 2026-12-30. The most useful pages are on [egress policies](https://docs.fly.io/sprites/sprites-2/egress-policies.md), [connectors](https://docs.fly.io/sprites/sprites-2/connectors.md), [grants](https://docs.fly.io/sprites/sprites-2/internal-network.md), the [private network](https://docs.fly.io/sprites/sprites-2/fly-private-network.md) and [spend limits](https://docs.fly.io/sprites/sprites-2/spend-limits.md).

We did not check these on a live Sprite:

- whether a program on the Sprite can change its own URL setting or spend limit
- whether a new Sprite already holds a token or another credential
- whether the Sprite's proxy passes the server's headers through unchanged, as `verify-site` assumes

We also did not check how to create an organization or change the URL setting in the Fly.io dashboard.

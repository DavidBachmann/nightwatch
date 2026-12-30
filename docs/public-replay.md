# Public replay

A public replay is a read-only copy of Nightwatch's pages that replays a real run in the visitor's browser. It is a static site: HTML, CSS, JavaScript and JSON frames in one directory. A dedicated Fly Sprite serves it with `nightwatch demo serve`. That Sprite holds no secret and has no connection to your installation.

This page describes how to build a site, the site format and the server. It then gives the steps to publish a site, check it from outside and shut it down.

## Build a site

Three commands turn a run of your installation into a site. Each one reads only the output of the one before it.

```sh
nightwatch demo capture -out ./capture
nightwatch demo publish -capture ./capture -out ./public -app-name "Booking API" -vendor-name "Acme Analytics" -routes routes.txt
nightwatch demo render -public ./public -site ./site -about about.json -links links.json -routes routes.txt
```

`capture` saves what the operator pages show during one case. The capture holds private case data and stays on your computer.

`publish` converts the capture into public frames. A public frame holds only approved fields: counts, times, states and labels from fixed sets, case IDs, evidence IDs and the two display names. Every sentence comes from a fixed template. The session and account references of a sign-in case are public only in the demo app's synthetic forms, `sess-` and 16 hex digits, and `acct-` and 4 digits. Any other form stops the run. An operation such as `GET /v1/records` is public only when `routes.txt` lists it, one per line. Every other operation shows as "another operation", or as the app's display name where the live view names the followed operation.

`render` turns the public frames into the site. It reads only the files that `public-manifest.json` lists, checks each hash, and reads each file into its public type. It never reads the capture. It refuses a site whose pages or frames name an operation that `routes.txt` does not list. `about.json` holds the About page: a title, an intro and blocks of the kinds heading, paragraph, links, detail and question. Text may use `**bold**` and `[label](url)`. `links.json` is an array of `{"label", "url"}` for the banner, each an https address.

The site has these paths:

| Path | What it holds |
| --- | --- |
| `/` | The overview at the end of the run |
| `/live` | The live view, which plays the run |
| `/cases` | The case list at the end of the run |
| `/cases/NW-n` | The case page at the end of the run |
| `/about` | About this demo |
| `/replay/case/<seq>` | The case page at each saved case view |
| `/replay/frames/live-<seq>.json`, `/replay/frames/case-<seq>.json` | Each public frame that differs from the one before it |
| `/replay/timeline.json` | The player's map of the run |
| `/live.json`, `/cases/NW-n/live.json` | The last frames, so the pages show the end of the run without the player |
| `/assets/<name>.<hash>.<ext>` | The stylesheets, the scripts and the logo, with the first 12 hex digits of their SHA-256 |

The sidebar links only the pages that the site has. Protection and Coverage are not part of a site yet.

### The player

Each page loads a player script before the page scripts. Before the visitor starts a replay, every page shows the end of the run. The banner action **Replay an incident** starts a clock and opens the live view. The player then answers the page scripts' requests for `/live.json` and `/cases/NW-n/live.json` with the public frame of the playback moment, and with Watchman's time of that moment. On the case page, it swaps the page's regions for the case page of the latest case view at that moment. The Activity column shows each entry once the playback passes its time. The banner shows the state, the playback time, **Pause**, **Resume** and **Restart**.

The clock is a start time and a pause state in the browser's session storage, so the replay goes on when the visitor opens another page in the same tab. Everything on a page comes from that one clock. A span of the run in which the story does not change, longer than 8 seconds, plays in 3 seconds, and the banner says "Quiet waits are shortened."

### Activity

The Activity column tells the run in fixed sentences, each with Watchman's time of the frame that first showed it: the app's traffic in the case window, the case that Watchman opened, the page decision, the investigator starting on a Fly Sprite, each evidence call, the results that change what we know, Watchman's check of the report, the stage of the page that the notifier reached, and the end. A call is a required check, or a follow-up that the investigator chose, only when its call record says so. Calls of one tool in one turn make one entry. No entry says why the investigator chose a call, because the frames hold no reasoning.

### What a site leaves out

A site shows no operator name, delivery destination, error text, model text, model ID, Sprite name, evidence data or name from Watchman's config. The case page hides the regions that hold only such data: the evidence projections, the gaps and unknowns, the timeline, the pages and exports, the next step and the impact. The report shows its checked assessment, counts and evidence IDs, but not the investigator's words.

## The site format

A site directory holds a manifest, `site.json`, at its root. The manifest lists every path that the server answers. Each path names its file in the directory, its type, its size and its SHA-256:

```json
{
  "format": "nightwatch-site-1",
  "files": [
    {"path": "/", "file": "index.html", "type": "html", "size": 5120, "sha256": "9f2c...e1"},
    {"path": "/assets/nightwatch.3f2a9c1b07d4.css", "file": "assets/nightwatch.css", "type": "css",
     "size": 18044, "sha256": "3f2a9c1b07d4...", "immutable": true},
    {"path": "/cases/NW-51", "file": "cases/NW-51.html", "type": "html", "size": 7310, "sha256": "41aa...07"},
    {"path": "/frames/000012.json", "file": "frames/000012.json", "type": "json", "size": 934, "sha256": "c0de...5b"},
    {"path": "/live", "file": "live.html", "type": "html", "size": 6802, "sha256": "77b1...9a"}
  ]
}
```

The example cuts the hashes short. Each is 64 lower-case hex digits.

The rules:

- A path is a clean absolute URL path. Its segments hold only ASCII letters, digits, `.`, `-` and `_`. It has no trailing slash, no empty segment and no `.` or `..` segment.
- A file name is relative to the site directory and follows the same rules. It cannot be `site.json`, a symlink or a path through a symlink.
- The type is one of `html`, `css`, `js`, `json`, `svg`, `png`, `ico` and `txt`. The server sends a fixed `Content-Type` for each type. The manifest cannot set a header.
- A file marked `immutable` gets a year of browser caching. Its path must hold the first 12 hex digits of its SHA-256, so a changed file gets a new path. Pages and frames (`html` and `json`) cannot be immutable.
- `/healthz`, `/sign-in`, `/sign-out`, `/site.json` and every path under `/v1` are reserved. A public site never answers there.
- A site lists at most 50,000 paths. One file holds at most 16 MiB, and the files together hold at most 256 MiB.
- Two paths may name the same file. No path may appear twice.

The decoder refuses unknown fields and data after the manifest. Go code writes a manifest with `site.WriteManifest` from `internal/site`. It reads each file, computes the hashes and sorts the paths. It checks the result with the server's rules.

## The server

`nightwatch demo serve -site DIR -listen ADDR` is the Sprite's HTTP service. `-listen` defaults to `:8080`.

At start, the server reads `site.json` and every file that it lists into memory. It checks each size and SHA-256. It compresses each text file once with gzip, and keeps the copy when it is smaller. It refuses to start on any problem, such as a wrong hash or size, a missing file or a symlink. A file outside the directory, a duplicate path, an unknown type and a site over its bounds also stop it. After start it never reads the disk again. A changed file on disk therefore changes nothing until the next start, and then the server refuses it.

The server answers GET and HEAD only. Every other method gets 405 with `Allow: GET, HEAD`. It looks up the request path byte for byte in the manifest, without the query. It never decodes, cleans or redirects a path, and it lists no directory. So `/live/`, `//live`, `/./live`, `/%6Cive` and `/..%2fsite.json` all get 404, with the fixed body `not found`. `/healthz` answers `ok`.

Every answer carries these headers, also 404, 405 and 503:

| Header | Value |
| --- | --- |
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Permissions-Policy` | every powerful feature off: camera, microphone, geolocation, payment, USB and others |

The policy lets the site run only its own scripts and styles. It sends nothing to other sites, submits no form and cannot sit in a frame. A site file has an `ETag` from its SHA-256 and answers `If-None-Match` with 304. HTML, JSON and other files that are not immutable get `Cache-Control: no-cache`, so a browser checks them on each visit. A client that accepts gzip gets the gzip copy, with its own `ETag` and `Vary: Accept-Encoding`.

The server has these limits:

| Limit | Value | Why |
| --- | --- | --- |
| Requests in progress | 64 | More get 503 with `Retry-After: 5` at once, so a flood cannot hold unbounded memory |
| Response bandwidth | 8 MiB/s for all requests together | A flood cannot use the whole network, and the bandwidth bill has a known peak |
| Header read time | 5 seconds | A slow client cannot hold a connection open without a request |
| Request read time | 10 seconds | No route reads a request body |
| Write time | 60 seconds | A slow reader cannot hold a slot for long |
| Idle connection | 60 seconds | |
| Request headers | 16 KiB | A longer request line or header gets 431 from Go's HTTP server |

The server logs one JSON line for each request. The line holds the method, the path without the query, the status and the duration. A path longer than 256 bytes is cut. The server never logs a header, a query or a client address. It drops the HTTP server's own error lines, because they name client addresses. Go's HTTP server answers some malformed requests itself before they reach Nightwatch, such as a path with a control character. Those answers carry no site headers and no site file.

The server reads no secret and no environment variable.

## If an attacker controls the Sprite

Treat the public Sprite as hostile. Assume that someone can run code on it.

They can:

- Change what the site shows, or serve other pages and scripts from its URL.
- Replace the server with a program of their own, because `sprite-env` inside a Sprite registers its services.
- Answer `verify-site` with the right files and show other files to other visitors. So a clean check is evidence, not proof. A different body proves a change.
- Read what visitors send: paths, browser headers and whatever the Sprite proxy adds.
- Use the Sprite's CPU and bandwidth until its spend limit stops it.

They cannot:

- Read a secret of yours. Nightwatch puts none on the Sprite, and the server reads no environment variable.
- Reach your installation. The Sprite has no labels, and its name matches no connector prefix. So no connector, grant or Fly private network connection admits it. Step 6 below checks this.
- Reach the internet. The egress policy denies everything.
- Change the expected hashes. They live in the site directory on your computer.
- Change the spend limit. Only organization admins and tokens with full access can.
- Stop you from destroying the Sprite. You do that with your own Fly account.

Whether a program inside a Sprite can change the Sprite's own URL setting was not checked. If it can, an attacker could make the URL public again after you make it private. Destroy the Sprite then.

## Publish a site

The examples use the organization `my-org` and the Sprite `public-replay`. Pick a name that no connector's name prefix matches. The Sprites docs say that a connector prefix `dev` also matches `dev-2`. So a name that starts with your app prefix, such as `nightwatch-replay`, could match a Nightwatch connector.

Each Sprites command below was checked against the Fly.io Sprites docs on 2026-12-30, unless it says otherwise. The pages are the [quickstart](https://docs.fly.io/sprites/quickstart.md), [services](https://docs.fly.io/sprites/concepts/services.md), [egress policies](https://docs.fly.io/sprites/sprites-2/egress-policies.md), [moving from Sprites 1](https://docs.fly.io/sprites/sprites-2/move-from-sprites-1.md), [connectors](https://docs.fly.io/sprites/sprites-2/connectors.md), [internal network](https://docs.fly.io/sprites/sprites-2/internal-network.md), [lifecycle](https://docs.fly.io/sprites/concepts/lifecycle.md) and [spend limits](https://docs.fly.io/sprites/sprites-2/spend-limits.md).

1. **Check the site on your computer.** Run the server and open `http://127.0.0.1:8080/` in a browser:

   ```sh
   nightwatch demo serve -site ./site -listen 127.0.0.1:8080
   ```

2. **Build the Linux binary.** Setup builds the Sprite binary the same way:

   ```sh
   GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o nightwatch-linux ./cmd/nightwatch
   ```

3. **Create a Sprite with no labels.** Labels decide which connectors, grants and private network connections admit a Sprite, so give this one none:

   ```sh
   fly sprites create -o my-org public-replay --skip-console
   ```

4. **Set a spend limit.** When a Sprite reaches its limit, it stops, and its URL answers 503. This sets $10 for the month:

   ```sh
   fly sprites spend-limit set public-replay 10
   ```

   The docs show this command without `-o`.

5. **Deny all egress.** A single deny rule cuts the Sprite off from the internet. With any rule in place, only DNS, HTTP and HTTPS go through the policy proxy. The policy blocks every other connection, unless an address rule allows it. The first rules restart the Sprite.

   ```sh
   echo '{"rules":[{"domain":"*","action":"deny"}]}' | fly sprites network-policy set -o my-org -s public-replay --file -
   fly sprites network-policy show -o my-org -s public-replay
   ```

6. **Check that the Sprite reaches nothing.** The first command must list no connector. Inside the Sprite, `sprite-env discover` shows what the Sprite may reach. It must show no connector and no service of another Sprite:

   ```sh
   fly sprites connectors list -s public-replay
   fly sprites exec -o my-org -s public-replay -- sprite-env discover
   ```

   The docs call `discover` the source of truth for what a Sprite may reach. Its output format was not checked.

7. **Copy the binary and the site.** Pushed files belong to root. Which user `exec` runs as was not checked, so the commands use `/tmp` first:

   ```sh
   tar -C ./site -czf site.tgz .
   fly sprites file push -o my-org -s public-replay ./nightwatch-linux /tmp/nightwatch
   fly sprites file push -o my-org -s public-replay ./site.tgz /tmp/site.tgz
   fly sprites exec -o my-org -s public-replay -- sh -lc \
     'mkdir -p ~/replay/site && tar -xzf /tmp/site.tgz -C ~/replay/site && install -m 0755 /tmp/nightwatch ~/replay/nightwatch && rm /tmp/site.tgz /tmp/nightwatch && cd ~/replay && pwd'
   ```

   The last command prints the directory, such as `/home/sprite/replay`. The next step uses it.

8. **Run the server as the Sprite's `http` service.** The `http` service answers at the Sprite's own URL. It must listen on the declared port on all addresses, which `:8080` does. Services start again on every wake.

   ```sh
   fly sprites services register -o my-org public-replay http \
     --port 8080 --protocol http --restart always -- \
     /home/sprite/replay/nightwatch demo serve -site /home/sprite/replay/site -listen :8080
   ```

   Use the directory that step 7 printed. Which user the service runs as was not checked. If that user cannot read the directory, the server refuses to start, and the URL serves nothing.

9. **Make only this URL public.** Each Sprite URL starts private. Making `http` public opens no other service. Register no other service on this Sprite.

   ```sh
   fly sprites config update -o my-org public-replay --url-auth public
   fly sprites info -o my-org public-replay
   ```

   `fly sprites info` shows the URL setting, the labels and the URL, such as `https://public-replay-abcd.sprites.app/`.

10. **Check it from outside.** Run `verify-site` against the URL. See the next section.

By default, a Sprite goes to sleep after 30 seconds with nothing using it. A request to its URL wakes it. With an egress policy, some hosts stop the Sprite instead of suspending it; see [the connectors guide](connectors.md#egress-policy). Then the server starts again on the next wake, and it reads and checks the whole site again. A request waits up to 60 seconds for the service to listen.

To publish a new site, extract it into a new directory. Then register the `http` service again with the new `-site`. The docs do not say whether a second register replaces the old service; this was not checked. If a file is wrong, the server refuses to start, and the site stays down until you fix it.

## Check the site from outside

`verify-site` compares the public site with the site directory on your computer:

```sh
nightwatch demo verify-site -site ./site -url https://public-replay-abcd.sprites.app
```

It loads and checks the local site first. Then it fetches every path of `site.json` plain, and once more with gzip when the server keeps a gzip copy. It checks the status and the SHA-256 of each body. It also checks `Content-Type`, `Cache-Control`, `ETag`, `Content-Encoding`, `Vary` and the security headers. It also fetches paths that must answer 404: `/v1/incidents`, `/v1/cases/NW-1/evidence`, `/sign-in`, `/site.json`, `/assets/`, `/frames/` and four traversal paths, such as `/%2e%2e/%2e%2e/etc/passwd` and `//etc/passwd`. It sends each one byte for byte. A 404 must carry the security headers and the server's fixed body. A 400 also passes there, because a proxy may refuse a malformed path before the server sees it.

It sends only GET requests, uses https only, uses no proxy and follows no redirect. Each request has a 30-second limit, and `-timeout` limits the whole check (default 5 minutes). It reads at most the expected size of each plain body, and at most 16 MiB of each gzip body. It prints one line for each difference and exits with an error when there is any:

```text
/live: the body has SHA-256 06ae4abb8bb1f09b, want 5b9a2c2980d022b0
/sign-in: status 200, want 404
nightwatch: demo verify-site: 2 differences; the public site is not the one in ./site
```

It needs no token and holds no secret. Run it after each publish, and from a schedule on another machine, such as every 15 minutes from cron. Alert on a non-zero exit. The check assumes that the Sprite proxy passes the server's headers through unchanged. That was not checked against a live Sprite.

## Shut the site down

Each step uses your Fly account from your own computer. Nightwatch puts no Fly or Sprites token on the Sprite.

At once, make the URL private again. The server keeps running, but public requests no longer reach it:

```sh
fly sprites config update -o my-org public-replay --url-auth sprite
```

For good, destroy the Sprite. `fly` asks before it acts, and the deletion is permanent:

```sh
fly sprites destroy -o my-org public-replay
```

The spend limit is a third stop. At the limit, the Sprite stops. Its URL answers 503 until the month ends or you raise the limit. You can also set the limit in the Fly.io dashboard, on the Sprite's page. Changing the URL setting in the dashboard was not checked.

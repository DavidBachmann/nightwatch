# Public replay

A public replay is a read-only copy of Nightwatch's pages that replays a real run in the visitor's browser. It is a static site: HTML, CSS, JavaScript and JSON frames in one directory. A dedicated Fly Sprite serves it with `nightwatch demo serve`. That Sprite must hold no secret and reach nothing of your installation. [Isolate the Sprite](#isolate-the-sprite) shows how to get evidence of both.

This page describes what a replay reveals, how to build a site, the site format and the server. It then gives the steps to isolate the Sprite, publish a site, check it from outside and shut it down.

## What a replay reveals

Publish a replay only from a dedicated installation that holds synthetic data. Never publish one from an installation that sees real users or real traffic.

A replay shows one incident as it happened: its counts, the order of its events and its times. Replay-local names such as "Session 1" and "Account 1" are pseudonyms, not anonymity. Someone who knows the app's accounts can match a name by its counts, its order and its times. For example, the export size of a session, or the number of sessions before it, can belong to one account only.

The checks of publish and render keep private fields out, but they cannot tell whether a value that they allow points to a real person. So review the incident that you approve for release, before the URL goes public:

- the counts: requests, sessions, sign-ins, exports and window totals
- the timestamps, and what they say about when people worked
- the identifiers: case IDs, evidence IDs and the replay-local names
- the routes that `routes.txt` makes public
- the traffic that the replay keeps: the window counts, the session list and the feed states

## Build a site

Three commands turn a run of your installation into a site. Each one reads only the output of the one before it.

```sh
nightwatch demo capture -out ./capture
nightwatch demo publish -capture ./capture -case NW-12 -out ./public -app-name "Booking API" -vendor-name "Acme Analytics" -routes routes.txt
nightwatch demo render -public ./public -site ./site -about about.json -links links.json -routes routes.txt
```

`capture` saves what the operator pages show during one case. The capture holds private case data and stays on your computer.

`publish` converts the capture into public frames, in the format `nightwatch-public-2`. It reads only the files that the capture's `manifest.json` lists, as regular files inside the capture, and checks each hash. A public frame holds only approved fields: counts, times, states and labels from fixed sets, case IDs, evidence IDs and the two display names. Every sentence comes from a fixed template. A value that publish cannot prove safe stops the whole run, and the error names the file and the field. The output directory must be new or empty, and publish writes nothing when a step fails.

`-case` names the incident you approve for publication, and it must match the capture's case. Publish refuses a capture whose live view never shows that case, unless you add `-allow-no-live-case`. It prints how many live frames showed another case and lost that part, and how many frames from an earlier window it left out, and writes the same counts into the review notes of `public-manifest.json`. No page of the site shows them. The end must show one final state in the last live frame, the last case frame and the last case view; otherwise publish treats the capture as incomplete.

Publish replays two kinds of case only: a request surge of the followed key (a volume surge), and a surge of failed sign-ins. Every other kind stops the run.

Every frame must show the captured case, or no case. A frame of the live view from before the captured case appeared loses any earlier case. It keeps its window and its feed. A live view that shows another case after the captured case appeared stops the run.

A session or an account of a sign-in case shows only by a replay-local name, such as "Session 3" or "Account 1". The names count up in the order of the session list, so no part of a reference shapes its name. The mapping stays with publish, and the detector's session and account references never reach a public file. The names are pseudonyms, not anonymity: the counts, the order and the times beside them can still match a known account, as [What a replay reveals](#what-a-replay-reveals) explains. An operation such as `GET /v1/records` is public only when `routes.txt` lists it, one per line. Every other operation shows as "another operation", or as the app's display name where a page names the followed operation.

The capture must have stopped because the case reached a final state. Its last case frame and case view must show that state. Otherwise publish refuses the capture. With `-allow-incomplete`, it converts a capture that stopped earlier, and the replay is labelled incomplete. The banner of every page then shows "Incomplete capture". The Activity ends with "The capture ended before the investigation finished. This replay is incomplete." The player ends with "Replay ended - incomplete capture". An incomplete replay never says that the investigation finished.

`render` turns the public frames into the site. It reads only the files that `public-manifest.json` lists, as regular files inside the directory within fixed bounds. It checks each hash and reads each file strictly into its public type. It then checks every value again. It converts each frame and case view as publish does, and refuses one that the converter would not write byte for byte. It also checks the index against the frames, the case of every frame and the sign-in story. It never reads the capture.

The structured checks keep private routes out: a converter writes an operation only when `routes.txt` lists it. After them, render scans the bytes of each page and frame as an extra safeguard. The scan finds only the plain form `METHOD /path`, such as `GET /v1/records`, and refuses one that `routes.txt` does not list. It misses other forms, such as a method and a path that markup splits, so it cannot prove by itself that a site names no private route.

`about.json` holds the About page: a title, an intro and blocks of the kinds heading, paragraph, links, detail and question. It holds at most 256 KiB and 64 blocks, and each block at most 32 paragraphs or links. Text may use `**bold**` and `[label](url)`. Each link is an https address or the path of a public page, such as `/live` or `/cases/NW-12`. `links.json` is an array of at most 8 `{"label", "url"}` objects for the banner. Each has a label and an https address.

`about.json` may also hold `banner`, the sentence that the banner of every page shows. It is plain text on one line, with at most 160 characters. Render refuses a banner with markup (any of `<`, `>`, `&`, `*`, `[`, `]` and the backtick), with a control or format character, or with more characters. Without the field, the banner says "Captured from a live Nightwatch investigation on Fly.io. Replayed in your browser." The banner shows the day of the run beside the sentence, such as "Run of 20 Dec 2026".

```json
{"title": "About this demo", "banner": "Captured from our staging installation. Replayed in your browser.", "blocks": []}
```

The site has these paths:

| Path | What it holds |
| --- | --- |
| `/` | The overview at the end of the run |
| `/live` | The live view, which plays the run |
| `/cases` | The case list at the end of the run |
| `/cases/NW-n` | The case page at the end of the run |
| `/about` | About this demo |
| `/replay/case/<seq>` | The case page at each saved case view |
| `/replay/overview/<seq>`, `/replay/cases/<seq>` | The overview and the case list at each moment when what they show changes |
| `/replay/frames/live-<seq>.json`, `/replay/frames/case-<seq>.json` | Each public frame that differs from the one before it |
| `/replay/timeline.json` | The player's map of the run |
| `/live.json`, `/cases/NW-n/live.json` | The last frames, so the pages show the end of the run without the player |
| `/assets/<name>.<hash>.<ext>` | The stylesheets, the scripts and the logo, with the first 12 hex digits of their SHA-256 |

The sidebar links only the pages that the site has. Protection and Coverage are not part of a site yet.

### The player

Each page loads a player script before the page scripts. Before the visitor starts a replay, every page shows the end of the run. The banner action **Replay an incident** starts a clock and opens the live view. From then on, every page shows the run at the playback moment:

- The live view and the case page get their frames from the player. It answers the page scripts' requests for `/live.json` and `/cases/NW-n/live.json` with the public frame of the playback moment, and with the detector's time of that moment.
- Until the first live frame that holds the case, the live view says "No case is open yet." in place of its card. That card follows one credential, which the case may not concern.
- The case page swaps its regions for the case page of the latest case view at that moment. Before the case's first frame, it says "This case has not opened yet in the replay."
- The overview and the case list swap their content for the snapshot of that moment. Before the case opens, they show what a detector without cases shows: "No open cases." and "No cases yet". Then they show the case with the state, the open time and the acknowledgement of that moment.
- The Activity column shows each entry once the playback passes its time.

Render builds each snapshot from the public frames and the case view of its moment. A snapshot of the overview or the case list reads the state, the acknowledgement, the page and the detector's check from the case frame of the moment, which the case page shows too. So the pages agree at every moment.

While a page with a running or paused replay loads, it hides its content and the top bar's clock until the snapshot of the playback moment is in place. So a page never shows the end of the run first. **Restart** and a new start load the page again from the first moment of the run.

A replay shows a run that has ended, so its case page never promises a refresh. During the replay, it shows the playback time of its last frame, such as "Updated 01:22:05 UTC". Before a replay starts and at its end, it shows the time of the last frame of the run. The detector's own case page keeps "Updates every 2 seconds".

The banner shows the sentence of [`about.json`](#build-a-site), the day of the run, the state, the playback time, the position in the replay and its length, such as "0:32 of 0:59", **Pause**, **Resume** and **Restart**. Once a replay starts, the controls need the room, so the banner leaves out the sentence and keeps the day of the run. The sentence shows before the first replay. At the end, the banner says "Replay finished" in bright text, and the note on shortened waits goes.

The clock is a start time and a pause state in the browser's session storage, so the replay goes on when the visitor opens another page in the same tab. It also holds the visitor's decision and the time that the replay waited for it. Everything on a page comes from that one clock. A span of the run in which the story does not change, longer than 8 seconds, plays in 3 seconds, and the banner says "Quiet waits are shortened." When an operator's action ends such a span, the span plays in 8 seconds. An action is an approved containment, an acknowledgement or a resolution. So the visitor sees that the case waits for a person. The approval that the visitor decides on is the exception: the span up to it plays in about one second, after the visitor's decision.

A count that grows with ordinary traffic does not change the story. These counts are the window's counts and the containment's count of requests by other sessions and keys that succeeded. Update times do not change it either. A change of the case state, a step, the findings, the assessment, the containment state, the refused count or the effect changes the story.

### The visitor's decision

When an operator approved the case's containment, the replay hands that decision to the visitor. The `decision` of `timeline.json` names the moment: the last change of the story before the approval, at or after the first frame that showed the proposal. So the proposal and the report are on screen. A run without an approved containment has no decision.

At that moment the replay stops, and the clock and the frames wait. The banner says "Your decision" and "Waiting for you", and **Pause** goes. Its action says **Human decision needed**, pulses slowly and leads to the containment card. On a page that shows the card, it scrolls to the card. An underline under the action shrinks over the wait, and a small count beside the label shows the seconds left. A notice above the Activity list says that the replay waits, with a link to the card. The card, on the case page and on the live view, shows the approve button, such as **End this session** or **End all sessions and require a password reset**. Beside it, the card says when the operator approved in the live run.

The click sends nothing. It lets the replay go on the way the live run went, and the card says "You approved. Watch what the app does next." until the approval shows. Without a click, the replay goes on by itself after 30 seconds, as the live run did, and the notice says "No answer in 30 seconds. The replay shows what the real team decided." until a restart. Only time while the page is visible counts, so a visitor in another tab misses nothing. The wait goes on across pages. With reduced motion, the action does not pulse, and the underline moves in steps of one second. **Restart** clears the decision.

### Activity

The Activity column tells the run in fixed sentences, each with the detector's time of the frame that first showed it: the app's traffic in the case window, the case that the detector opened, the page decision, the detector waking a Fly Sprite for the investigator, each evidence call, the results that change what we know, the detector's check of the report, each email of the case, a containment that an operator approved, and the end. A call is a required check, or a follow-up that the investigator chose, only when its call record says so. Calls of one tool in one turn make one entry. No entry says why the investigator chose a call, because the frames hold no reasoning. The entry of a verified check says how long the detector took from the opening of the case: "The detector independently verified the findings 22 s after detection." The case page shows the same span near its top.

An email of the case is a page or the case file. It gets an entry with an envelope and a tint when the email provider answered: "Critical alert emailed to the on-call address. The email provider accepted it." Acceptance by the provider is not arrival in an inbox, so the entry says "accepted". A failed email is a problem: "The alert email failed. No person got it." The entry names no address. A page that another provider accepted gets no email entry. The case page lists the emails under "What reached people". Each row has the time, what it was, "The on-call address" and the status, such as held, sending or not sent.

An approved containment makes these entries: the approval, which names the action and the session by its replay-local name, such as "An operator approved ending Session 16."; the application's answer; and the effect that the detector counted on the feed, such as "The detector saw 1 request with Session 16 refused after the application ended it, and none succeeded." The application's acceptance does not prove the effect, so the two are separate entries. Each later count of the effect gets its own entry, such as "Session 16 made another request. The application refused it. 2 requests refused since the session ended." Past five later counts, the Activity tells the first four and the last. So the last count of the Activity is the card's.

An approved reset of an account ends every session of the account and requires a password reset. Its entries name the account by its replay-local name, such as "An operator approved ending all sessions of Account 7 and requiring a password reset." The detector counts the requests with the account's sessions and its sign-ins apart, and the effect entry names each count that is not zero, such as "After the application reset Account 7, the detector saw 1 request with its sessions refused, and none succeeded." A later refused sign-in gets its own entry: "A sign-in to Account 7 with the old password was refused: the password must be reset." Later requests get entries as a session's do, within the same bound. No entry says who signed in, because the frames cannot show it.

After the visitor's own click, during that replay, the approval speaks to the visitor: "You approved ending Session 16. In the live run, an operator approved at 11:24:56 UTC." Before the replay, after its end and after a wait that ran out, it keeps the operator's words.

The last entry tells how the run ended: the detector reported the case, the case waits for human review, the investigation did not finish, or an operator resolved the case. After an approved containment, it tells how far the containment got instead: the capture ended before the detector counted the effect, the detector verified the effect, no request came after it, requests still succeeded after it, or the application did not confirm it. After a verified end of a session, the last entry says what stays true, such as "Session 16 made two requests after it ended. The application refused both. The password still works. Contact the account owner and reset it. The case stays open for review." After a verified reset of an account, it says what is true then: "Every session of Account 7 ended. In total, the application refused 2 requests with its sessions and 1 sign-in with the old password after the reset. The reset does not undo what was already read. The case stays open for review." The last step of the live view says the short form: "The password still works. The case stays open for review." from the approval of a session's end, and "The old password no longer works. The case stays open for review." once the detector verified a reset. The line says that an operator would decide what to do only when the case still needs that decision: it waits for review without an approved containment, the investigation did not finish, the application did not confirm the containment, or requests still succeeded after it.

### Check the investigator's work

The case page of a sign-in case has a section that lets a visitor check the investigator's work from the evidence. It shows the session list that the report cites, one session in each row. A row gives the account, the start time to the second, the earlier sessions and the requests so far. It also says whether the session had used an operation new for its account, and whether the investigator followed it. A line above the table gives the counts, such as "16 sessions started in the case window. 1 had used an operation new for its account. The investigator followed 4." The section then shows the operations of each followed session: their requests, rows and distinct records, and whether each was new for the account. It says what the detector checked and repeats the fixed limit sentence. It ends with what happened after: the action and the steps of the containment card. These follow the playback moment, as the card does.

Every value of the section is a count, a time, a fixed word, an evidence ID or a replay-local name. An operation shows only when `routes.txt` lists it. Render checks these values as it checks the frames. It refuses a report whose sessions, accounts or counts differ from the session marks, the findings tree or another case view. A case of the followed key has no such section.

### What a site leaves out

A site shows no operator name, delivery destination, error text, model text, model ID, Sprite name, session or account reference, or name from the detector's config. Of the evidence data, it shows only the counts and times of the check of the investigator's work. The case page hides the regions that hold only such data: the evidence projections, the gaps and unknowns, the timeline, the pages and exports, the next step and the impact. The report shows its checked assessment, counts and evidence IDs, but not the investigator's words. The containment card shows the fixed reversal line of its action, such as "The account can sign in again." or "The account owner sets a new password.", never the one from the detector's config.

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

The decoder refuses unknown fields, a repeated key and data after the manifest. Go code writes a manifest with `site.WriteManifest` from `internal/site`. It reads each file, computes the hashes and sorts the paths. It checks the result with the server's rules.

### The archive

`nightwatch demo pack -site DIR -out FILE.tar` builds the archive that you upload to the Sprite. It runs the server's checks on `DIR` first: regular files only, no symlink, and each size and SHA-256 as `site.json` says. It then refuses a directory that holds anything else. Examples are a file that `site.json` does not list, a symlink, an empty directory, or a leftover such as `.DS_Store`. The archive holds `site.json`, the files that it lists and their directories, with the bytes that the checks read. A file that changes during the run cannot get in. `FILE` must not exist yet.

Pack prints the release name: the first 12 hex digits of the SHA-256 of `site.json`. Extract each release into a new directory of that name, so two releases never mix.

## The server

`nightwatch demo serve -site DIR -listen ADDR` is the Sprite's HTTP service. `-listen` defaults to `:8080`.

At start, the server reads `site.json` and every file that it lists into memory. It checks each size and SHA-256. It compresses each text file once with gzip, and keeps the copy when it is smaller. It refuses to start on any problem, such as a wrong hash or size, a missing file or a symlink. A file outside the directory, a duplicate path, an unknown type and a site over its bounds also stop it. After start it never reads the disk again. A changed file on disk therefore changes nothing until the next start, and then the server refuses it.

The server answers GET and HEAD only. Every other method gets 405 with `Allow: GET, HEAD`. A request with a body gets 400, or 405 for another method, and the server closes the connection without reading the body. It looks up the request path byte for byte in the manifest, without the query. It never decodes, cleans or redirects a path, and it lists no directory. So `/live/`, `//live`, `/./live`, `/%6Cive` and `/..%2fsite.json` all get 404, with the fixed body `not found`. `/healthz` answers `ok`.

Every answer carries these headers, also 400, 404, 405 and 503:

| Header | Value |
| --- | --- |
| `Content-Security-Policy` | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |
| `Cross-Origin-Opener-Policy` | `same-origin` |
| `Cross-Origin-Resource-Policy` | `same-origin` |
| `Permissions-Policy` | every powerful feature off: camera, microphone, geolocation, payment, USB and others |

The policy lets the site run only its own scripts and styles. It sends nothing to other sites, submits no form and cannot sit in a frame. HTML, JSON and other files that are not immutable get `Cache-Control: no-cache`, so a browser checks them on each visit. A client that accepts gzip gets the gzip copy, and every file with a gzip copy gets `Vary: Accept-Encoding`. Each copy has its own `ETag` from the file's SHA-256: the plain copy `"<sha256>"` and the gzip copy `"<sha256>-gzip"`. `If-None-Match` gets 304 only when it names the `ETag` of the copy that the server would send, or `*`. The comparison is weak, so `W/"<sha256>"` also matches.

### Limits

The server has these limits:

| Limit | Value | What happens |
| --- | --- | --- |
| Open connections | 256 | The server accepts no more until one closes. New connections wait in the kernel's queue. An idle or waiting connection also counts. |
| Requests in progress | 64 | More get 503 with `Retry-After: 5`. |
| Response bandwidth | 8 MiB/s for all answers together | Every answer that the server writes waits for its bytes: site files, 304, 400, 404, 405, 503 and `/healthz`. It counts the body, and the security headers plus 256 bytes for the other headers. A request whose client leaves while it waits gives its bytes back. |
| Request body | none | A request with a body gets 400 or 405, and the connection closes. |
| Header read time | 5 seconds | A slow client cannot hold a connection open without a request. |
| Request read time | 10 seconds | |
| Write time | 60 seconds | A slow reader cannot hold a connection for long. |
| Idle connection | 60 seconds | |
| Request headers | 16 KiB | A longer request line or header gets 431 from Go's HTTP server. |
| Log lines | 50 a second | The server counts the lines that it leaves out. It reports the count in one line, `requests not logged`, before the next line that it writes. |

These limits bound the server's memory, its log and its bandwidth. They do not keep a flood from making the site slow or unavailable. A client that holds 256 connections open delays everyone else. The spend limit bounds the cost of a flood.

Go's HTTP server answers some malformed requests itself, such as a path with a control character or a header over 16 KiB. Those requests never reach Nightwatch. The answers carry no site headers and no site file, and they fall outside the bandwidth cap and the log.

The server logs one JSON line for each request, within the budget above. The line holds the method, the path without the query, the status and the duration. Status 0 means that the client left before the answer. A path longer than 256 bytes is cut. The server never logs a header, a query or a client address. It drops the HTTP server's own error lines, because they name client addresses.

The server reads no secret and no environment variable.

## If an attacker controls the Sprite

Treat the public Sprite as hostile. Assume that someone can run code on it.

They can:

- Change what the site shows, or serve other pages and scripts from its URL.
- Replace the server with a program of their own, because `sprite-env` inside a Sprite registers its services.
- Answer `verify-site` with the right files and show other files to other visitors, by address, user agent, time or rate. So a clean check is evidence, not proof. A different body proves a change.
- Read what visitors send: paths, browser headers and whatever the Sprite proxy adds.
- Use the Sprite's CPU and bandwidth until its spend limit stops it.

They cannot, while the checks of the next section pass:

- Read a secret of yours. Nightwatch puts none on the Sprite, and the server reads no environment variable.
- Reach your installation, a connector, another Sprite or the internet. No connector, grant or Fly private network connection admits the Sprite, and its egress policy denies everything.
- Change the egress policy. The Sprites docs say that a Sprite cannot change its own policy.
- Change the expected hashes. They live in the site directory on your computer.
- Change the spend limit. Only organization admins and tokens with full access can.
- Stop you from making the URL private or destroying the Sprite. You do that with your own Fly account.

Whether a program inside a Sprite can change the Sprite's own URL setting was not checked on a live Sprite. The services docs say that only `sprite update`, `fly sprites config update` and the API's `url_settings` change it. Each of these needs a token, and the Sprite holds none. If it can, an attacker could make the URL public again after you make it private. Destroy the Sprite then. The [threat model](threat-model.md#if-the-public-replay-sprite-is-compromised) says how to notice an attack and stop it.

## Isolate the Sprite

Where you can, put the public replay in a Fly organization of its own, which holds only the public replay Sprite. Connectors and service grants belong to one organization, so nothing of your installation can then admit the Sprite. That follows from the docs but is not stated in them; see [Platform facts](#platform-facts). Create the organization in the Fly.io dashboard; this guide did not check the steps.

When the Sprite shares an organization with your installation, any label, connector policy or grant can open a path to it. Then the isolation rests on six conditions. Get evidence of each before the URL goes public. Check from your own computer, never from inside the Sprite. A program that controls the Sprite can lie about what it sees. Get the evidence again after every change to the organization's connectors, grants, labels or egress policies.

`nightwatch demo check-sprite` reads the evidence from the Sprites API. It only reads, and it runs nothing inside the Sprite:

```sh
SPRITES_TOKEN=... nightwatch demo check-sprite -sprite public-replay -org replay-org
```

`SPRITES_TOKEN` is an organization token of the organization that holds the Sprite, from the Fly.io dashboard. Keep it on your computer, and never put it on the Sprite. Each check ends as PASS, WARN or FAIL, and a FAIL makes the command exit with an error. Keep the URL private until every check passes.

Each condition needs explicit evidence. When the API does not give it, the check fails with a detail that starts with `unverified:`. That happens for a list that may have more pages, a policy that the check cannot read, a missing field, or a route that does not answer. A paging or truncation field in the connector list or the grant lists counts as a list with more pages, because the docs name no paging for these routes.

| Condition | Evidence | Check |
| --- | --- | --- |
| 1. No connector admits the Sprite, and none admits every Sprite | No connector has `allow_all`, a name prefix that matches the Sprite's name, or a label that the Sprite carries. In an organization that holds only this Sprite, no connector has a `sprite_count` above 0. A policy that names neither a name prefix nor labels, or that has a field that the docs do not name, passes only with a `sprite_count` of 0. The Sprite carries no label. | `connectors`, `labels` |
| 2. No grant opens another Sprite or service to it | No service grant names the Sprite as a caller or as a target, except the grant that the platform makes for a public URL (ID `url-public-...`, caller label `sprite_public_internet`, service `http`). The platform's discovery for the Sprite lists nothing that it may call, and its `service_grants_truncated` is `false`. | `service grants`, `discovery` |
| 3. No private network membership or destinations | No Fly private network connector admits the Sprite. That connection is outside the egress policy, so its destinations would be open to the Sprite whatever the policy says. | `private network` |
| 4. No access to installation services | Your installation's services are reachable only through its connectors, its private network connection, grants or the internet. Conditions 1, 2, 3 and 5 close each of them. | follows from the others |
| 5. Effective deny-all egress | The egress policy is exactly `{"rules":[{"domain":"*","action":"deny"}]}`: no allow rule, no address rule and no preset. | `egress policy` |
| 6. No secret, deploy or management credential in the Sprite | The Sprite runs only its `http` service, and no other service has a public URL. The `http` service shows its process: the program to run, and an environment that is empty, `null` or left out. The API leaves `env` out when the service sets no variable. The API shows no other place for secrets. Files inside the Sprite have no outside check; see below. | `services` |

The command also confirms the spend limit on the right Sprite in the right organization (`organization`, `spend limit`). It shows the URL setting (`url`). It warns when the organization holds other Sprites (`organization of its own`).

Files are the one part of condition 6 that no outside check sees. So start from a fresh Sprite, and copy only the binary and the archive onto it, as the steps below do. Never log in to Fly, GitHub or any other service inside the Sprite, and never pass a token to `fly sprites exec`. Before the URL goes public, nothing else has run on the Sprite. So you may look inside it once. This command prints only names: the names of the environment variables, then the names of the files in the home directory. It prints no value:

```sh
fly sprites exec -o replay-org -s public-replay -- sh -c 'awk "BEGIN { for (k in ENVIRON) print k }" | sort; ls -A ~'
```

Look for names such as `SPRITES_TOKEN`, `FLY_API_TOKEN` or `GITHUB_TOKEN`, and for any name with `TOKEN`, `KEY`, `SECRET` or `PASSWORD`. Do not print the values to check them; a value in your terminal or a log is a copy of the secret. Whether the Sprite's image has `awk` was not checked. After the URL goes public, trust only outside checks.

### Platform facts

Each fact below was checked against the Fly.io Sprites docs on 2026-12-30, unless it says "not checked".

- Connectors: `allow_all` admits every Sprite in the organization, also later ones. `name_prefix` admits each name that starts with it, so `dev` also matches `dev-2`. `sprite_labels` requires all its labels. `sprite_count` is the number of the organization's Sprites that the policy admits. Checked: [list connectors](https://docs.fly.io/sprites/api/2026-12-01/connectors/list-connectors.md), [connectors](https://docs.fly.io/sprites/sprites-2/connectors.md).
- A separate organization sets up its own connectors. Checked: [connectors](https://docs.fly.io/sprites/sprites-2/connectors.md). Service grants have the one scope `org`. Checked: [list service grants](https://docs.fly.io/sprites/api/2026-12-01/service-grants/list-service-grants.md). That nothing of one organization can admit a Sprite of another is inferred from these; no page says it as a rule.
- The Fly private network connection is governed only by its access policy and destinations, not by the egress policy. An organization has one such connection. No Sprite has access until the policy grants it. Checked: [Fly private network](https://docs.fly.io/sprites/sprites-2/fly-private-network.md).
- By default, Sprites cannot reach each other. A grant opens one service to Sprites with certain labels, and grants can also open lifecycle capabilities such as `sprite.exec`. Checked: [internal network](https://docs.fly.io/sprites/sprites-2/internal-network.md).
- `GET /v1/oauth/connections` names no paging: no query for a page, no continuation token and no `has_more`. Its `sprite_count` is optional. Its access policy has five fields: `allow_all`, `name_prefix`, `sprite_labels`, `allowed_endpoints` and `blocked_endpoints`; the endpoint lists limit what the connector may call. Checked: [list connectors](https://docs.fly.io/sprites/api/2026-12-01/connectors/list-connectors.md).
- `GET /v1/sprites/{name}/service-grants` lists the grants through which the Sprite may call (`source`) and through which others may call it (`target`). Both lists are required, and the route names no paging or truncation. Checked: [grants naming a Sprite](https://docs.fly.io/sprites/api/2026-12-01/service-grants/list-grants-naming-a-sprite.md).
- `GET /v1/sprites/{name}/discovery` gives the same view that `sprite-env discover` prints inside the Sprite. The docs call `discover` the source of truth for what a Sprite may reach. Its schema marks no field as required, also not `service_grants` and `service_grants_truncated`, and does not say when it cuts the list. Checked: [discover](https://docs.fly.io/sprites/api/2026-12-01/service-grants/discover-what-a-sprite-may-call.md).
- `GET /v1/sprites` requires `has_more` in its answer. Checked: [list Sprites](https://docs.fly.io/sprites/api/2026-12-01/sprites/list-sprites.md).
- `GET /v1/sprites/{name}` shows the organization, the labels, the URL settings, the services with their process, and the spend limit. A service's `process` holds `argv` or `shell`, and `env`. The docs allow `null` for `process` and for `env`, and mark none of their fields as required. The API has no field for secrets. Checked: [get a Sprite](https://docs.fly.io/sprites/api/2026-12-01/sprites/get-a-sprite.md).
- Whether the API answers `null` or leaves `env` out for a service with no environment variable: not checked on a live Sprite. check-sprite accepts `null` and an empty object, and fails a missing `env` as unverified.
- A deny-all egress policy is `{"rules":[{"domain":"*","action":"deny"}]}`. Only DNS, HTTP and HTTPS go through the policy proxy; everything else, QUIC too, is blocked unless an address rule allows it. The first rules cold-restart the Sprite. A Sprite cannot change its own policy: `sprite-env` gets `403 network_policy_read_only`. Checked: [egress policies](https://docs.fly.io/sprites/sprites-2/egress-policies.md).
- A spend limit applies to one Sprite. At the limit, the Sprite stops, and requests to its URLs get 503 "Sprite is unavailable". Only organization admins and tokens with full access can change it. Checked: [spend limits](https://docs.fly.io/sprites/sprites-2/spend-limits.md).
- Whether a program inside the Sprite can change its own URL setting or spend limit: not checked on a live Sprite. The docs name only token-holding routes for both.
- Whether a new Sprite holds any token or credential: not checked.
- Which user `exec` and services run as: not checked.
- Whether the Sprite proxy passes the server's headers through unchanged: not checked.

## Publish a site

The examples use the organization `replay-org` and the Sprite `public-replay`. Pick a name that no connector's name prefix matches. A name that starts with your app prefix, such as `nightwatch-replay`, could match a Nightwatch connector.

Each Sprites command below was checked against the Fly.io Sprites docs on 2026-12-30, unless it says otherwise. The pages are the [quickstart](https://docs.fly.io/sprites/quickstart.md), [services](https://docs.fly.io/sprites/concepts/services.md), [egress policies](https://docs.fly.io/sprites/sprites-2/egress-policies.md), [moving from Sprites 1](https://docs.fly.io/sprites/sprites-2/move-from-sprites-1.md), [connectors](https://docs.fly.io/sprites/sprites-2/connectors.md), [internal network](https://docs.fly.io/sprites/sprites-2/internal-network.md), [lifecycle](https://docs.fly.io/sprites/concepts/lifecycle.md) and [spend limits](https://docs.fly.io/sprites/sprites-2/spend-limits.md).

The steps are the pre-launch checklist. Run them in order, and stop at the first one that fails.

1. **Check the site on your computer.** Run the server and open `http://127.0.0.1:8080/` in a browser. Review every page. Review the data too: the counts, timestamps, identifiers, routes and kept traffic of the approved incident, as [What a replay reveals](#what-a-replay-reveals) lists. Stop here if the site comes from an installation with real data.

   ```sh
   nightwatch demo serve -site ./site -listen 127.0.0.1:8080
   ```

2. **Pack the site.** Note the release name that pack prints, such as `3f2a9c1b07d4`.

   ```sh
   nightwatch demo pack -site ./site -out ./site-3f2a9c1b07d4.tar
   ```

3. **Build the Linux binary.** Setup builds the Sprite binary the same way:

   ```sh
   GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o nightwatch-linux ./cmd/nightwatch
   ```

4. **Pick the organization.** Use an organization of its own where you can, as [Isolate the Sprite](#isolate-the-sprite) explains.

5. **Create a fresh Sprite with no labels.** Labels decide which connectors, grants and private network connections admit a Sprite, so give this one none:

   ```sh
   fly sprites create -o replay-org public-replay --skip-console
   ```

6. **Set a spend limit.** This sets $10 for the month, and the second command shows it:

   ```sh
   fly sprites spend-limit set public-replay 10
   fly sprites spend-limit public-replay
   ```

   The docs show these commands without `-o`. Step 10 confirms the limit on the Sprite of the right organization.

7. **Deny all egress.** A single deny rule cuts the Sprite off from the internet. The first rules restart the Sprite, so flyctl asks you to confirm; `--yes` confirms when you run it from a script.

   ```sh
   echo '{"rules":[{"domain":"*","action":"deny"}]}' | fly sprites network-policy set -o replay-org -s public-replay --file - --yes
   fly sprites network-policy show -o replay-org -s public-replay
   ```

   Step 10 reads the stored policy back.

8. **Copy the binary and the archive into a new release directory.** Pushed files belong to root, and `exec` runs as the user `sprite`. So the commands copy from `/tmp`, and `sudo` removes the pushed files. `mkdir` without `-p` refuses a release directory that exists already:

   ```sh
   fly sprites file push -o replay-org -s public-replay ./nightwatch-linux /tmp/nightwatch
   fly sprites file push -o replay-org -s public-replay ./site-3f2a9c1b07d4.tar /tmp/site.tar
   fly sprites exec -o replay-org -s public-replay -- sh -lc \
     'set -e; d=~/replay/3f2a9c1b07d4; mkdir -p ~/replay; mkdir "$d" "$d/site"; tar -xf /tmp/site.tar -C "$d/site"; install -m 0755 /tmp/nightwatch "$d/nightwatch"; sudo -n rm -f /tmp/site.tar /tmp/nightwatch; cd "$d" && pwd'
   ```

   The last command prints the release directory, such as `/home/sprite/replay/3f2a9c1b07d4`. The next step uses it.

9. **Run the server as the Sprite's `http` service.** The `http` service answers at the Sprite's own URL. It must listen on the declared port on all addresses, which `:8080` does. Services start again on every wake. Pass no environment variable.

   ```sh
   fly sprites services register -o replay-org public-replay http \
     --port 8080 --protocol http --restart always -- \
     /home/sprite/replay/3f2a9c1b07d4/nightwatch demo serve -site /home/sprite/replay/3f2a9c1b07d4/site -listen :8080
   ```

   Use the directory that step 8 printed. If the service cannot read the directory, the server refuses to start, and the URL serves nothing. `fly sprites services status -o replay-org public-replay http` shows the command and whether it runs.

10. **Check the isolation.** Run `nightwatch demo check-sprite` from your computer, as [Isolate the Sprite](#isolate-the-sprite) shows. Every check must pass; `url` shows that the URL is still private. If a check fails, fix it and run the check again. Do not go on while any check fails.

11. **Make only this URL public.** Each Sprite URL starts private. Making `http` public opens no other service. Register no other service on this Sprite.

    ```sh
    fly sprites config update -o replay-org public-replay --url-auth public
    fly sprites info -o replay-org public-replay
    ```

    `fly sprites info` shows the URL setting, the labels and the URL, such as `https://public-replay-abcd.sprites.app/`. A public URL is itself a service grant: the platform adds one with an ID that starts with `url-public-`, the caller label `sprite_public_internet` and the service `http`. Run the check again. Now `url` says public, and `service grants` names only that grant.

12. **Check it from outside.** Run `verify-site` against the URL from your computer, then from a schedule on another machine. Open the site in a browser on another network, such as a phone on mobile data, and compare it with step 1. See the next section.

13. **Check again after changes.** Run `check-sprite` again after every change to the organization's connectors, grants, labels or egress policies.

By default, a Sprite goes to sleep after 30 seconds with nothing using it. A request to its URL wakes it. With an egress policy, some hosts stop the Sprite instead of suspending it; see [the connectors guide](connectors.md#egress-policy). Then the server starts again on the next wake, and it reads and checks the whole site again. A request waits up to 60 seconds for the service to listen.

To publish a new site, run steps 1, 2, 8 and 9 with the new release name, then steps 10 and 12. The old release stays in its own directory until you delete it. The docs do not say whether a second register replaces the old service; this was not checked. If a file is wrong, the server refuses to start, and the site stays down until you fix it.

## Check the site from outside

`verify-site` compares the public site with the site directory on your computer:

```sh
nightwatch demo verify-site -site ./site -url https://public-replay-abcd.sprites.app
```

It loads and checks the local site first. Then it fetches every path of `site.json` twice: as itself, with the user agent `nightwatch-verify-site`, and as a common desktop browser. Each time it fetches the path plain, and once more with gzip when the server keeps a gzip copy. Each answer must match the manifest on its own, so the two clients must also match each other. A server that answers browsers otherwise shows itself in lines that start with `browser:`.

On each answer it checks the status and the SHA-256 of the body. It checks `Content-Type`, `Cache-Control`, `ETag`, `Content-Encoding`, `Vary` and the security headers, on the plain and the gzip copy alike. It refuses every header that changes what a browser does: `Refresh`, `Set-Cookie`, `Set-Cookie2`, `Link`, `Content-Disposition`, `Clear-Site-Data`, `Service-Worker-Allowed`, `Content-Security-Policy-Report-Only`, `Report-To`, `Reporting-Endpoints`, `NEL`, any `Access-Control-` header, and `Location` outside a redirect. A redirect fails anyway. The server never sends an informational answer, so a 1xx answer before the final answer is a difference too. An example is 103 Early Hints, whose `Link` header can make a browser preload a script.

It also fetches paths that must answer 404. Valid paths come first. They are the detector's operator routes such as `/v1/incidents`, `/sign-in` and `/sign-out`, the detector's own scripts and stylesheets, `/protection`, `/coverage`, `/protection.json`, `/live.json/` and `/cases/NW-1/live.json`, `/site.json` and directory paths such as `/assets/`. It skips one that the manifest lists. Each must answer 404 with the security headers, `Content-Type: text/plain; charset=utf-8`, `Cache-Control: no-store` and the server's fixed body. Then come four malformed paths, such as `/%2e%2e/%2e%2e/etc/passwd` and `//etc/passwd`. A proxy may refuse those with 400 before the server sees them, so 400 passes there and nowhere else. Such a 400 carries none of the server's headers, but it must still carry no header that changes what a browser does, and its body must fit in 64 KiB. It sends each path byte for byte.

A line names the path, the header and the kind of difference. It never quotes a value from the remote site: no header value, no cookie, no redirect destination and no text of an error that net/http reports. A line may show the expected value, which comes from your site directory.

It sends only GET requests, uses https only, uses no proxy and follows no redirect. Each request has a 30-second limit, and `-timeout` limits the whole check (default 5 minutes). It reads at most 64 KiB of the headers of an answer. It accepts at most 4 informational answers before one final answer, with at most 64 KiB of headers in all. It reads at most the expected size of each plain body. Of a gzip body, it reads at most the file's size, an eighth more and 1 KiB. Of a probe body, it reads at most 64 KiB. It holds at most 500 differences, each cut to 512 bytes, and 128 KiB of them in all. At either bound it stops and says so. It prints one line for each difference and exits with an error when there is any:

```text
/live: the body has SHA-256 06ae4abb8bb1f09b, want 5b9a2c2980d022b0
/live: browser: the body has SHA-256 06ae4abb8bb1f09b, want 5b9a2c2980d022b0
/sign-in: status 400, want 404
/sign-in: browser: status 400, want 404
nightwatch: demo verify-site: 4 differences; the public site is not the one in ./site
```

It needs no token and holds no secret. Run it after each publish, and from a schedule on another machine, such as every 15 minutes from cron. Alert on a non-zero exit. A clean run is evidence, not proof. A server that an attacker controls can recognize the checker by its address and answer it correctly. Look at the site in a browser on another network from time to time too. The check assumes that the Sprite proxy passes the server's headers through unchanged; that was not checked against a live Sprite.

## Shut the site down

Each step uses your Fly account from your own computer. Nightwatch puts no Fly or Sprites token on the Sprite.

At once, make the URL private again. The server keeps running, but public requests no longer reach it:

```sh
fly sprites config update -o replay-org public-replay --url-auth sprite
```

For good, destroy the Sprite. `fly` asks before it acts, and the deletion is permanent:

```sh
fly sprites destroy -o replay-org public-replay
```

The spend limit is a third stop. At the limit, the Sprite stops. Its URL answers 503 until the month ends or you raise the limit. You can also set the limit in the Fly.io dashboard, on the Sprite's page. Changing the URL setting in the dashboard was not checked.

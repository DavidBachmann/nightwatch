# Run Nightwatch day to day

This page shows how to read cases, check that Nightwatch still sees your app, and manage watches and test pages. It assumes that you [deployed Nightwatch](deploy.md) and [connected an app](deploy.md#connect-your-app).

## Open the case page

```sh
nightwatch open
```

The command connects to your Detector, opens the list of cases in your browser and stays until you press Ctrl-C. `nightwatch open NW-42` opens one case. The page asks for the operator token: paste it and choose Sign in. Setup saved the token in `${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/<prefix>.operator-token`, and the command prints that path.

The case links in emails point to `http://localhost:18081`. They work only on your computer, and only while `nightwatch open` runs. If another program uses port 18081, the command says so and opens the page on another port. The links in emails then lead to that other program.

A session lasts 12 hours, and a restart of the Detector ends it. After 10 wrong tokens in one minute, the page refuses every token until that minute is over.

The other `nightwatch` commands on this page need no preparation. Each one reads the saved token, starts `fly proxy` on a free port, and stops it at the end. `fly` must be installed and logged in.

### More than one deployment

Inside the checkout that set up a deployment, the commands use that deployment. Elsewhere, they use the only saved token. If your computer has several, they stop and list the prefixes. Choose one:

```sh
NIGHTWATCH_APP_PREFIX=acme nightwatch coverage
```

The variable wins over the checkout.

### Connect by hand

You need this to call the API yourself, to use a token from a secret manager, or to keep one proxy for many commands. Start the proxy in its own terminal, and leave it running:

```sh
fly proxy 18081:8081 -a nightwatch-detector
```

Then set the token without printing it:

```sh
export NIGHTWATCH_TOKEN="$(cat "${XDG_CONFIG_HOME:-$HOME/.config}/nightwatch/nightwatch.operator-token")"
```

| Variable | Effect |
| --- | --- |
| `NIGHTWATCH_TOKEN` | Replaces the saved token. The commands then start no proxy. |
| `NIGHTWATCH_URL` | The address of the Detector, `http://localhost:18081` by default with `NIGHTWATCH_TOKEN`. The commands start no proxy. |

With `NIGHTWATCH_URL` alone, the commands use the saved token, but only for an address on your computer. For any other address, set `NIGHTWATCH_TOKEN` too. After a change of the token, run `unset NIGHTWATCH_TOKEN` or set it again, because the old value wins over the new file.

## The overview

The overview, at `http://localhost:18081/` while `nightwatch open` runs, answers two questions: can Nightwatch see right now, and does anything need a person?

| Color | Meaning |
| --- | --- |
| Green | Healthy |
| Amber | Nightwatch cannot fully see |
| Red | A person must act |
| Grey | A case is open and the Detector still checks it |

The cards show the feed, the comparison with earlier days, the last page and the investigator's last answer. The open cases are below them. Reload the page for newer data.

## Cases

A case page shows what happened, the page that went out, the investigator's findings and the evidence behind each one. While the case is open, the page updates every two seconds. When the Detector stops answering, it says "Not current" with the time of the last update.

You can act on the page or in a terminal:

| Action | Command | Effect |
| --- | --- | --- |
| Acknowledge | `nightwatch acknowledge NW-42` | Records that you saw the case. The investigation goes on. |
| Resolve | `nightwatch resolve NW-42 -reason "..."` | Closes the case, with a reason of up to 500 characters |

`nightwatch incidents` lists the cases, and `nightwatch inspect NW-42` shows one. `-markdown` prints the case file.

When you resolve a case, the Detector emails its case file to the Resend recipients. To read cases on any device while they are open, turn on an [archive](archive.md). Without a `resend` section in the notifier config, nobody gets case files. The case file of a watch needs [its own approval](#case-files).

The audit log records each action. It names `web-ui` for the page and `operator` for the command, unless you pass `-by` with your name.

## Coverage

**An empty case list does not prove that nothing happened.** Check what the Detector sees at `http://localhost:18081/coverage`, or with:

```sh
nightwatch coverage
```

| Feed state | Meaning |
| --- | --- |
| Waiting for first verified request | The Detector has not yet stored a request and read it back. |
| Receiving requests | A valid request arrived in the last 10 minutes. |
| Connected, activity unverified | No valid request arrived in the last 10 minutes. The app may be quiet, or it may have stopped logging. |
| Coverage impaired | The stream disconnected, its last check is too old, or a gap is open. |
| Watch missing required fields | Lines arrive without the fields that your mapping names. |

Coverage also lists each gap with the lines it lost, and the last page. It shows the [comparison with earlier days](usual.md) and the [health of each watch](#check-that-a-watch-can-still-see-a-match). A healthy feed is not enough: a feed can receive requests that a watch cannot match.

## Protection

`http://localhost:18081/protection` lists every question that Nightwatch keeps asking, such as "Does a credential make far more requests than usual?". It shows which ones it can answer with your logs. Each row says whether the check pages, only observes or is off, and whether its evidence is there:

| Evidence | Meaning |
| --- | --- |
| `sufficient` | Every input is there. |
| `learning` | The check does not have three usable earlier windows yet. |
| `degraded` | A connected source lost something, such as the caller's identity. Look at it. |
| `unavailable` | You did not connect a source that the check needs. This is not a failure. |
| `unknown` | The Detector cannot tell. The row says why. |

Select a row to see the missing part and what would improve it.

### Sign-in protection

Sign-in protection has four stages. Each one needs the stages before it:

| Stage | What you connect | What you get |
| --- | --- | --- |
| 1 | Logs with [the sign-in route](usual.md#failed-sign-ins) and reliable outcomes | Failed sign-in detection |
| 2 | [Session starts and later requests](usual.md#follow-the-sessions), with references instead of tokens | Session investigation |
| 3 | Row counts and, where available, references to the returned records | What each session read |
| 4 | [An integration with your app](contain.md) | End a session after your approval |

Each row names its state, what is missing and the next step.

## Watches

A watch opens a case when one exact operation happens in your app. [Write your own scenario](scenarios.md) explains the file. This section covers a watch that you have.

```sh
nightwatch watch add watch.json
nightwatch watch test W-1
nightwatch watch enable W-1
```

1. `watch add` shows what the watch matches, and asks before it adds it. A file from `nightwatch investigate -save-watch` also needs `-app my-api -environment production`. The watch starts in observe-only mode: a match opens a case, and nothing pages. Requests from before the watch never match.
2. `watch test` sends a test page and waits for the delivery receipt. `-route` picks a channel other than the one in the file.
3. `watch enable` turns paging on. It needs an accepted test page on the current route. Only a match after this step pages, and once per case.

| Command | Effect |
| --- | --- |
| `nightwatch watch list` | Shows each watch, its mode, its warnings and what waits |
| `nightwatch watch observe W-1` | Back to observe-only |
| `nightwatch watch pause W-1` | Stops matching. The data stays. |
| `nightwatch watch disconnect W-1` | Stops the watch for good, and cancels the messages that wait |

### When the recipients change

Your approval covers only the recipients that the test page reached. **When you change them, the watch stops paging.** A change is, for example, another Resend `to` list, another Slack channel or another request of your own channel. Its pages wait, private. The Notifier refuses a page to changed recipients when it is sent. The Detector also asks when it starts and every 6 hours, so you can hear about a change before a case needs the page. After it notices a change, `nightwatch watch list` and `nightwatch coverage` show a delivery warning. The Detector also sends one notice through the primary route. The notice names the watches and the commands that repair them.

To repair a watch, test it and enable it again:

```sh
nightwatch watch test W-1
nightwatch watch enable W-1
```

If messages wait, `watch enable` shows how many of each kind, and where they would go. It then asks whether the new recipients may get them. They can hold facts from before these recipients were approved.

| Choice | Effect |
| --- | --- |
| No, or `-keep-private` | Future pages go out. The waiting messages stay private until you release them. |
| `-release` | The waiting messages go out now. |

To release them later, name the kinds: `nightwatch watch release W-1 -pages -case-files -notices`. A release sends only what a current approval covers. A case that is still open pages the new recipients at its next match.

The built-in checks need no test page. They always page the recipients in the notifier config.

The notifier does not start when its key file `recipient-key` has the wrong size. Delete that file from its `state_dir` on the notifier Sprite, and start the notifier again. Every enabled watch then needs a new test page.

### Case files

A case file holds more than a page. This section is about the one that goes out by email. With an [archive](archive.md), every case also goes to your own storage as soon as it opens, without an approval.

For a watch that pages by email, `watch enable` also approves the case files. For a watch that uses another channel, or only observes, approve the email recipients on their own:

```sh
nightwatch watch test W-1 -route resend
nightwatch watch case-files W-1
```

Until then, the watch's emailed case files wait. This command never sends a waiting page.

### Check that a watch can still see a match

A watch for one key works only while your logs name the caller. If a release stops logging it, the watch goes blind, although the feed looks healthy. So the Detector looks at the last 20 requests to the watch's operation, and counts those without a caller. It counts only requests with the outcome that the watch looks for.

| State in `nightwatch coverage` | When | Notice |
| --- | --- | --- |
| ok | Every one of the last 20 names a caller | |
| gap | At least one does not | None. Check coverage for it. |
| degraded | 10 or more do not. The watch cannot reliably see a match. | One notice, if the watch is enabled |
| unknown | No such request arrived yet | |

A degraded watch recovers when 2 or fewer of the last 20 lack a caller. One more notice then says so. The gap stays open until all 20 name a caller.

When you see a gap, check the authentication logging of your app. Requests that arrived without a caller stay unknown: Nightwatch cannot tell later whether the watched key made them. A watch for any caller (`route_only`) never has a gap.

These notices go to the watch's approved recipients. They wait like its pages when the recipients change. Under a new approval with `-keep-private`, a notice counts only requests from after the approval.

The `watch_health` section of `deploy/detector.json` changes the counts. These are the defaults:

```json
"watch_health": {"window": 20, "degraded_missing": 10, "recovered_missing": 2}
```

`window` is 2 to 1000. `degraded_missing` is at most `window`, and `recovered_missing` is below `degraded_missing`.

## Send a test page

```sh
nightwatch test-page
```

The command prints where the primary route sends. It then sends one fixed text and waits up to three minutes for the delivery receipt. It opens no case and starts no investigation. While one test page is pending, a second request returns that page.

The receipt proves that the provider accepted the message. It does not prove that anyone read it. This test also approves nothing for a watch: use `nightwatch watch test` for that.

## Follow one credential live

`http://localhost:18081/live` shows one key on one operation, and updates every two seconds. Name the key in the `live` section of `deploy/detector.json`, and run `nightwatch setup`:

```json
"live": {"feed": "my-api", "operation": "GET /v1/records", "credential_ref": "key_reports", "display_name": "Reports key"}
```

| Setting | Meaning |
| --- | --- |
| `feed` | The name of a paired feed |
| `operation` | The method and the route |
| `credential_ref` | The key, as your logs name it |
| `display_name` | Optional. The name on the page |

The large number counts the key's requests in the current window. The bars show its successful requests in the same window of the seven earlier days, and in the current one. The dashed line is the [usual count](usual.md), and the dotted line is the limit that opens a case. A hollow bar does not set the usual count. A dashed outline is a window without data.

When requests get no 2xx answer, the page says how many and with which status. After you revoke a key, this is where you see that your app refuses it.

When such a case opens, the page shows it without a reload: the page that goes out, the investigator's queries, the check for job receipts and the resolution. It shows cases of failed sign-ins on the same feed too. A resolved case stays for five minutes.

The page shows counts, the operation, the key's name and evidence IDs. For failed sign-ins, it also shows session and account references. It never shows a log line, a token, an IP address or a request ID.

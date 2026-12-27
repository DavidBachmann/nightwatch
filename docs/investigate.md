# Investigate a log export

`nightwatch investigate` reads a log export on your computer and answers one question: what changed in a time window, compared with the same time on earlier days? It needs no account, no network and no model. Nothing leaves your computer, and nothing pages.

```sh
nightwatch investigate ./api.jsonl
```

## What it reads

The file holds one JSON object per line. Nightwatch accepts three line shapes:

- the app's own JSON line, such as a structured request log;
- Fly's log stream envelope, with the app's line as a JSON string in `message`;
- a Loki export that merges Fly's fields into the app's fields.

It rejects a line that mixes flat dotted keys with nested objects. Other log stores need their own adapter, and none exists yet.

A mapping names the input path for each field. `time`, `method`, `status` and a route are required. The route is either a route template that the app logs, or a raw URL that Nightwatch matches to approved templates. `request_id`, `credential_ref`, `integration_ref`, `tenant_ref`, `rows` and `record_refs` are optional. Without `-mapping`, Nightwatch proposes a mapping from the file, and you approve it.

## The first run

The first answer takes three questions:

1. **Are the request IDs unique** across restarts and workers? Answer yes only if the producer guarantees it, as with a UUID. Most frameworks count requests per process, so the default answer is unsure.
2. **Which window?** Press Enter for the latest day in the file, or type a date and times, such as `2026-12-28 03:30-04:00`. Times are UTC unless you pass `-local`. Nightwatch never uses your computer's date.
3. **Compare routes locally?** Nightwatch builds the case.

A case leads with the strongest observed fact: your `-focus`, or an operation that is new in the window. Next, it leads with a credential that the earlier dates do not show on a known operation. It calls that credential new only when every earlier success on the operation names a credential. It compares the window with the same clock interval on the seven earlier dates in the file. A date without observations is unknown, not zero. A window that the file covers only in part is marked so. With fewer than three fully observed earlier dates, the case makes no novelty claim.

After the case, Nightwatch lists the operations in the window with their counts. Type a number to lead the case with one of them, for example the export that you want to check, even when the file holds no earlier days. Nightwatch investigates the same checked data again, so you retype nothing and approve nothing twice. Then it offers two actions: save the private request list, or preview the watch for this operation. The watch preview can save the rule and its mapping together.

Nightwatch also asks about identity fields, one at a time. "Which customers appear?" counts tenants only if you confirm that the app sets that field after it authenticates the request. A yes reads the file again and shows the case again. No field is trusted without its own yes.

If the input closes before an answer, Nightwatch stops. It never takes a default for a closed input, and it writes no file after that point. If the file changes before an identity approval, Nightwatch keeps the first case on screen, writes nothing, and shows a preview of the new file.

## Requests and completion lines

A count is in requests only when you confirmed that request IDs are unique and every line in that count has an ID. Otherwise it is in completion lines, because two lines may be one request. With unsure IDs, a line that repeats an earlier ID counts again, and the case warns about possible duplicates. The unit appears in every view, and the built-in check fails a case whose unit does not match the rule.

## Logs with raw URLs

Stock request logs often hold the raw URL, with path values and a query string. Nightwatch then needs the route templates that the app serves. It suggests templates from the whole file, with placeholders such as `:param1` for every part that looks like a value. Review them: a value made only of letters, such as a user name, can stay in a template. Press Enter to approve them, or type your own. If lines still match no template, Nightwatch shows how many and lets you add one. It keeps only the matched template, never the path or the query.

In scripts, pass the templates with `-routes`.

## What a case says

Every number in a case is a fact with an evidence ID. Nightwatch checks each fact against the stored observations before it prints anything.

A case never says who operated a credential. Without approval records, approval is unknown. It counts returned records only when the logs list them. It ends with one next action and a three-sentence summary for the rest of the team, with no internal IDs.

## Files you can ask for

| Flag | File |
| --- | --- |
| `-markdown FILE` | The case as Markdown. |
| `-reconcile FILE` | A private list for the headline requests: request IDs and times when the IDs are unique, otherwise time ranges and counts. You decide whom to share it with. |
| `-save-watch FILE` | The proposed watch rule, in observe-only mode. It pages nobody. Add it to Watchman with `nightwatch watch add`, as the [deploy guide](deploy.md#watch-for-this-again) explains. Watchman sees requests only from a paired log feed. |
| `-save-mapping FILE` | The approved mapping: field paths and rules, never values. |

All files are written with mode 0600.

## Scripted runs

With `-json`, or when the input is not a terminal, Nightwatch asks nothing. Pass the answers as flags: `-date`, `-from` and `-to` for the window, `-ids yes|no|unsure`, `-trust` for identity fields, `-routes` for raw URLs and `-source` to name the app. Without a window, it stops and lists the dates that the file holds.

## Privacy

Nightwatch reads only the mapped paths and Fly's app name, instance, region and timestamp. It keeps only values that pass validation. Errors and counts name a line and a field, never a value. Headers, query strings, bodies, IP addresses and free text never enter Nightwatch.

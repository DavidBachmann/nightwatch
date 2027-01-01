# Investigate a log export

`nightwatch investigate` reads a log export on your computer and answers one question: what changed in a time window, compared with the same time on earlier days? It needs no account, no network and no model. Nothing leaves your computer, and nothing pages.

```sh
nightwatch investigate ./api.jsonl
```

## What it reads

The file holds one JSON object per line, or a stream of indented objects, as `fly logs --json` writes. Nightwatch accepts four shapes:

- the app's own JSON line, such as a structured request log;
- Fly's log stream envelope, with the app's line as a JSON string in `message`;
- a Loki export that merges Fly's fields into the app's fields;
- the output of `fly logs -a APP --no-tail --json`, with the app's line as a JSON string in `message`. Nightwatch reads only its `message`, `timestamp`, `instance` and `region`, never `meta`.

`fly logs` returns only recent lines, 100 by default. Its output usually holds no earlier days, so the case makes no novelty claim. A deployed Nightwatch gets the earlier days of an app from [`nightwatch connect`](deploy.md#connect-your-app). It asks the same questions about the fields. The output names no app, so pass `-source` to name it.

In a stream, a broken or oversize object counts as one rejected line, and reading goes on at the next line that starts with `{`. Nightwatch rejects a line that mixes flat dotted keys with nested objects. Other log stores need their own adapter, and none exists yet.

A mapping names the input path for each field. `time`, `method`, `status` and a route are required. The route is either a route template that the app logs, or a raw URL that Nightwatch matches to approved templates. `request_id`, `credential_ref`, `integration_ref`, `tenant_ref`, `caller_region`, `rows` and `record_refs` are optional. `caller_region` names a field with the region where the request came in, such as the value of the `Fly-Region` header. Without it, Nightwatch knows only the region of your app's Machine. Without `-mapping`, Nightwatch proposes a mapping from the file, and you approve it.

## The first run

The first answer takes three questions:

1. **Are the request IDs unique** across restarts and workers? Answer yes only if the producer guarantees it, as with a UUID. Most frameworks count requests per process, so the default answer is unsure.
2. **Which window?** Press Enter for the latest day in the file, or type a date and times, such as `2026-12-28 03:30-04:00`. Times are UTC unless you pass `-local`. Nightwatch never uses your computer's date.
3. **Compare routes locally?** Nightwatch builds the case.

A case leads with the strongest observed fact: your `-focus`, or an operation that is new in the window. Next, it leads with a credential that the earlier dates do not show on a known operation. Nightwatch compares each credential on each route, so a second credential stands out even when the usual credential makes most of the requests on that route. The case keeps the route's total and shows the split: the requests of the new credential, and those of credentials that the earlier dates show on the route. Its request list and its watch cover the new credential only. When several pairs of route and credential qualify, the pair with the most successful requests leads. The case calls that credential new only when every earlier success on the route names a credential. Otherwise it shows how many earlier successes name no credential.

The case compares the window with the same clock interval on the seven earlier dates in the file. A date without observations is unknown, not zero. A window that the file covers only in part is marked so. With fewer than three fully observed earlier dates, the case makes no novelty claim.

Right after the case, Nightwatch lists the operations in the window with their counts, most first and ten at a time. Type `m` to see the next ten. A number stays with its operation on every page, so you can type any number that you have seen. Type a number to lead the case with that operation, for example the export that you want to check, even when the file holds no earlier days. Press Enter to keep the case. A window with one operation still gets the list when no operation leads the case, because only a case led by an operation has a request list and a watch. Nightwatch investigates the same checked data again, so it reads no file, and you retype nothing and approve nothing twice.

Then Nightwatch asks about identity fields, one at a time. "Which customers appear?" counts tenants only if you confirm that the app sets that field after it authenticates the request. A yes reads the file again and shows the case again, led by the operation that you chose. No field is trusted without its own yes.

Last, Nightwatch offers two actions: save the private request list, or preview the watch for the operation that leads the case. The watch preview can save the rule and its mapping together. A case led by a whole route still compares the credentials on it. When the earlier dates do not show one of them on the route, the case shows the split, and the actions also offer `b`. It leads the case with that credential on the route, so the request list and the watch cover its requests only.

If the input closes before an answer, Nightwatch stops. It never takes a default for a closed input, and it writes no file after that point. If the file changes before an identity approval, Nightwatch keeps the first case on screen, writes nothing, and shows a preview of the new file.

## Requests and completion lines

A count is in requests only when you confirmed that request IDs are unique and every line in that count has an ID. Otherwise it is in completion lines, because two lines may be one request. With unsure IDs, a line that repeats an earlier ID counts again, and the case warns about possible duplicates. The unit appears in every view, and the built-in check fails a case whose unit does not match the rule.

## Logs with raw URLs

Stock request logs often hold the raw URL, with path values and a query string. Nightwatch then needs the route templates that the app serves. It suggests templates from the whole file, with placeholders such as `:param1` for every part that looks like a value. Review them: a value made only of letters, such as a user name, can stay in a template. Press Enter to approve them, or type your own. A template that may keep a customer value, such as the only customer slug in the file, needs its own yes, and no is the default. After a no, Nightwatch offers the same template with a placeholder in place of each such part, so its lines still match. If lines still match no template, Nightwatch shows how many and lets you add one. It keeps only the matched template, never the path or the query.

In scripts, pass the templates with `-routes`.

## Routes outside the mapping

When the mapping lists approved routes, a line on another route is counted and never kept. The preview counts it under "Not counted".

An app can log a raw path in its route template field by mistake. Examples are `/v1/acme/guests`, `/v1/:acme/guests` and `/v1/{acme}/guests` beside the approved `/v1/:tenant/guests`. Such a route fits an approved template but holds another segment where the template has a placeholder. The route field carried a value. Nightwatch counts such a line "with a value in the route field" and never shows or keeps its route. The app should log the template there.

In a terminal, Nightwatch proposes templates for the other lines of a route template field. A proposal holds only the words and placeholders of the approved templates. When the app logged such a template itself, Nightwatch proposes it, and approving it makes its lines count. Otherwise the proposal has a placeholder such as `:param1` for each part that no approved template holds. That includes a placeholder name that no approved template uses, because a misconfigured field can log a tenant as `:acme`. To keep such a name, type the template. Type a number to approve a proposal, or type the template that the app logs. Nightwatch reads the file again after each addition. Save the mapping with `-save-mapping`, then run [`nightwatch connect`](deploy.md#connect-your-app) with `-mapping`.

## What a case says

Every number in a case is a fact with an evidence ID. Nightwatch checks each fact against the stored observations before it prints anything.

A case never says who operated a credential. Without approval records, approval is unknown. It counts returned records only when the logs list them. It ends with one next action and a three-sentence summary for the rest of the team, with no internal IDs.

When the logs list record refs, the case also compares how many distinct records each credential read on each route. It leads with a breadth change when the window holds at least 50 distinct records and at least 5 times the median of the earlier dates, even when the number of requests stays the same. It needs at least three earlier dates that are fully observed. It compares only when every successful request in those windows lists its refs. When some do not, but the refs in the window still reach 50, the case says how many requests lack refs and that the logs cannot support the comparison. It then makes no claim. An approved job, such as an indexer, can also read many records, so the case asks for review and names no cause. The case prints counts only, never a record ref.

## Files you can ask for

| Flag | File |
| --- | --- |
| `-markdown FILE` | The case as Markdown. |
| `-reconcile FILE` | A private list for the headline requests: request IDs and times when the IDs are unique, otherwise time ranges and counts. You decide whom to share it with. |
| `-save-watch FILE` | The proposed watch rule, in observe-only mode. It pages nobody. Add it to the detector with `nightwatch watch add`, as [Write your own scenario](scenarios.md#check-add-test-and-enable) explains. The detector sees requests only from a paired log feed. |
| `-save-mapping FILE` | The approved mapping: field paths and rules, never values. |

All files are written with mode 0600.

## Scripted runs

With `-json`, or when the input is not a terminal, Nightwatch asks nothing. Pass the answers as flags: `-date`, `-from` and `-to` for the window, `-ids yes|no|unsure`, `-trust` for identity fields, `-routes` for raw URLs and `-source` to name the app. Without a window, it stops and lists the dates that the file holds.

## Privacy

Nightwatch reads only the mapped paths and Fly's app name, instance, region and timestamp. It keeps only values that pass validation. Errors and counts name a line and a field, never a value. Headers, query strings, bodies, IP addresses and free text never enter Nightwatch.

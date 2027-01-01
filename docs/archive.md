# Keep cases in your own document storage

Most people don't need this page. The case page is private and opens only on the computer that runs [`nightwatch open`](operate.md#open-the-case-page), and the alert already says what happened.

Turn on an **archive** when you, or someone else who gets the alerts, want to read the whole case on any device. Nightwatch then keeps one PDF for each case in a storage that you choose, and each alert links to it. [Box](https://www.box.com) is ready to use. You can [describe any other storage](#your-own-storage) in the config.

## What you get

- **One PDF for each case.** The first page says what happened, what the investigator found and what to do next. The rest holds what it could not establish, its queries with their answers, your actions and the timeline.
- **One link that stays the same.** Nightwatch replaces the file when the case changes: after the findings, an acknowledgement, a response or the resolution.
- **A link in every alert.** The first alert goes out before the file exists, so it links to the folder. The update links to the file.
- **A weekly report.** One PDF, replaced every Monday soon after 00:00 UTC. It says what Nightwatch saw, what it did and what needs you. The first one arrives when you turn the archive on, so it also shows that the upload works.

An alert never waits for the storage. If the storage is down, the alert goes out on time, and the upload tries again until it works.

You can read a case in the archive, but you can't act on it there. To acknowledge a case or approve an action, open the case page on your computer with `nightwatch open`.

## Set up Box

1. In Box, create a folder, such as `Nightwatch`. Its address ends in a number, such as `https://app.box.com/folder/123456789`.
2. In your Nightwatch checkout, run this command with that number:

   ```sh
   nightwatch archive add box -folder 123456789
   ```

3. Say yes to run setup. It shows the link that connects Box in the Sprites dashboard. Sign in to Box there, and give access to the label `nightwatch-notifier` alone.
4. In Box, invite each person who gets the alerts to the folder, as a viewer. Each of them needs a Box account of their own. The links grant no access.

A few minutes after setup, the weekly report is in the folder.

**The connector reaches the whole Box account,** because Box offers no access to a single folder. Nightwatch writes only to your folder and only to files that it created. But someone who takes over the notifier Sprite could read and change every file in that account. So use an account that holds nothing else.

**Box ends an unused connection after 60 days.** The weekly report uses it every week. If you turn the report off and no case opens for that long, the next upload fails. The case page and the logs then ask you to connect Box again, and the upload goes on within an hour after you do.

## What the files hold

A PDF holds the real names from the case: callers, accounts, sessions and routes. It holds no raw logs and no keys. Everyone who can open the folder can read every case, so choose the folder's members with care. Nightwatch never shares a file and never deletes one. How long to keep them is your decision.

A case goes to the archive as soon as it opens. That includes a case whose [emailed case file](operate.md#case-files) still waits for an approval of its recipients, because you chose the folder in the config yourself.

After an approved action, the file follows its effect for 7 days. A change, such as a revoked key that works again, can take 15 minutes to reach the file.

## Change it or turn it off

| To | Do this |
| --- | --- |
| Stop the weekly report | Add `"weekly_report": false` to the `archive` section of `deploy/notifier.json`, and run setup |
| Use another folder | Run `nightwatch archive add box` with the new number. New versions go there. The old files stay where they are. |
| Turn the archive off | Remove the `archive` section, run setup, and take the connector's access away from the notifier Sprite. Alerts return to the private link. The files stay in your storage. |

An email that is being sent again at that moment can fail once, because its text changed.

## Your own storage

Any storage works that takes a file in one HTTP request and lets people open it at an https address. The connector adds the credential, so no key stands in the config. Only Box has had a live test, so send yourself a test before you rely on another one.

This example puts each PDF at an address of its own. It fits a small service that you run:

```json
"archive": {
  "type": "http",
  "connector": "my-storage",
  "label": "Case files",
  "format": "raw",
  "create": {"path": "/cases/{file}"},
  "link": "https://files.example.com/cases/{file}",
  "folder_link": "https://files.example.com/cases"
}
```

To use it, add the `archive` section to `deploy/notifier.json`, connect `my-storage` as a Custom API connector for the label `nightwatch-notifier`, and run setup.

| Setting | Meaning |
| --- | --- |
| `type` | `http` |
| `connector` | The connector's lookup name |
| `label` | The name of the storage in alerts, such as "Open the case in Case files" |
| `format` | `raw` sends the PDF as the request body. `form` sends a multipart form with a metadata part and a file part. |
| `create` | The request that stores a new file: `path`, `method` and, for a form, `metadata`. The method is PUT for `raw` and POST for `form`, unless you set it. |
| `update` | The request that stores a new version of the file `{id}`. A form needs it. Without it, `create` also replaces the file. |
| `id` | Where the answer holds the file's ID, as a JSON pointer such as `/entries/0/id`. Without it, the ID is `{file}`. |
| `conflict_id` | A list of JSON pointers to the ID of the file that already has the name, in an answer 409 |
| `error_code` | A JSON pointer to a short error code in a failed answer |
| `metadata_part`, `file_part` | The names of the two parts of a form: `metadata` and `file`, unless you set them |
| `link` | The https address that opens a file, with `{id}` or `{file}` in its path |
| `folder_link` | The https address that shows all files. The first alert of a case links there. |
| `check_path` | A path that answers a GET with 200 and changes nothing. Only `nightwatch doctor` calls it. |
| `weekly_report` | `false` turns the weekly report off |

`{file}` is a safe file name, such as `NW-42-20261231T1300.pdf`. `{name}` is the readable name, for the metadata of a form.

Box is a ready-made description of the same kind. You can read it in [the code](../internal/notifier/archive_config.go).

This does not cover uploads in several steps, requests that need a signature, or a token that expires. For those, put a small service of your own in front.

Check the file before you deploy. This needs no network, and an error names the setting:

```sh
nightwatch notifier -check -config deploy/notifier.json
```

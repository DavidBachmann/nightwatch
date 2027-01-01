# Contributing

Thank you for helping. Nightwatch is a security tool, so we value small, well-tested changes over large ones.

## Set up

You need Go 1.26.1 or later, the version in `go.mod`. SQLite is the pure-Go `modernc.org/sqlite`, so the build needs no cgo and no C compiler.

```sh
make check
```

`make check` runs these steps, and each must pass before we review a pull request:

- `gofmt -l .` must list no files.
- `go vet ./...`
- staticcheck v0.8.2, through `go run`, so the first run downloads it.
- `go test -race ./...`
- `bash -n` on every script in `scripts/`.

CI runs `go mod tidy -diff` and then `make check`. To see the whole system work end to end, run `go run ./cmd/nightwatch simulate`. It needs no network.

## Where things live

| Path | Owns |
|---|---|
| `cmd/nightwatch` | The single binary and its subcommands |
| `internal/detector` | The detector, which runs the rules of `detect`: intake, the loops, dispatch, the report re-check and the operator API |
| `internal/ingest` | The event schema, request validation and collector authentication |
| `internal/detect` | The rules that the detector runs: one-minute windows, fixed baselines, the two rules and their ATT&CK techniques |
| `internal/cases` | The detector's SQLite records: incidents, jobs, the delivery outbox and the audit log |
| `internal/feed` | The live log stream of a paired Fly app: the NATS client, the collector, gaps and coverage |
| `internal/flylogs` | The fetch of an app's stored logs from Fly's HTTP API, for `nightwatch connect` |
| `internal/profile` | The summary of an app's last days that `nightwatch connect` shows |
| `internal/evidence` | The private evidence service, its tools and its strict and operator projections |
| `internal/investigator` | The investigator on a Sprite: recipes, the bounded tool loop and the fallback |
| `internal/report` | Facts, report validation, confidence and the rule-based report |
| `internal/requestset` | The bounded copy of requests of a watch investigation, and the answers that the evidence service and the detector both compute from it |
| `internal/model` | The model interface and the OpenRouter and Anthropic adapters |
| `internal/notifier` | The notifier on a Sprite: fixed templates and connector delivery |
| `internal/notify` | The detector's client for the notifier |
| `internal/connector` | Sprites connector discovery and gateway URL checks |
| `internal/grant`, `internal/wakesig`, `internal/receipt` | Case grants, signed wake requests and signed scheduler receipts |
| `internal/doctor` | The boundary checks of `nightwatch doctor` |
| `internal/setup` | The guided install of `nightwatch setup`, and the steps that `nightwatch connect` adds to it |
| `internal/simulate` | `nightwatch simulate`: the whole system on one machine |
| `internal/demo` | The demo API, sync job, crawl and advisory |
| `internal/capture` | `nightwatch demo capture`: the private capture of the operator pages during one case, for a replay |
| `internal/replay` | `nightwatch demo publish` and `render`: public frames of a capture, which hold only approved fields, and the static site that plays them |
| `internal/site` | The public replay site: its manifest, `nightwatch demo serve` on the public Sprite and the outside check of `nightwatch demo verify-site` |
| `internal/offline` | Rooted, bounded file reads and one strict JSON decoder for capture, publish and render |
| `internal/config`, `internal/clock` | The detector's config and the injected clock |

Each package has a `doc.go` that says what it owns and what it must never do. Read it before you change the package.

## Rules for changes

- **No credential ever enters a Sprite.** Sprites call providers only through the connector gateway. Do not add API keys to Sprite configs or environments.
- **The model sees only the strict projection.** Put a new tool field in the operator projection only. A count, a coverage flag or an opaque reference may also go into the strict one. Extend the leak tests.
- **A page never depends on a model.** A fixed rule decides whether a held page goes out, at the triage deadline at the latest. Anything on the critical page path must work with every model call failing.
- **Claims need evidence.** Report validation rejects uncited or contradicting claims. Do not loosen it to make a model pass.
- **Services take time from the injected clock.** The detector, the evidence service, the investigator, the notifier and their packages never call `time.Now()` directly. Only the `setup`, `connect` and `simulate` tools read the wall clock.
- **Logs carry codes, not content.** Never log tokens, grants, payloads, record references or model text.

## Commits

Make one logical change per commit. Write a one-line message in lower case: `feat: ...`, `fix: ...` or `docs: ...`.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Please do not open public issues for vulnerabilities.

// Package watchman wires Watchman together: the HTTP intake server, the
// window evaluation loop, the watch evaluation loop, the baseline loop, the
// delivery loop, the dispatch loop, one collector per paired live feed and
// the private operator view.
//
// Intake, evaluation, delivery and dispatch run in separate goroutines and
// do bounded work per tick, so a slow notifier or investigator never blocks
// intake. The package defines the interfaces it depends on (Clock, Store,
// Notifier, Investigator, Evidence, Tracer).
//
// The watch loop reads the observations that live feeds stored, in ID
// order, and applies each exact-operation watch that an operator added.
// One match opens or updates the watch's case. An enabled watch pages once
// per case through the outbox, with no job and no model on the path.
// Enabling approves the route and recipient version of the watch's
// accepted test page, after the notifier confirms that the version is
// still current. A case-file approval, from a test page on route resend,
// covers the email recipients of the watch's case files. Each page and
// case file carries the approval in force when Watchman queued it, and
// goes out only while that approval is current and unrefused. Otherwise it
// waits, private, until an operator releases it under a new approval. At
// start and every 10 minutes Watchman asks the notifier about each
// approval, so a change shows before any match. Each new paging hold sends
// one notice with no case data through the primary route. History and
// routes that the owner did not approve never match a watch.
//
// The baseline loop compares each closed window of every paired feed with
// the windows one period apart before it. It builds a temporary inquiry
// snapshot from the stored observations, history included for the prior
// windows only, and runs the engine and its Verify. A checked break opens
// or updates a baseline case with its facts and members. A window with
// more rows than baseline.max_rows is assessed from grouped SQL counts
// instead, and its cases hold those counts. Routes that a later pairing
// added count from that pairing on, in a snapshot of their own. The window
// and the move of the feed's cursor commit together, so a restart neither
// repeats nor skips a window. A baseline case pages nobody and gets no job.
//
// The dispatcher runs each job on the investigator Sprite. For each attempt
// it registers the signal with the evidence service, mints a case grant,
// sends a signed POST /v1/jobs/run and waits for the result. Watchman is the
// trust root: it checks every report again with report.BuildFacts and
// report.Validate, against evidence it fetches itself. A report that fails
// stays on record, and operators see report.Deterministic instead. Watchman
// rates the report that operators see with report.Confidence. The result,
// the incident's new state and the next page commit in one transaction.
//
// The first page of a critical case waits under the triage hold, and its
// job runs at once. Watchman checks the scheduler itself at detection and
// at the decision: it sends the request refs of the case's reads, from its
// own events, to the evidence service's request check. It drops the page
// only when the checked report attributes the activity to an approved job
// and its own check finds a response receipt and a signed job receipt for
// every case request, in every window of the case. A drop resolves the case
// as explained. Anything else releases the page at once, and the triage
// deadline releases it in any case. In rules-only mode the check alone
// decides, and no Expert runs.
// Every attempt that reaches the investigator then goes to the Tracer,
// which exports OpenTelemetry spans when tracing is on; see package
// tracing.
//
// The operator view listens on its own address. It serves a JSON API, the
// HTML case pages and, on resolution, queues the Markdown case file for
// export. It never shows model reasoning. The first export attempt renders
// the case file and stores it, and every retry sends the stored bytes.
//
// The package must never call a model, and it must never log tokens, grants,
// event payloads or report text.
package watchman

// Package simulate runs the whole of Nightwatch on one machine. It is the
// engine of nightwatch simulate, the project's end-to-end test and, with
// repeated runs, its scorecard.
//
// Each run starts a fresh installation in a temporary directory: the
// evidence service, Watchman, the investigator and the notifier, each on
// its own loopback listener, with new keys and tokens that stay in memory.
// The notifier sends its emails to a local stand-in for Resend. The run
// then sends one minute of demo traffic, three minutes in the past, through
// the real HTTP APIs with the real tokens: access events to Watchman, and
// response receipts and signed scheduler receipts to the evidence service.
// It waits until Watchman has decided the first page, which waits under
// the triage hold, and reads the case through the operator API. Then it
// resolves the case through the operator API and waits for the case-closed
// email, which carries the case file. A run is wrong when no page reaches
// the email stand-in within the triage deadline, or when a page goes out
// for a checked explanation. Each run records the fixed rule at detection
// and after the same wait, beside Watchman's decision.
//
// A scenario decides the traffic and the model. The attack has no approved
// job behind the crawl. The control adds a signed backfill receipt for
// every crawl request. The model-off scenario is the attack with a model
// that is always down, and investigator-down the attack with an
// investigator that cannot be woken. The late-receipt scenarios send the
// backfill receipt 30 seconds after detection: once to Watchman with the
// investigator, once to Watchman in rules-only mode. In the attack, the
// control and late-receipt, a scripted provider plays the investigator's
// model by default: it follows the expert recipe and writes its report from
// the tool results, and no language model runs. A real provider can take
// its place.
//
// The package makes no network call outside loopback, except to a real
// model provider that the caller names.
package simulate

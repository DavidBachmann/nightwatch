// Package simulate runs the whole of Nightwatch on one machine. It is the
// engine of nightwatch simulate, the project's end-to-end test and, with
// repeated runs, its scorecard.
//
// Each run starts a fresh installation in a temporary directory: the
// evidence service, the detector, the investigator and the notifier, each on
// its own loopback listener, with new keys and tokens that stay in memory.
// The notifier sends its emails to a local stand-in for Resend. The run
// then sends one minute of demo traffic, three minutes in the past, through
// the real HTTP APIs with the real tokens: access events to the detector, and
// response receipts and signed scheduler receipts to the evidence service.
// It waits until the detector has decided the first page, which waits under
// the triage hold, and reads the case through the operator API. Then it
// resolves the case through the operator API and waits for the case-closed
// email, which carries the case file. A run is wrong when no page reaches
// the email stand-in within the triage deadline, or when a page goes out
// for a checked explanation. Each run records the fixed rule at detection
// and after the same wait, beside the detector's decision.
//
// A scenario decides the traffic and the model. The attack has no approved
// job behind the crawl. The control adds a signed backfill receipt for
// every crawl request. The model-off scenario is the attack with a model
// that is always down, and investigator-down the attack with an
// investigator that cannot be woken. The late-receipt scenarios send the
// backfill receipt 30 seconds after detection: once to the detector with the
// investigator, once to the detector in rules-only mode. Three surge variants
// change one fact of the attack: a release inside the minute, a deployment
// history without the case service, and a scheduler that covers only half
// the minute. The vendor scenarios run without a scheduler, so no job
// history is connected: a burst of single-row reads on one key pages at
// detection, with the investigator and in rules-only mode. In the attack,
// the control, late-receipt and the surge
// variants, a scripted provider plays the investigator's model by default:
// it follows the expert recipe and writes its report from the tool results,
// and no language model runs. Config.ActivityPrompt selects the recipe's
// prompt, and under expert.v6 and expert.v7 the scripted model chooses its
// optional calls from what the first calls showed. A real provider can take
// its place.
//
// RunSignIn runs the sign-in experiment. Each variant seeds the evidence
// service with session records. The rule-based investigator and the model
// then follow the same sign-in signal, each on its own installation, with
// the same session call limit and job deadline. The detector's own check
// verifies each answer, and the scorecard credits a tie to the rule.
//
// RunWatch runs the watch experiment. Each variant stores a fixed copy of
// requests in the evidence service and asks a question about one match. The
// rule-based investigator and the model answer it, each on its own
// installation. The scorecard compares the assessments and the facts that
// the reports name with a table that is fixed in code, and it counts missed
// concerns apart. The detector takes no part.
//
// The package makes no network call outside loopback, except to a real
// model provider that the caller names.
package simulate

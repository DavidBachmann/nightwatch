// Command nightwatch runs the Nightwatch components. Each component is a
// subcommand of one binary.
//
// Setup takes a Fly organization to a working installation, from a checkout
// of the repository. It shows a plan and asks once before it changes
// anything, and a second run does only what is missing:
//
//	nightwatch setup [-org ORG] [-prefix PREFIX] [-email ADDRESS] [-yes]
//
// The services, each with a JSON config file that names the environment
// variables holding its secrets:
//
//	nightwatch detector -config detector.json
//	nightwatch evidence -config evidence.json [-check]
//	nightwatch investigator -config investigator.json [-check]
//	nightwatch notifier -config notifier.json [-check]
//	nightwatch responder -config responder.json [-check]
//
// The detector is the always-on rule engine on a Fly Machine. The evidence
// service runs on the private network. The investigator, the notifier and,
// with containment, the responder run on Sprites, and the detector wakes them
// with signed requests. The responder revokes a key or ends a session
// after a person approves it, and does nothing else.
//
// The operator commands talk to the detector's operator API. Each one starts
// fly proxy and uses the token that setup saved. NIGHTWATCH_APP_PREFIX chooses
// one of several deployments. NIGHTWATCH_TOKEN and NIGHTWATCH_URL (default
// http://localhost:18081) replace the saved token and the proxy:
//
//	nightwatch open [NW-42]
//	nightwatch incidents
//	nightwatch inspect NW-42 [-json|-markdown]
//	nightwatch acknowledge NW-42 [-by NAME]
//	nightwatch resolve NW-42 -reason TEXT
//	nightwatch test-page [-wait DURATION] [-notifier-config FILE]
//	nightwatch watch add FILE [-app NAME] [-environment NAME] [-yes] [-by NAME]
//	nightwatch watch check FILE [-app NAME] [-environment NAME] [-notifier-config FILE] [-log EXPORT [-mapping FILE]]
//	nightwatch watch list
//	nightwatch watch test W-3 [-route resend|slack|CHANNEL] [-wait DURATION] [-notifier-config FILE]
//	nightwatch watch enable|case-files W-3 [-release|-keep-private] [-notifier-config FILE] [-by NAME]
//	nightwatch watch release W-3 [-pages] [-case-files] [-notifier-config FILE] [-by NAME]
//	nightwatch watch observe|pause|disconnect W-3 [-by NAME]
//
// The test page has a fixed text. It goes through the page outbox and the
// notifier like a real page, but it opens no case and wakes no investigator.
//
// A watch is one JSON file with the requests that open a case.
// watch check says what the file does, with no detector and no token. With
// -log it also tries the rule on a log export. It says when a case would have
// opened, or why nothing matches.
// watch add binds it to the app and environment that the live feed names,
// previews the binding with the operation and the operations it leaves
// out, and stores it in observe-only mode once you confirm: a match opens
// or updates a case, and nothing pages. The rule in the file can also name
// another outcome, and how many requests within what time open a case.
// watch enable needs an accepted test page from watch test, and then the
// match that opens a case pages the approved recipients once. After an
// approval of new recipients, an open case pages them once more, about the
// matches since the approval.
// watch case-files lets the watch's case files go by email after a test
// page on route resend. When pages or case files wait from before a new
// approval, enable and case-files show each kind with its count and route,
// and ask whether the kinds that the approval covers go to the new
// recipients too. An enabling covers pages, and case files only after an
// email test page. A case-file approval covers only case files. watch
// release sends either kind later. pause and disconnect
// print what stopped and what data stays.
//
// The tools:
//
//	nightwatch simulate [-scenario NAME|variants|sign-in-variants|watch-variants|all] [-model scripted|off|openrouter|anthropic] [-repeat N] [-json]
//	nightwatch doctor -role investigator|notifier|responder|detector|org
//	nightwatch keys generate [-app NAME]
//	nightwatch version
//
// The simulate subcommand runs the whole system on one machine, with no Fly
// account, and prints each case and a scorecard. With -scenario
// sign-in-variants it compares the sign-in investigation of a model with the
// rule-based investigator on the same evidence, and with watch-variants the
// investigation of a match of a watch. The doctor subcommand checks
// that each role reaches only what it should. The keys subcommand prints fresh
// secrets in the format of fly secrets import.
//
// The live demo:
//
//	nightwatch demo-app -config demo-app.json
//	nightwatch demo sync -config demo-sync.json
//	nightwatch demo crawl -target URL -shard 1/3 [-job-id ID -start MINUTE]
//	nightwatch demo backfill-plan
//	nightwatch demo backfill-receipt -config demo-sync.json -job-id ID -minute MINUTE
//	nightwatch demo advisory [-from TIME -to TIME]
//	nightwatch demo capture -out DIR [-case NW-12] [-interval 1s] [-tail 30s] [-max 20m] [-force]
//	nightwatch demo publish -capture DIR -case NW-n -out DIR -app-name NAME -vendor-name NAME [-routes FILE]
//	nightwatch demo render -public DIR -site DIR -about FILE [-links FILE] [-routes FILE]
//	nightwatch demo serve -site DIR [-listen :8080]
//	nightwatch demo verify-site -site DIR -url https://ORIGIN
//
// The demo-app and demo subcommands run a small analytics API, its approved
// sync job, a crawler for the attack and the approved backfill, and the
// commands that sign the backfill and load a fictional advisory.
//
// demo capture saves what the operator pages show during one case, for a
// later replay. It reaches the detector like the operator commands. The
// capture holds private case data and is not for publishing. demo publish converts it into public frames that hold only
// approved fields. demo render turns the public frames into a static site
// with a player. demo serve runs the public replay site on its own Sprite,
// and demo verify-site checks from outside that the site is unchanged.
package main

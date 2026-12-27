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
//	nightwatch watchman -config watchman.json
//	nightwatch evidence -config evidence.json [-check]
//	nightwatch investigator -config investigator.json [-check]
//	nightwatch notifier -config notifier.json [-check]
//
// Watchman is the always-on rule engine on a Fly Machine. The evidence
// service runs on the private network. The investigator and the notifier run
// on Sprites, and Watchman wakes them with signed requests.
//
// The operator commands talk to Watchman's operator API, at NIGHTWATCH_URL
// (default http://localhost:18081) with the token in NIGHTWATCH_TOKEN:
//
//	nightwatch incidents
//	nightwatch inspect NW-42 [-json|-markdown|-ocsf]
//	nightwatch acknowledge NW-42 [-by NAME]
//	nightwatch resolve NW-42 -reason TEXT
//	nightwatch test-page [-wait DURATION] [-notifier-config FILE]
//
// With -ocsf, inspect prints the case as an OCSF Incident Finding (class
// 2005) in JSON, for a SIEM or a data lake.
//
// The test page has a fixed text. It goes through the page outbox and the
// notifier like a real page, but it opens no case and wakes no investigator.
//
// The tools:
//
//	nightwatch simulate [-scenario attack|control|model-off|all] [-repeat N] [-json]
//	nightwatch doctor -role investigator|notifier|watchman|org
//	nightwatch keys generate [-app NAME]
//	nightwatch version
//
// The simulate subcommand runs the whole system on one machine, with no Fly
// account, and prints each case and a scorecard. The doctor subcommand checks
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
//
// The demo-app and demo subcommands run a small analytics API, its approved
// sync job, a crawler for the attack and the approved backfill, and the
// commands that sign the backfill and load a fictional advisory.
package main

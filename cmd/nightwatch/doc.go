// Command nightwatch runs the Nightwatch components. Each component is a
// subcommand.
//
//	nightwatch watchman -config path.json
//
// The watchman subcommand runs the always-on rule engine. It reads non-secret
// settings from the JSON config file and secrets from the environment
// variables that the file names.
//
//	nightwatch demo-app -config demo-app.json
//	nightwatch demo sync -config demo-sync.json
//	nightwatch demo crawl -target URL -shard 1/3 [-job-id ID -start MINUTE]
//	nightwatch demo backfill-plan
//	nightwatch demo backfill-receipt -config demo-sync.json -job-id ID -minute MINUTE
//	nightwatch demo advisory [-from TIME -to TIME]
//	nightwatch keys generate [-app NAME]
//
// The demo-app and demo subcommands run the live demo: a small analytics API,
// its approved sync job, a crawler for the attack and the approved backfill,
// and the commands that sign the backfill and load a fictional advisory. The
// keys subcommand prints fresh secrets for every app in the format of fly
// secrets import.
package main

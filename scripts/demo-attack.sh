#!/usr/bin/env bash
# Run the attack half of the demo. The script loads the provider advisory,
# then crawls the demo API from fra, sin and sjc with the integration
# credential, all in the same UTC minute, as someone with a leaked credential
# would. No approved job explains that traffic, so the detector pages and the
# investigator should report suspected misuse.
#
# usage: scripts/demo-attack.sh
#
# Needs a logged-in fly CLI and jq, and a deployed demo. Settings:
#   NIGHTWATCH_APP_PREFIX         prefix of every Fly app name (default nightwatch)
#   NIGHTWATCH_DEMO_LEAD_SECONDS  seconds from now to the crawl minute (default 120, at least 60)
#   NIGHTWATCH_DEMO_RETRIES       pages that the shards request twice (default 4)
# After an error, Ctrl-C or SIGTERM, the script destroys the crawl Machines
# it started. Running it again starts a new attack in a later minute.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/demo-common.sh"

lead=${NIGHTWATCH_DEMO_LEAD_SECONDS:-120}
whole_number NIGHTWATCH_DEMO_LEAD_SECONDS "$lead" 60
require_tools fly jq

load_advisory

step "Starting the crawl"
image=$(demo_image)
minute_unix=$(start_minute "$lead")
minute=$(rfc3339 "$minute_unix")
echo "every shard waits for $minute and starts 2 seconds into it, so the whole crawl lands in one minute"
start_shards "$image" "$minute" "attack-$minute_unix"

step "Waiting for the shards"
# A shard may take up to 45 seconds after its start, and then removes itself.
wait_gone "$crawl_app" "attack-$minute_unix" $((minute_unix + 120)) ||
	die "the crawl did not end in time"
show_crawl_logs
case_page_hint

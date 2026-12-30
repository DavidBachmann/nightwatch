#!/usr/bin/env bash
# Run the control half of the demo: the same crawl as scripts/demo-attack.sh,
# but as an approved backfill. The scheduler signs a receipt that lists every
# request ID of the crawl, so the investigator should attribute the spike to
# the approved job instead of calling it misuse.
#
# usage: scripts/demo-control.sh
#
# Resolve the attack case first (nightwatch resolve NW-42 -reason ...).
# The detector keeps one active case per credential and signal, so while the
# attack case is open, this run's spike only updates it.
#
# Steps:
#   1. Load the provider advisory again, so it overlaps this run too.
#   2. Make a fresh backfill plan: a job ID and a secret run key. Stage both
#      as secrets of <prefix>-demo-crawl and <prefix>-demo-sync, where new
#      Machines pick them up. Running Machines keep their old secrets.
#   3. Pick a start minute a few minutes ahead.
#   4. Sign and post the backfill receipt from a short-lived Machine in
#      <prefix>-demo-sync, which holds the scheduler key. The receipt may
#      name a future minute, and posting it first is safe: the evidence
#      service refuses it only after that minute ends.
#   5. Start the three crawl shards with the job ID; each derives its request
#      IDs from the run key.
#
# Needs a logged-in fly CLI, jq and go, and a deployed demo. Settings:
#   NIGHTWATCH_APP_PREFIX         prefix of every Fly app name (default nightwatch)
#   NIGHTWATCH_DEMO_LEAD_SECONDS  seconds from now to the crawl minute (default 240, at least 60)
#   NIGHTWATCH_DEMO_RETRIES       pages that the shards request twice (default 4)
# After an error, Ctrl-C or SIGTERM, the script destroys the Machines it
# started. Each run uses a new plan, so running it again is safe.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/demo-common.sh"

lead=${NIGHTWATCH_DEMO_LEAD_SECONDS:-240}
whole_number NIGHTWATCH_DEMO_LEAD_SECONDS "$lead" 60
require_tools fly jq go

umask 077
tmp=$(mktemp -d)

load_advisory

step "Making a backfill plan"
(cd "$repo" && go build -o "$tmp/nightwatch" ./cmd/nightwatch)
plan=$("$tmp/nightwatch" demo backfill-plan)
job_id=$(printf '%s\n' "$plan" | sed -n 's/^NIGHTWATCH_BACKFILL_JOB_ID=//p')
[[ -n $job_id ]] || die "backfill-plan printed no job ID"
echo "job ID $job_id; the run key stays secret"
for app in "$crawl_app" "$sync_app"; do
	echo "staging the plan as secrets of $app"
	printf '%s\n' "$plan" | fly secrets import --stage --app "$app"
done
unset plan

image=$(demo_image)
minute_unix=$(start_minute "$lead")
minute=$(rfc3339 "$minute_unix")
echo "the backfill runs in the minute that starts at $minute"

step "Posting the signed backfill receipt"
run_machine "$sync_app" "receipt-$job_id" "$image" --region iad -- \
	/usr/local/bin/nightwatch demo backfill-receipt -config /etc/nightwatch/demo-sync.json \
	-job-id "$job_id" -minute "$minute" -retries "$retries"
wait_gone "$sync_app" "receipt-$job_id" $(($(date -u +%s) + 120)) ||
	die "the receipt Machine did not finish; read its log with: fly logs --app $sync_app"
# The log line is the only proof that the evidence service took the receipt.
receipt=""
for _ in 1 2 3 4 5 6; do
	receipt=$(fly logs --app "$sync_app" --no-tail 2>/dev/null |
		grep -F "backfill receipt $job_id:" | grep -E 'evidence status (accepted|duplicate)' || true)
	[[ -n $receipt ]] && break
	sleep 5
done
[[ -n $receipt ]] || die "found no accepted receipt for $job_id in the log of $sync_app; not starting the crawl, because it would look like an attack"
echo "$receipt"

step "Starting the crawl"
if (($(date -u +%s) > minute_unix - 45)); then
	die "less than 45 seconds remain before $minute, too little for the Machines to boot; run the script again for a fresh plan"
fi
start_shards "$image" "$minute" "control-$minute_unix" -job-id "$job_id"

step "Waiting for the shards"
wait_gone "$crawl_app" "control-$minute_unix" $((minute_unix + 120)) ||
	die "the crawl did not end in time"
show_crawl_logs
case_page_hint

# Shared steps of scripts/demo-attack.sh and scripts/demo-control.sh.
# Source this file; do not run it.
#
# Both runs send the same traffic: three crawl shards in fra, sin and sjc
# that read every page of the demo API inside one UTC minute, plus a few
# retries. The shards run as short-lived Machines in the <prefix>-demo-crawl
# app, whose only secret is the integration credential, from the image of the
# <prefix>-demo app.
#
# Settings:
#   NIGHTWATCH_APP_PREFIX         prefix of every Fly app name (default nightwatch)
#   NIGHTWATCH_DEMO_LEAD_SECONDS  seconds from now to the crawl minute, at least 60
#   NIGHTWATCH_DEMO_RETRIES       pages that the shards request twice (default 4)

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

step() { printf '\n== %s\n' "$*"; }
die() {
	printf '%s: %s\n' "$(basename "$0")" "$*" >&2
	exit 1
}

# whole_number NAME VALUE MIN stops unless VALUE is a whole number >= MIN.
whole_number() {
	[[ $2 =~ ^[0-9]+$ ]] && ((10#$2 >= $3)) || die "$1 must be a whole number of at least $3, not \"$2\""
}

prefix=${NIGHTWATCH_APP_PREFIX:-nightwatch}
[[ $prefix =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "NIGHTWATCH_APP_PREFIX must hold only lower-case letters, digits and dashes"
crawl_app=$prefix-demo-crawl
demo_app=$prefix-demo
sync_app=$prefix-demo-sync
detector_app=$prefix-detector
# The demo app has no public address. The crawl Machines reach it over the
# Fly private network through its Flycast address, which serves plain HTTP.
target=http://$prefix-demo.flycast
# Fly deprecated ams and gru; these regions take new Machines.
regions="fra sin sjc"
# 843 pages and 4 retries make 847 requests, the number in the README.
retries=${NIGHTWATCH_DEMO_RETRIES:-4}
whole_number NIGHTWATCH_DEMO_RETRIES "$retries" 0

# started lists the Machines this run started, as app/name. tmp is a
# temporary directory that a script may set.
started=""
tmp=""

# finish runs on every exit. After an error, Ctrl-C or SIGTERM it destroys
# the Machines this run started, so no crawl keeps reading the demo API.
finish() {
	local status=$?
	if [[ $status != 0 && -n $started ]]; then
		destroy_started
	fi
	[[ -z $tmp ]] || rm -rf "$tmp"
	exit "$status"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

destroy_started() {
	local entry app name machines id
	echo "destroying the Machines this run started" >&2
	for entry in $started; do
		app=${entry%%/*}
		name=${entry#*/}
		if ! machines=$(fly machine list --app "$app" --json 2>/dev/null) ||
			! id=$(jq -r --arg n "$name" '[(. // [])[] | select(.name == $n) | .id][0] // empty' <<<"$machines" 2>/dev/null); then
			echo "  cannot list the Machines of $app; check $name with: fly machine list --app $app" >&2
			continue
		fi
		if [[ -z $id ]]; then
			echo "  $name is already gone" >&2
		elif fly machine destroy --force --app "$app" "$id" >/dev/null 2>&1; then
			echo "  destroyed $name ($id)" >&2
		else
			echo "  could not destroy $name; run: fly machine destroy --force --app $app $id" >&2
		fi
	done
}

require_tools() {
	local tool
	for tool in "$@"; do
		command -v "$tool" >/dev/null || die "$tool is not installed"
	done
	fly auth whoami >/dev/null 2>&1 || die "fly is not logged in; run: fly auth login"
}

# rfc3339 prints a Unix time as an RFC 3339 UTC time, with GNU or BSD date.
rfc3339() {
	date -u -d "@$1" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -r "$1" +%Y-%m-%dT%H:%M:%SZ
}

# start_minute prints the Unix time of the first minute that begins at least
# $1 seconds from now. The lead gives each Machine time to pull the image and
# boot before the crawl starts, 2 seconds into that minute.
start_minute() {
	local now
	now=$(date -u +%s)
	echo $(((now + 10#$1 + 59) / 60 * 60))
}

# demo_image prints the image that the demo app's Machine runs.
demo_image() {
	local machines image
	machines=$(fly machine list --app "$demo_app" --json) || die "cannot list the Machines of $demo_app"
	image=$(jq -r '[(. // [])[] | select(.config.metadata.fly_process_group == "app")][0].config.image // empty' <<<"$machines")
	[[ -n $image ]] || die "found no Machine in $demo_app; deploy the demo app first"
	echo "$image"
}

# load_advisory posts the fictional provider advisory from the detector
# Machine, which holds the detector's evidence token. Its incident window runs
# from 30 minutes ago to 30 minutes from now, and loading it again replaces
# the old one.
load_advisory() {
	step "Loading the provider advisory"
	fly ssh console --app "$detector_app" --command \
		"/usr/local/bin/nightwatch demo advisory -evidence http://$prefix-evidence.internal:8080"
}

# run_machine APP NAME IMAGE [FLY FLAGS...] -- COMMAND... starts one detached
# Machine that removes itself when its command ends. It records the Machine
# first, so the cleanup also finds one whose start failed halfway.
run_machine() {
	local app=$1 name=$2 image=$3
	shift 3
	started="$started $app/$name"
	fly machine run "$image" --app "$app" --name "$name" --rm --detach "$@"
}

# start_shards IMAGE MINUTE PREFIX [CRAWL FLAGS...] starts one crawl Machine
# per region.
start_shards() {
	local image=$1 minute=$2 name_prefix=$3
	shift 3
	local i=0 region
	for region in $regions; do
		i=$((i + 1))
		echo "starting crawl shard $i/3 in $region as Machine $name_prefix-$region"
		run_machine "$crawl_app" "$name_prefix-$region" "$image" --region "$region" -- \
			/usr/local/bin/nightwatch demo crawl -target "$target" -shard "$i/3" \
			-retries "$retries" -start "$minute" "$@"
	done
}

# wait_gone APP PREFIX DEADLINE waits until no Machine whose name starts with
# PREFIX is left in APP. It returns 1 at the Unix time DEADLINE. A failed
# list never counts as "gone".
wait_gone() {
	local app=$1 name_prefix=$2 deadline=$3 machines left
	while :; do
		if machines=$(fly machine list --app "$app" --json 2>/dev/null) &&
			left=$(jq --arg p "$name_prefix" '[(. // [])[] | select((.name // "") | startswith($p)) | select(.state != "destroyed")] | length' <<<"$machines" 2>/dev/null); then
			[[ $left == 0 ]] && return 0
		else
			left="an unknown number of"
			echo "cannot list the Machines of $app; trying again" >&2
		fi
		if (($(date -u +%s) >= deadline)); then
			echo "$left Machines named $name_prefix-* may still run" >&2
			return 1
		fi
		sleep 5
	done
}

# show_crawl_logs prints the summary line or the error of each crawl shard.
show_crawl_logs() {
	echo "crawl results from the logs of $crawl_app:"
	fly logs --app "$crawl_app" --no-tail 2>/dev/null | grep -E 'crawl shard|demo crawl' ||
		echo "  none yet; read them with: fly logs --app $crawl_app"
}

case_page_hint() {
	cat <<EOF

The detector pages within about a minute of the crawl. To open the case page, run
  fly proxy 18081:8081 -a $detector_app
and open http://localhost:18081/cases. The browser asks for a login: type any
user name, and the operator token as the password. Setup keeps the token in
  \${XDG_CONFIG_HOME:-\$HOME/.config}/nightwatch/$prefix.operator-token
For the nightwatch CLI, set the token without printing it:
  export NIGHTWATCH_TOKEN="\$(cat "\${XDG_CONFIG_HOME:-\$HOME/.config}/nightwatch/$prefix.operator-token")"
EOF
}

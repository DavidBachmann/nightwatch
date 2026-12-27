#!/usr/bin/env bash
# Run nightwatch doctor for every role. The order matters:
#   1. org, on this computer: the connector access policies.
#   2. A 45-second wait with no Sprite traffic, so both Sprites sleep.
#   3. watchman, on the Watchman Machine: its first request to each Sprite
#      must wake a cold Sprite, or the wake check proves nothing.
#   4. investigator and notifier, inside their Sprites.
# It prints each report and a summary, and exits 1 when any role failed.
#
# usage: scripts/doctor.sh
#
# Needs a logged-in fly CLI, go, and SPRITES_TOKEN for the org role. Settings:
#   NIGHTWATCH_APP_PREFIX             prefix of every Fly app name (default nightwatch)
#   NIGHTWATCH_INVESTIGATOR_SPRITE    investigator Sprite (default nw-investigator)
#   NIGHTWATCH_NOTIFIER_SPRITE        notifier Sprite (default nw-notifier)
#   NIGHTWATCH_NOTIFIER_CONFIG        notifier config for the org role
#                                     (default deploy/generated/notifier.json)
#   NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT=1  skip the wait; the wake checks then
#                                     report that they did not test a cold wake
# The doctor only reads and probes; it changes nothing.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
prefix=${NIGHTWATCH_APP_PREFIX:-nightwatch}
investigator_sprite=${NIGHTWATCH_INVESTIGATOR_SPRITE:-nw-investigator}
notifier_sprite=${NIGHTWATCH_NOTIFIER_SPRITE:-nw-notifier}
notifier_config=${NIGHTWATCH_NOTIFIER_CONFIG:-$repo/deploy/generated/notifier.json}
remote=/home/sprite/nightwatch/current/nightwatch

die() {
	echo "doctor.sh: $*" >&2
	exit 1
}
[[ $prefix =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "NIGHTWATCH_APP_PREFIX must hold only lower-case letters, digits and dashes"
for tool in fly go; do
	command -v "$tool" >/dev/null || die "$tool is not installed"
done

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
(cd "$repo" && go build -o "$tmp/nightwatch" ./cmd/nightwatch)

failed=""
# check ROLE COMMAND... runs one doctor and prints its report. A role fails
# when the command fails, its report has a FAIL line, or the summary line is
# missing. So the summary stays right even if a remote command's exit
# status gets lost on the way back, or the doctor never ran.
check() {
	local role=$1 out status=0
	shift
	printf '\n== %s\n' "$role"
	out=$("$@" 2>&1) || status=$?
	printf '%s\n' "$out"
	if ((status != 0)) || grep -q '^FAIL ' <<<"$out" ||
		! grep -Eq '^[0-9]+ passed, [0-9]+ warned, [0-9]+ failed$' <<<"$out"; then
		failed="$failed $role"
	fi
}

sprites="-investigator-sprite $investigator_sprite -notifier-sprite $notifier_sprite"
# Word splitting of $sprites is wanted: it holds two flags and their values.
# shellcheck disable=SC2086
check org "$tmp/nightwatch" doctor -role org -config "$notifier_config" $sprites

after_sleep=""
if [[ ${NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT:-} == 1 ]]; then
	printf '\nskipping the 45-second wait; the wake checks will not test a cold wake\n'
else
	printf '\nwaiting 45 s so both Sprites go to sleep; the wake check needs a cold Sprite\n'
	sleep 45
	after_sleep=" -after-sleep"
fi

check watchman fly ssh console --app "$prefix-watchman" --command \
	"/usr/local/bin/nightwatch doctor -role watchman $sprites$after_sleep"
check investigator fly sprites exec --sprite "$investigator_sprite" --no-stdin -- \
	"$remote" doctor -role investigator
check notifier fly sprites exec --sprite "$notifier_sprite" --no-stdin -- \
	"$remote" doctor -role notifier -evidence-addr "$prefix-evidence.internal:8080"

printf '\n== summary\n'
if [[ -z $failed ]]; then
	echo "every role passed"
	exit 0
fi
echo "failed roles:$failed"
echo "fix each FAIL with its next step, then run scripts/doctor.sh again"
exit 1

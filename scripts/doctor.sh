#!/usr/bin/env bash
# Run nightwatch doctor for every role. The order matters:
#   1. org, on this computer: the connector access policies, the Sprites'
#      egress policies, and the IP addresses of the evidence app and, when
#      setup deployed the demo, the demo app: a Flycast address and no
#      public one.
#   2. A 45-second wait with no Sprite traffic, so both Sprites sleep.
#   3. detector, on the detector Machine: its first request to each Sprite
#      must wake a cold Sprite, or the wake check proves nothing.
#   4. investigator and notifier, inside their Sprites, and the responder
#      when setup turned containment on.
# It prints each report and a summary, and exits 1 when any role failed.
#
# usage: scripts/doctor.sh
#
# Needs a logged-in fly CLI, go, and SPRITES_TOKEN for the org role. Each
# setting below comes from its variable, else from what nightwatch setup
# saved in deploy/generated/setup-state.json, else from the default:
#   NIGHTWATCH_APP_PREFIX             prefix of every Fly app name (default nightwatch)
#   NIGHTWATCH_INVESTIGATOR_SPRITE    investigator Sprite (default <prefix>-investigator)
#   NIGHTWATCH_NOTIFIER_SPRITE        notifier Sprite (default <prefix>-notifier)
#   NIGHTWATCH_RESPONDER_SPRITE       responder Sprite, checked only when setup
#                                     turned containment on (default <prefix>-responder)
#   NIGHTWATCH_FLY_ORG                Fly organization of the Sprites (default:
#                                     fly's own default)
#   NIGHTWATCH_NOTIFIER_CONFIG        notifier config for the org role
#                                     (default deploy/generated/notifier.json)
#   NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT=1  skip the wait; the wake checks then
#                                     report that they did not test a cold wake
# The doctor only reads and probes; it changes nothing.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
state=$repo/deploy/generated/setup-state.json
# saved KEY prints a string value from setup's state file, or nothing.
saved() {
	[[ -f $state ]] || return 0
	sed -n 's/^ *"'"$1"'": *"\([^"]*\)".*/\1/p' "$state" | head -n 1
}
prefix=${NIGHTWATCH_APP_PREFIX:-$(saved prefix)}
prefix=${prefix:-nightwatch}
investigator_sprite=${NIGHTWATCH_INVESTIGATOR_SPRITE:-$(saved investigator_sprite)}
investigator_sprite=${investigator_sprite:-$prefix-investigator}
notifier_sprite=${NIGHTWATCH_NOTIFIER_SPRITE:-$(saved notifier_sprite)}
notifier_sprite=${notifier_sprite:-$prefix-notifier}
org=${NIGHTWATCH_FLY_ORG:-$(saved org)}
responder_sprite=""
if [[ -f $state ]] && grep -q '"containment": true' "$state"; then
	responder_sprite=${NIGHTWATCH_RESPONDER_SPRITE:-$(saved responder_sprite)}
	responder_sprite=${responder_sprite:-$prefix-responder}
fi
demo_args=()
if [[ -f $state ]] && grep -q '"demo": true' "$state"; then
	demo_args=(-demo-app "$prefix-demo")
fi
admin_addr="$prefix-demo.internal:8081"
notifier_config=${NIGHTWATCH_NOTIFIER_CONFIG:-$repo/deploy/generated/notifier.json}
remote=/home/sprite/nightwatch/current/nightwatch

die() {
	echo "doctor.sh: $*" >&2
	exit 1
}
[[ $prefix =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "NIGHTWATCH_APP_PREFIX must hold only lower-case letters, digits and dashes"
[[ -z $org || $org =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "the Fly organization $org must hold only lower-case letters, digits and dashes"
org_args=()
[[ -z $org ]] || org_args=(--org "$org")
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
# With containment, the investigator must get no action from the admin
# port, and the notifier must not reach it.
admin_args=()
if [[ -n $responder_sprite ]]; then
	sprites="$sprites -responder-sprite $responder_sprite"
	admin_args=(-admin-addr "$admin_addr")
fi
# Word splitting of $sprites is wanted: it holds flags and their values.
# shellcheck disable=SC2086
check org "$tmp/nightwatch" doctor -role org -config "$notifier_config" $sprites -evidence-addr "$prefix-evidence.flycast:8080" -evidence-app "$prefix-evidence" \
	${admin_args[@]+"${admin_args[@]}"} ${demo_args[@]+"${demo_args[@]}"}

after_sleep=""
if [[ ${NIGHTWATCH_DOCTOR_SKIP_COLD_WAIT:-} == 1 ]]; then
	printf '\nskipping the 45-second wait; the wake checks will not test a cold wake\n'
else
	printf '\nwaiting 45 s so the Sprites go to sleep; the wake check needs a cold Sprite\n'
	sleep 45
	after_sleep=" -after-sleep"
fi

check detector fly ssh console --app "$prefix-detector" --command \
	"/usr/local/bin/nightwatch doctor -role detector $sprites$after_sleep"
# The ${a[@]+...} form keeps an empty array legal under set -u in bash 3.2.
check investigator fly sprites exec --sprite "$investigator_sprite" ${org_args[@]+"${org_args[@]}"} --no-stdin -- \
	"$remote" doctor -role investigator ${admin_args[@]+"${admin_args[@]}"}
check notifier fly sprites exec --sprite "$notifier_sprite" ${org_args[@]+"${org_args[@]}"} --no-stdin -- \
	"$remote" doctor -role notifier -evidence-addr "$prefix-evidence.flycast:8080" ${admin_args[@]+"${admin_args[@]}"}
if [[ -n $responder_sprite ]]; then
	check responder fly sprites exec --sprite "$responder_sprite" ${org_args[@]+"${org_args[@]}"} --no-stdin -- \
		"$remote" doctor -role responder -responder-sprite "$responder_sprite" -evidence-addr "$prefix-evidence.flycast:8080"
fi

printf '\n== summary\n'
if [[ -z $failed ]]; then
	echo "every role passed"
	exit 0
fi
echo "failed roles:$failed"
echo "fix each FAIL with its next step, then run scripts/doctor.sh again"
exit 1

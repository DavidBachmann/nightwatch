#!/usr/bin/env bash
# Check what the Dockerfile puts into /etc/nightwatch, without the network.
# The script writes test configs as mode 0600, as a strict umask would. Then
# it builds the final stage's COPY lines from the build context on an empty
# image. It fails unless the four Fly Machine configs and the fixtures are
# world-readable and no Sprite config is in the image.
#
# usage: scripts/check-image.sh
#
# Needs docker with BuildKit. It touches only a temporary copy of the repo.
set -euo pipefail

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# A random tag per run, so the cleanup can never remove someone else's image.
image=nightwatch-image-check:$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
work=$(mktemp -d)
trap 'rm -rf "$work"; docker rmi -f "$image" >/dev/null 2>&1 || true' EXIT

mkdir -p "$work/repo/deploy/generated" "$work/repo/fixtures/evidence"
cp "$repo/.dockerignore" "$work/repo/"
cp "$repo"/fixtures/evidence/*.json "$work/repo/fixtures/evidence/"
(
	umask 077
	for role in detector evidence demo-app demo-sync investigator notifier; do
		echo '{}' >"$work/repo/deploy/generated/$role.json"
	done
	echo 'WAKE_KEY_ID=x' >"$work/repo/deploy/generated/wake-key.env"
)
{
	echo 'FROM scratch'
	# Keep the COPY lines after the last FROM that do not copy from a stage,
	# with their continuation lines.
	awk '/^FROM/ { out = "" } /^COPY/ && !/--from=/ { copy = 1 } copy { out = out $0 "\n" } copy && !/\\$/ { copy = 0 } END { printf "%s", out }' "$repo/Dockerfile"
} >"$work/Dockerfile"

(cd "$work/repo" && DOCKER_BUILDKIT=1 docker build -q -f "$work/Dockerfile" -t "$image" . >/dev/null)
container=$(docker create "$image" /none)
docker export "$container" | tar -tvf - >"$work/files"
docker rm "$container" >/dev/null

status=0
for f in detector evidence demo-app demo-sync fixtures/evidence/identities fixtures/evidence/deployments; do
	line=$(grep -E " etc/nightwatch/$f\.json$" "$work/files" || true)
	if [[ -z $line ]]; then
		echo "FAIL: /etc/nightwatch/$f.json is missing"
		status=1
	elif [[ $line != -r--r--r--* ]]; then
		echo "FAIL: /etc/nightwatch/$f.json is not world-readable: ${line%% *}"
		status=1
	fi
done
if grep -E 'investigator\.json|notifier\.json|wake-key' "$work/files"; then
	echo "FAIL: the lines above are Sprite configs or key files, which the image must not hold"
	status=1
fi
((status == 0)) && echo "PASS: four Fly Machine configs and the fixtures are mode 0444; no Sprite config"
exit "$status"

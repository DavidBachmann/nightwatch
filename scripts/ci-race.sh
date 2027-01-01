#!/usr/bin/env bash
# Runs one part of the tests under the race detector. CI runs the parts side by
# side. -short leaves out the tests that wait out real deadlines, which CI runs
# without the race detector.
set -euo pipefail

module=github.com/DavidBachmann/nightwatch
shards=12
command_shards=4
stores=("$module/internal/cases" "$module/internal/evidence")
part=${1:?usage: ci-race.sh detector-N|command-N|inquiry|stores|rest}

case $part in
detector-[0-9] | detector-1[01])
  names=$(go test -race -list '^Test' ./internal/detector | grep '^Test' |
    awk -v n="$shards" -v i="${part#detector-}" 'NR % n == i' | paste -sd '|' -)
  go test -race -short -timeout 25m -run "^($names)\$" ./internal/detector
  ;;
command-[0-3])
  names=$(go test -race -list '^Test' ./cmd/nightwatch | grep '^Test' |
    awk -v n="$command_shards" -v i="${part#command-}" 'NR % n == i' | paste -sd '|' -)
  go test -race -short -timeout 25m -run "^($names)\$" ./cmd/nightwatch
  ;;
inquiry) go test -race -short -timeout 25m ./internal/inquiry ;;
stores) go test -race -short -timeout 25m "${stores[@]}" ;;
rest)
  # New packages land here, so no package is left out by mistake.
  go list ./... | grep -vxF -e "$module/internal/detector" -e "$module/internal/inquiry" \
    -e "$module/cmd/nightwatch" \
    -e "${stores[0]}" -e "${stores[1]}" | xargs go test -race -short -timeout 25m
  ;;
*)
  echo "unknown part: $part" >&2
  exit 1
  ;;
esac

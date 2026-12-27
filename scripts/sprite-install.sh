#!/usr/bin/env bash
# Install one Nightwatch role on a Sprite and run it as the Sprite's http
# service, which the Sprite URL routes to.
#
# usage: scripts/sprite-install.sh <notifier|investigator> <sprite>
#
# The script checks the config locally, refuses a Sprite whose URL is public,
# and puts the label nightwatch-<role> on the Sprite, because connector access
# policies name that label. It copies the Linux binary and deploy/<role>.json
# into a new release directory, switches one symlink to it, and registers the
# service. Set NIGHTWATCH_CONFIG to use another config file. Running the
# script again installs a new release; it keeps the three newest.
#
# It needs a logged-in fly CLI. It never changes the Sprite URL's
# authentication.
set -euo pipefail

usage() {
	echo "usage: $0 <notifier|investigator> <sprite>" >&2
	exit 2
}

[[ $# -eq 2 ]] || usage
role=$1
sprite=$2
case $role in
notifier | investigator) ;;
*) usage ;;
esac
[[ $sprite =~ ^[a-z0-9][a-z0-9-]*$ ]] || {
	echo "sprite name $sprite must hold only lower-case letters, digits and dashes" >&2
	exit 2
}

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
config=${NIGHTWATCH_CONFIG:-$repo/deploy/$role.json}
if [[ ! -f $config ]]; then
	echo "config $config not found; copy deploy/$role.example.json to deploy/$role.json and edit it" >&2
	exit 1
fi

home=/home/sprite/nightwatch
release=$(date -u +%Y%m%dT%H%M%SZ)
release_dir=$home/releases/$release
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT

echo "building nightwatch"
(cd "$repo" && go build -o "$build_dir/nightwatch-local" ./cmd/nightwatch)
(cd "$repo" && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o "$build_dir/nightwatch" ./cmd/nightwatch)

echo "checking $config"
"$build_dir/nightwatch-local" "$role" -check -config "$config"

echo "checking who may reach the URL of $sprite"
url_auth=$(fly sprites url --sprite "$sprite" --json |
	grep -oE '"auth"[[:space:]]*:[[:space:]]*"[a-z_]+"' | head -n 1 | sed -E 's/.*"([a-z_]+)"$/\1/' || true)
case $url_auth in
sprite) ;;
public)
	echo "refusing: the URL of $sprite is public; make it private with: fly sprites config update $sprite --url-auth sprite" >&2
	exit 1
	;;
*)
	echo "refusing: cannot tell who may reach the URL of $sprite; check it with: fly sprites url $sprite" >&2
	exit 1
	;;
esac

echo "labelling $sprite nightwatch-$role"
fly sprites labels add "nightwatch-$role" "$sprite"

echo "copying release $release to $sprite:$release_dir"
fly sprites file push --sprite "$sprite" --parents "$build_dir/nightwatch" "$release_dir/nightwatch"
fly sprites file push --sprite "$sprite" --parents "$config" "$release_dir/$role.json"
# One rename of a symlink switches the binary and the config together. Then
# all but the three newest releases go.
fly sprites exec --sprite "$sprite" --no-stdin -- sh -c "
	set -e
	chmod 0755 $release_dir/nightwatch
	chmod 0644 $release_dir/$role.json
	ln -sfn releases/$release $home/current.new
	mv -Tf $home/current.new $home/current
	cd $home/releases && ls -1 | sort -r | tail -n +4 | xargs -r rm -rf --
"

# Registering replaces a service of the same name. The http service cannot be
# removed, so there is nothing to delete first.
echo "registering the http service"
fly sprites services register --sprite "$sprite" http \
	--port 8080 --restart always --description "Nightwatch $role" \
	-- "$home/current/nightwatch" "$role" -config "$home/current/$role.json"
fly sprites services restart --sprite "$sprite" --yes http
fly sprites services status --sprite "$sprite" http

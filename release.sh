#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 2 ] || [[ ! $1 =~ ^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}(-[a-zA-Z0-9][a-zA-Z0-9.-]{0,31})?$ ]]; then
    printf 'Usage: bash auditglance-web-logs-connector/release.sh VERSION RELEASE_DIRECTORY\n' >&2
    exit 2
fi

version=$1
source_dir=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$2"
output=$(cd "$2" && pwd -P)
lock="$output/.release-lock"
if ! mkdir "$lock"; then
    printf 'Another connector release is being published in this directory.\n' >&2
    exit 1
fi
trap 'rm -r -- "$lock"' EXIT

if [ -e "$output/$version" ] || [ -L "$output/$version" ]; then
    printf 'Connector release %s already exists. Choose a new version.\n' "$version" >&2
    exit 1
fi

mkdir "$lock/artifacts"
printf '{"version":"%s","downloads":[' "$version" > "$lock/artifacts/manifest.json"
separator=''
for architecture in amd64 arm64; do
    file="auditglance-connector-linux-$architecture"
    (
        cd "$source_dir"
        CGO_ENABLED=0 GOOS=linux GOARCH="$architecture" go build -trimpath \
            -ldflags="-s -w -X main.connectorVersion=$version" -o "$lock/artifacts/$file" .
    )
    digest=$(openssl dgst -sha256 -r "$lock/artifacts/$file" | awk '{print $1}')
    if [[ ! $digest =~ ^[a-f0-9]{64}$ ]]; then
        printf 'Could not compute SHA-256 for %s.\n' "$file" >&2
        exit 1
    fi
    printf '%s{"architecture":"%s","fileName":"%s","sha256":"%s"}' \
        "$separator" "$architecture" "$file" "$digest" >> "$lock/artifacts/manifest.json"
    separator=','
done
printf ']}\n' >> "$lock/artifacts/manifest.json"
cp "$lock/artifacts/manifest.json" "$lock/current.json"
mv "$lock/artifacts" "$output/$version"
mv -f "$lock/current.json" "$output/current.json"
printf 'Published connector %s in %s\n' "$version" "$output/$version"

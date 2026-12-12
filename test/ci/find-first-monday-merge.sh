#!/usr/bin/env bash
set -euo pipefail

repo=${1:?usage: find-first-monday-merge.sh <git-repo> [YYYY-MM-DD]}
# CI can pass the Monday from its cache key. Otherwise GNU date -u uses
# UTC, -d evaluates "last Sunday + 1 day" (today on a Monday), and +%F
# formats the result as YYYY-MM-DD.
monday=${2:-$(date -u -d 'last Sunday + 1 day' +%F)}
cutoff=${monday}T00:00:00Z

tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
depth=8
max_depth=128
# Only the commit history is needed. --bare skips the checkout, --no-tags
# skips tags, and --filter=tree:0 asks Git to omit trees and blobs.
git clone --quiet --bare --branch master --no-tags \
    --filter=tree:0 --depth="$depth" -- "$repo" "$tmp"
cd "$tmp"
tip=$(git rev-parse HEAD)

while true; do
    # Walk back along master. A subsystem merge made on Sunday might
    # only reach master on Tuesday. --first-parent skips that side branch.
    # --merges keeps commits with at least two parents.
    sha=$(git rev-list --first-parent --merges -1 --until="$cutoff" "$tip")
    if [[ -n $sha ]]; then
        echo "$sha"
        exit 0
    fi
    # Stop early if we have the full history (--is-shallow-repository is false).
    if (( depth >= max_depth )) || [[ $(git rev-parse --is-shallow-repository) == false ]]; then
        echo "No first-parent merge found at or before $cutoff within depth $depth" >&2
        exit 1
    fi
    depth=$((depth * 2))
    git fetch --quiet --depth="$depth" origin "$tip"
done

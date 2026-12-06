#!/usr/bin/env bash
# Pasadizo builds with its own copies of some upstream modules, through a
# `replace` line in go.mod: github.com/sagernet/sing-quic with
# pasadizo-net/sing-quic, github.com/sagernet/quic-go with pasadizo-net/quic-go,
# and github.com/metacubex/utls with pasadizo-net/utls.
# The `require` line still names the version that sing-box pins, and an
# upstream sync moves it. When the replace is not moved with it, the build
# passes on OLDER code than sing-box asks for, and nothing else would fail.
# This check fails then.
#
#   check-fork.sh github.com/sagernet/sing-quic pasadizo-net/sing-quic SagerNet/sing-quic
#   check-fork.sh github.com/sagernet/quic-go pasadizo-net/quic-go SagerNet/quic-go
#   check-fork.sh github.com/metacubex/utls pasadizo-net/utls metacubex/utls
#
# It passes when the replaced commit is on main of our repository and the
# commit of the require line is an ancestor of it. To fix a failure: merge the
# open pull request of our repository (for an upstream sync, or the change the
# replace points at), then point the replace at the new commit of its main:
#
#   go mod edit -replace <module>=github.com/<ours>@<version>
#
# where <version> is `TZ=UTC git log -1 --date=format-local:%Y%m%d%H%M%S
# --format=v0.0.0-%cd-%h --abbrev=12 origin/main` in a clone of it. Do the
# same in test/go.mod.
set -euo pipefail

if [ $# -ne 3 ]; then
    echo "usage: check-fork.sh <module> <owner/repo of ours> <owner/repo of upstream>" >&2
    exit 2
fi
cd "$(dirname "$0")/../.."
module=$1
ours_name=$2
ours=https://github.com/$2.git
upstream=https://github.com/$3.git
name=${2#*/}

required="$(go mod edit -json | jq -r --arg m "$module" '.Require[] | select(.Path == $m) | .Version')"
replaced="$(go mod edit -json | jq -r --arg m "$module" '.Replace[]? | select(.Old.Path == $m) | "\(.New.Path) \(.New.Version)"')"
if [ -z "$replaced" ]; then
    echo "go.mod has no replace of $module: Pasadizo would build with upstream's $name" >&2
    exit 1
fi
read -r replaced_path replaced_version <<<"$replaced"
if [ "$replaced_path" != github.com/$ours_name ]; then
    echo "go.mod replaces $module with $replaced_path, not with github.com/$ours_name" >&2
    exit 1
fi

# The commit of a pseudo-version is its last 12 characters; any other version
# is a tag.
revision() {
    if [[ "$1" =~ [.-][0-9]{14}-([0-9a-f]{12})$ ]]; then
        echo "${BASH_REMATCH[1]}"
    else
        echo "refs/tags/$1"
    fi
}

clone="$(mktemp -d)"
# A fetch can start `git gc --auto` in the background, which still writes into
# the clone while the trap removes it; turn it off, and never let the cleanup
# fail the check.
export GIT_CONFIG_COUNT=2 GIT_CONFIG_KEY_0=gc.auto GIT_CONFIG_VALUE_0=0 \
    GIT_CONFIG_KEY_1=maintenance.auto GIT_CONFIG_VALUE_1=false
trap 'rm -rf "$clone" || true' EXIT
git clone --quiet --bare --filter=blob:none "$ours" "$clone"
# upstream's tags, for a require line that names a release
git -C "$clone" fetch --quiet --filter=blob:none "$upstream" '+refs/tags/*:refs/tags/*' || true

required_commit="$(git -C "$clone" rev-parse --verify --quiet "$(revision "$required")^{commit}")" || {
    echo "the commit sing-box pins ($required) is not in $ours_name: merge its upstream sync first" >&2
    exit 1
}
replaced_commit="$(git -C "$clone" rev-parse --verify --quiet "$(revision "$replaced_version")^{commit}")" || {
    echo "the replace names $replaced_version, which is not a commit of $ours_name" >&2
    exit 1
}
if ! git -C "$clone" merge-base --is-ancestor "$replaced_commit" refs/heads/main; then
    echo "the replace names ${replaced_commit:0:12}, which is not on main of $ours_name" >&2
    exit 1
fi
if ! git -C "$clone" merge-base --is-ancestor "$required_commit" "$replaced_commit"; then
    echo "the replace (${replaced_commit:0:12}) does not contain the commit sing-box pins (${required_commit:0:12}): move the replace to a newer commit of $ours_name main" >&2
    exit 1
fi
echo "$name: the replace ${replaced_commit:0:12} contains the pinned ${required_commit:0:12}"

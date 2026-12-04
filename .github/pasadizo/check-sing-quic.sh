#!/usr/bin/env bash
# Pasadizo builds with its own sing-quic (github.com/pasadizo-net/sing-quic),
# through the `replace` line in go.mod. The `require` line still names the
# commit that sing-box pins, and an upstream sync moves it. When the replace
# is not moved with it, the build passes on OLDER QUIC code than sing-box asks
# for, and nothing else would fail. This check fails then.
#
# It passes when the commit of the require line is an ancestor of the commit
# of the replace line in pasadizo-net/sing-quic. To fix a failure: merge the
# open sync pull request of pasadizo-net/sing-quic (or run its pasadizo-sync
# workflow), then point the replace at the new commit of its main:
#
#   go mod edit -replace github.com/sagernet/sing-quic=github.com/pasadizo-net/sing-quic@<version>
#
# where <version> is `TZ=UTC git log -1 --date=format-local:%Y%m%d%H%M%S
# --format=v0.0.0-%cd-%h --abbrev=12 origin/main` in a clone of it.
exec "$(dirname "$0")/check-fork.sh" github.com/sagernet/sing-quic pasadizo-net/sing-quic SagerNet/sing-quic

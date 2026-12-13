#!/usr/bin/env bash
# Capture the TLS connections of headless Chromium loading one site.
#
#   cmd/internal/paddingfit/capture.sh <out-dir> <url>...
#
# It builds a throwaway Docker image with Debian's Chromium and tcpdump,
# loads each <url> RUNS times (default 4) with a new profile each time while
# tcpdump records TCP port 443 inside the container, and removes the image.
# Give several pages of the site: a page loaded again sends the same records,
# and the scheme's ranges come from how the pages differ.
# QUIC is off, so every connection is TLS over TCP. Segmentation offloads are
# off on the container's interface, so the client's segments are captured as
# they leave; paddingfit splits the server's merged segments again by the MSS.
# The capture is <out-dir>/capture.pcap and the Chromium version is in
# <out-dir>/version.txt.
#
# IMAGE=<image> uses an image that has chromium, ethtool and tcpdump instead
# of building one, and keeps it.
set -euo pipefail

if [ $# -lt 2 ]; then
	echo "usage: capture.sh <out-dir> <url>..." >&2
	exit 2
fi
out=$1
shift
urls="$*"
runs=${RUNS:-4}

mkdir -p "$out"
out=$(cd "$out" && pwd)

image=${IMAGE:-}
if [ -z "$image" ]; then
	image=pasadizo-paddingfit-chromium:capture
	trap 'docker image rm -f "$image" >/dev/null 2>&1 || true' EXIT
	docker build -q -t "$image" - >/dev/null <<'DOCKERFILE'
FROM debian:sid
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends ca-certificates chromium ethtool tcpdump \
 && rm -rf /var/lib/apt/lists/*
DOCKERFILE
fi

# tcpdump needs root and raw sockets in the container's own network
# namespace; nothing on the host is captured or changed.
docker run --rm --cap-add NET_RAW --cap-add NET_ADMIN -e URLS="$urls" -e RUNS="$runs" -e OWNER="$(id -u):$(id -g)" -v "$out:/w" "$image" bash -c '
ethtool -K eth0 tso off gso off gro off >/dev/null 2>&1 || true
chromium --version >/w/version.txt
tcpdump -i eth0 -s 0 -U -w /w/capture.pcap "tcp port 443" 2>/w/tcpdump.log &
dump=$!
sleep 1
for run in $(seq "$RUNS"); do
  for url in $URLS; do
    profile=$(mktemp -d)
    timeout 60 chromium --headless=new --no-sandbox --disable-gpu --disable-quic --no-first-run \
      --disable-background-networking --disable-component-update --disable-sync \
      --user-data-dir="$profile" --virtual-time-budget=15000 --dump-dom "$url" >/dev/null 2>&1 || echo "run $run of $url failed" >&2
    rm -rf "$profile"
    sleep 2
  done
done
sleep 1
kill -INT "$dump"
wait "$dump" || true
chown "$OWNER" /w/capture.pcap /w/version.txt /w/tcpdump.log
'
echo "wrote $out/capture.pcap ($(cat "$out/version.txt"))"

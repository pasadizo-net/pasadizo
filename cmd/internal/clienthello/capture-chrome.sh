#!/usr/bin/env bash
# Capture the ClientHellos of the current stable Google Chrome.
#
#   cmd/internal/clienthello/capture-chrome.sh <out-dir> [runs]
#
# It builds a throwaway Docker image with Chrome from dl.google.com, runs
# headless Chrome <runs> times (default 6) with a new profile each time against
# "clienthello serve" inside the same container, and removes the image. Each
# run opens two connections. The raw hellos are <out-dir>/hellos/<n>.bin, and
# the Chrome version is in <out-dir>/version.txt.
set -euo pipefail

out=${1:?usage: capture-chrome.sh <out-dir> [runs]}
runs=${2:-6}
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
image=pasadizo-clienthello-chrome:capture

mkdir -p "$out"
out=$(cd "$out" && pwd)
rm -rf "$out/hellos"
# Google ships Chrome for Linux on amd64 only, so the image and the tool are
# linux/amd64 on any host (an arm64 host runs them under emulation).
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go -C "$repo" build -o "$out/clienthello" ./cmd/internal/clienthello

trap 'docker image rm -f "$image" >/dev/null 2>&1 || true' EXIT
docker build -q --platform linux/amd64 -t "$image" - >/dev/null <<'EOF'
FROM debian:sid
RUN apt-get update -qq \
 && apt-get install -y -qq --no-install-recommends ca-certificates curl \
 && curl -sSfo /tmp/chrome.deb https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb \
 && apt-get install -y -qq /tmp/chrome.deb \
 && rm -rf /tmp/chrome.deb /var/lib/apt/lists/*
EOF

docker run --rm --platform linux/amd64 --user "$(id -u):$(id -g)" -e HOME=/tmp -e RUNS="$runs" -v "$out:/w" "$image" bash -c '
/w/clienthello serve -listen 127.0.0.1:8443 -out /w/hellos >/w/serve.log 2>&1 &
ready=0
for _ in $(seq 50); do
  if (echo >/dev/tcp/127.0.0.1/8443) 2>/dev/null; then ready=1; break; fi
  sleep 0.1
done
[ "$ready" = 1 ] || { echo "clienthello serve did not start" >&2; cat /w/serve.log >&2; exit 1; }
google-chrome --version >/w/version.txt
i=0
while [ "$i" -lt "$RUNS" ]; do
  i=$((i + 1))
  timeout 30 google-chrome --headless=new --no-sandbox --disable-gpu --ignore-certificate-errors \
    --host-resolver-rules="MAP clienthello.test 127.0.0.1" --user-data-dir=/tmp/profile-$i \
    --dump-dom https://clienthello.test:8443/ >/dev/null 2>&1 || true
done
'
rm -f "$out/clienthello"
cat "$out/version.txt"
count=$(find "$out/hellos" -name '*.bin' | wc -l)
echo "$count hellos"
if [ "$count" -ne $((2 * runs)) ]; then
	echo "expected $((2 * runs)) hellos (two connections per run), got $count" >&2
	exit 1
fi

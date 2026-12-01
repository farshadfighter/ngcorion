#!/bin/sh
# Build the inventory agent for both platforms into agent-dist/.
#
# One place for the build so the CI job, the image and the release all produce
# byte-identical binaries instead of three slightly different commands. Needs a
# Go toolchain (1.22 or later) on PATH.
#
#   scripts/build_agent.sh            -> agent-dist/ngcorion-agent{,.exe}
#
# The agent has no dependencies on purpose (nothing to fetch, nothing to ship
# beside the binary), so this needs no network and no go.sum.
set -eu

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/agent-dist"

mkdir -p "$out"

cd "$root/agent"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w" -o "$out/ngcorion-agent" .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w" -o "$out/ngcorion-agent.exe" .

# The release and the image both publish these, so they are written here rather
# than computed twice with a chance of disagreeing.
cd "$out"
sha256sum ngcorion-agent ngcorion-agent.exe > SHA256SUMS
cat SHA256SUMS

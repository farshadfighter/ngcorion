#!/bin/sh
# Build the inventory agent and Windows setup package into agent-dist/.
#
# Shared by CI, the image and the release. Requires Go (1.22+) and NSIS (3+).
set -eu

command -v makensis >/dev/null 2>&1 || { printf '%s\n' 'Windows Agent setup requires makensis (NSIS 3+).' >&2; exit 1; }

root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/agent-dist"

mkdir -p "$out"

cd "$root/agent"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w" -o "$out/ngcorion-agent" .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 \
    go build -trimpath -ldflags "-s -w" -o "$out/ngcorion-agent.exe" .
makensis -V2 "-DAGENT_EXE=$out/ngcorion-agent.exe" \
    "-DSETUP_EXE=$out/ngcorion-agent-setup.exe" "$root/agent/windows/setup.nsi"

# The release and the image both publish these, so they are written here rather
# than computed twice with a chance of disagreeing.
cd "$out"
sha256sum ngcorion-agent ngcorion-agent.exe ngcorion-agent-setup.exe > SHA256SUMS
cat SHA256SUMS

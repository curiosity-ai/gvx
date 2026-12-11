#!/usr/bin/env bash
# Cross-compiles everything oracle/hostgolden builds, for every OS and
# architecture the CI machines run: the hostgolden program itself, the
# wireguard-go peer it builds (oracle/wgpeer), and, for Linux targets, the
# syscallsgolden test binary it builds with `go test -c` for the hostinet
# step. Building only ./hostgolden misses the last two, which hostgolden
# compiles at run time on the CI machine.
#
# Usage: scripts/hostgolden-cross.sh [goos/goarch ...]
set -euo pipefail
cd "$(dirname "$0")/../oracle"
if [ $# -eq 0 ]; then
  set -- linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64
fi
for t in "$@"; do
  goos=${t%/*}
  goarch=${t#*/}
  echo "hostgolden-cross: $goos/$goarch"
  GOOS=$goos GOARCH=$goarch go build -o /dev/null ./hostgolden
  GOOS=$goos GOARCH=$goarch go build -o /dev/null ./wgpeer
  if [ "$goos" = linux ]; then
    GOOS=$goos GOARCH=$goarch go vet ./syscallsgolden
    GOOS=$goos GOARCH=$goarch go test -c -o /dev/null ./syscallsgolden
  fi
done

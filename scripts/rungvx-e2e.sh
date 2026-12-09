#!/usr/bin/env bash
# Whole-system differential harness of the rungvx CLI: the Go rungvx
# (cmd/rungvx) and the C# rungvx (tools/Gvx.Rungvx.Cli, Native AOT) run the
# same command sequence on the same kit. The golden data comes from
# scripts/gen.sh (step rungvxe2e).
#
# Usage (as root on a Linux amd64 host):
#   scripts/rungvx-e2e.sh [test] [KIT]   build the kit, then run the RungvxE2E tests
#   scripts/rungvx-e2e.sh kit [KIT]      only build the kit
#   scripts/rungvx-e2e.sh bench [KIT]    time the start-up of both binaries
#
# KIT defaults to /tmp/rungvx-e2e. GVX_RUNGVX_E2E_RUNTIME=go runs the tests
# against the Go rungvx of the kit, which checks the harness itself.
# BENCH_RUNS sets the number of timed runs (default 200).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
mode=test
case "${1:-}" in
  test|kit|bench) mode="$1"; shift ;;
esac
kit="$(realpath -m "${1:-/tmp/rungvx-e2e}")"
export PATH="/root/.dotnet:$PATH"
dotnet="${DOTNET:-$(command -v dotnet || echo /root/.dotnet/dotnet)}"

if [ "$(id -u)" != 0 ]; then
  echo "rungvx-e2e: booting a sandbox needs root" >&2
  exit 1
fi

# A sandbox must never boot in the session's own mount namespace: re-exec in
# a fresh private one. Each rungvx also runs under its own unshare.
if [ "${GVX_RUNGVX_E2E_MNTNS:-}" != "$(readlink /proc/self/ns/mnt)" ]; then
  if [ -n "${GVX_RUNGVX_E2E_UNSHARING:-}" ]; then
    echo "rungvx-e2e: could not enter a private mount namespace" >&2
    exit 1
  fi
  export GVX_RUNGVX_E2E_UNSHARING=1
  exec unshare -m --propagation private -- /bin/sh -c 'GVX_RUNGVX_E2E_MNTNS="$(readlink /proc/self/ns/mnt)" exec "$0" "$@"' "$0" ${mode} "$kit"
fi

case "$(uname -m)" in
  x86_64) rid=linux-x64 ;;
  aarch64) rid=linux-arm64 ;;
  *) echo "rungvx-e2e: unsupported machine $(uname -m)" >&2; exit 1 ;;
esac

build_kit() {
  (cd "$root/oracle" && go run . rungvx-kit "$kit")
  local pub
  pub="$(mktemp -d /tmp/rungvx-e2e-publish.XXXXXX)"
  "$dotnet" publish "$root/tools/Gvx.Rungvx.Cli" -c Release -r "$rid" -o "$pub" -v quiet -nologo
  mkdir -p "$kit/cs"
  cp "$pub/rungvx" "$kit/cs/"
  rm -rf "$pub"
}

if [ "$mode" != bench ] || [ ! -x "$kit/cs/rungvx" ]; then
  build_kit
fi
[ "$mode" = kit ] && exit 0

if [ "$mode" = test ]; then
  GVX_RUNGVX_E2E="$kit" "$dotnet" test --project "$root/tests/Gvx.Tests" -- --filter-class "Gvx.Tests.RungvxE2ETests"
  exit
fi

# bench: mean wall time of `rungvx --version` and `rungvx --help` from
# process start to exit, for each binary.
runs="${BENCH_RUNS:-200}"
for args in "--version" "--help"; do
  for rt in go cs; do
    t0=$(date +%s%N)
    for _ in $(seq "$runs"); do
      env -i PATH=/usr/bin:/bin HOME="$kit/home" "$kit/$rt/rungvx" $args > /dev/null 2>&1 || true
    done
    t1=$(date +%s%N)
    echo "rungvx $args ($rt): $(( (t1 - t0) / runs / 1000 )) us per run over $runs runs"
  done
done

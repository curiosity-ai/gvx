#!/usr/bin/env bash
# Whole-system differential harness of pkg/gvx: the Go driver
# (oracle/gvxbootdriver, through pkg/gvx) and the C# driver
# (tools/Gvx.SdkBoot.Cli, through Gvx.Sdk) boot sandboxes with the same
# flags. The golden data comes from scripts/gen.sh (step gvxboot).
#
# Usage (as root on a Linux amd64 host):
#   scripts/gvx-boot-e2e.sh [test] [KIT]   build the kit, then run the GvxBootE2E tests
#   scripts/gvx-boot-e2e.sh kit [KIT]      only build the kit
#   scripts/gvx-boot-e2e.sh bench [KIT]    time boot-to-exit of both drivers
#
# KIT defaults to /tmp/gvx-boot-e2e. GVX_BOOT_E2E_RUNTIME=go runs the tests
# against the Go driver of the kit, which checks the harness itself.
# BENCH_RUNS sets the number of timed boots (default 10).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
mode=test
case "${1:-}" in
  test|kit|bench) mode="$1"; shift ;;
esac
kit="$(realpath -m "${1:-/tmp/gvx-boot-e2e}")"
export PATH="/root/.dotnet:$PATH"
dotnet="${DOTNET:-$(command -v dotnet || echo /root/.dotnet/dotnet)}"

if [ "$(id -u)" != 0 ]; then
  echo "gvx-boot-e2e: booting a sandbox needs root" >&2
  exit 1
fi

# A sandbox must never boot in the session's own mount namespace: re-exec in
# a fresh private one. The drivers also run under their own unshare.
if [ "${GVX_BOOT_E2E_MNTNS:-}" != "$(readlink /proc/self/ns/mnt)" ]; then
  if [ -n "${GVX_BOOT_E2E_UNSHARING:-}" ]; then
    echo "gvx-boot-e2e: could not enter a private mount namespace" >&2
    exit 1
  fi
  export GVX_BOOT_E2E_UNSHARING=1
  exec unshare -m --propagation private -- /bin/sh -c 'GVX_BOOT_E2E_MNTNS="$(readlink /proc/self/ns/mnt)" exec "$0" "$@"' "$0" ${mode} "$kit"
fi

case "$(uname -m)" in
  x86_64) rid=linux-x64 ;;
  aarch64) rid=linux-arm64 ;;
  *) echo "gvx-boot-e2e: unsupported machine $(uname -m)" >&2; exit 1 ;;
esac

build_kit() {
  (cd "$root/oracle" && go run . gvxboot-kit "$kit")
  local pub
  pub="$(mktemp -d /tmp/gvx-boot-e2e-publish.XXXXXX)"
  "$dotnet" publish "$root/tools/Gvx.SdkBoot.Cli" -c Release -r "$rid" -o "$pub" -v quiet -nologo
  mkdir -p "$kit/cs"
  cp "$pub/gvxbootdriver" "$kit/cs/"
  rm -rf "$pub"
}

if [ "$mode" != bench ] || [ ! -x "$kit/cs/gvxbootdriver" ]; then
  build_kit
fi
[ "$mode" = kit ] && exit 0

if [ "$mode" = test ]; then
  GVX_BOOT_E2E="$kit" "$dotnet" test --project "$root/tests/Gvx.Tests" -- --filter-class "Gvx.Tests.GvxBootE2ETests"
  exit
fi

# bench: wall time from start to exit of a trivial guest, then the bytes
# each driver process allocates for one boot (GVXBOOT_ALLOC_REPORT: Go's
# MemStats.TotalAlloc, .NET's GC.GetTotalAllocatedBytes).
runs="${BENCH_RUNS:-10}"
for rt in go cs; do
  total=0 ok=0
  for _ in $(seq "$runs"); do
    t0=$(date +%s%N)
    if env -i PATH=/usr/bin:/bin HOME="$kit/home" unshare -m --propagation private -- "$kit/$rt/gvxbootdriver" -binary "$kit/sandboxprobe" -- exit 0 bench > /dev/null 2>&1; then
      t1=$(date +%s%N)
      total=$((total + t1 - t0)); ok=$((ok + 1))
    fi
  done
  if [ "$ok" -gt 0 ]; then
    echo "boot-to-exit $rt: $((total / ok / 1000000)) ms mean over $ok runs"
  else
    echo "boot-to-exit $rt: failed"
  fi
  env -i PATH=/usr/bin:/bin HOME="$kit/home" GVXBOOT_ALLOC_REPORT=1 unshare -m --propagation private -- "$kit/$rt/gvxbootdriver" -binary "$kit/sandboxprobe" -- exit 0 bench 2>&1 >/dev/null | sed -n "s/^gvxbootdriver: allocated /boot-alloc $rt: /p"
done

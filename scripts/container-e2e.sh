#!/usr/bin/env bash
# Container validation harness: the Go runsc and the C# runsc run the same
# workloads in real images. See docs/port/container-validation.md.
#
# Usage (as root on a Linux amd64 host):
#   scripts/container-e2e.sh [test] [KIT]      prepare the kit and the images, then run the Container tests
#   scripts/container-e2e.sh kit [KIT]         only build the kit (Go and C# runsc)
#   scripts/container-e2e.sh images [KIT]      only fetch and unpack the images
#   scripts/container-e2e.sh bench [KIT] [CASE...]  time runc, the Go runsc, and the C# runsc on each case
#   scripts/container-e2e.sh golden [KIT]      rerecord the Go results (step containere2e)
#
# KIT defaults to /tmp/gvx-container-e2e; it has the layout of the
# sandbox-e2e kit. The images go to GVX_CONTAINER_IMAGES (default
# /var/tmp/gvx-images), outside the repository: tests/containers/images.txt
# pins them by digest and oracle/containerimages.go (Go, not the port)
# unpacks them.
#
# Environment: GVX_CONTAINER_E2E_RUNTIME=go runs the tests against the Go
# runsc of the kit, which checks the harness; GVX_CONTAINER_E2E_DEBUG=1 keeps
# C# runsc debug logs in KIT/logs; BENCH_RUNS sets the runs per case and
# runtime (default 3); GVX_CONTAINER_E2E_ONLY=a,b limits `golden` to some
# cases. Results go to KIT/results.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
mode=test
case "${1:-}" in
  test|kit|images|bench|golden) mode="$1"; shift ;;
esac
kit="$(realpath -m "${1:-/tmp/gvx-container-e2e}")"
[ $# -gt 0 ] && shift
images="$(realpath -m "${GVX_CONTAINER_IMAGES:-/var/tmp/gvx-images}")"
export PATH="/root/.dotnet:$PATH"
dotnet="${DOTNET:-$(command -v dotnet || echo /root/.dotnet/dotnet)}"

if [ "$(id -u)" != 0 ]; then
  echo "container-e2e: runsc needs root" >&2
  exit 1
fi

# runsc gofer pivots the root of its mount namespace. Never let it run in the
# session's own namespace: re-exec in a fresh private mount namespace.
if [ "${GVX_CONTAINER_E2E_MNTNS:-}" != "$(readlink /proc/self/ns/mnt)" ]; then
  if [ -n "${GVX_CONTAINER_E2E_UNSHARING:-}" ]; then
    echo "container-e2e: could not enter a private mount namespace" >&2
    exit 1
  fi
  export GVX_CONTAINER_E2E_UNSHARING=1
  exec unshare -m --propagation private -- /bin/sh -c 'GVX_CONTAINER_E2E_MNTNS="$(readlink /proc/self/ns/mnt)" exec "$0" "$@"' "$0" ${mode} "$kit" "$@"
fi

# The kit is the sandbox-e2e kit: the Go runsc, the C# runsc (Native AOT),
# the C sidecars, and sandboxprobe, which makes network namespaces and waits
# for restores.
if [ "$mode" = kit ] || { [ "$mode" != images ] && [ ! -x "$kit/cs/runsc" ]; }; then
  GVX_SANDBOX_E2E_MNTNS= GVX_SANDBOX_E2E_UNSHARING= "$root/scripts/sandbox-e2e.sh" kit "$kit"
fi
[ "$mode" = kit ] && exit 0

(cd "$root/oracle" && go run . container-images "$images")
[ "$mode" = images ] && exit 0
mkdir -p "$kit/results"

case "$mode" in
  test)
    GVX_CONTAINER_E2E="$kit" GVX_CONTAINER_IMAGES="$images" "$dotnet" test --project "$root/tests/Gvx.Tests" -- --filter-trait "Category=Container"
    ;;
  golden)
    GVX_CONTAINER_IMAGES="$images" GVX_CONTAINER_E2E_KIT="$kit" GVX_GOLDEN_ONLY=containere2e "$root/scripts/gen.sh"
    ;;
  bench)
    # Each case runs BENCH_RUNS times under each runtime, interleaved: the
    # host's runc (native baseline, on an overlayfs root mounted in this
    # private mount namespace), the Go runsc, and the C# runsc. A RESULT
    # line has the case, the runtime, the verdict against the golden data,
    # the median wall time in ms, the median peak RSS of the largest process
    # in KiB, the median peak of the container's memory cgroup in KiB, and
    # the number of runs. BENCH_RUNTIMES overrides the runtimes; each
    # argument is a case pattern, run in the order given.
    export BENCH_RUNS="${BENCH_RUNS:-3}"
    runtimes="${BENCH_RUNTIMES:-native,go,cs}"
    if [ -x /usr/bin/runc ] || [ "$runtimes" != native,go,cs ]; then :; else runtimes=go,cs; fi
    out="$kit/results/bench-$(date -u +%Y%m%dT%H%M%SZ).tsv"
    (cd "$root/oracle" && go build -o "$kit/results/oracle" .)
    status=0
    [ $# -gt 0 ] || set -- '*'
    for pattern in "$@"; do
      (cd "$root/oracle" && "$kit/results/oracle" containere2e-run "$kit" "$images" "$runtimes" "$pattern") | tee -a "$out.log" || status=1
    done
    grep '^RESULT' "$out.log" | cut -f2- > "$out"
    echo "container-e2e: results in $out"
    exit $status
    ;;
esac

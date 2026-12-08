#!/usr/bin/env bash
# Whole-system differential harness: the Go runsc and the C# runsc run the
# same container workloads. See docs/port/sandbox-e2e.md.
#
# Usage (as root on a Linux amd64 host):
#   scripts/sandbox-e2e.sh [test] [KIT]   build the kit, then run the Sandbox tests
#   scripts/sandbox-e2e.sh kit [KIT]      only build the kit
#   scripts/sandbox-e2e.sh bench [KIT]    time both runtimes on the same bundles
#
# KIT defaults to /tmp/gvx-sandbox-e2e. The kit holds the probes and data
# files (rootfs), the Go runsc with its sidecars (go), the C sidecars
# (sidecars), and the self-contained C# runsc (cs). The golden data itself
# comes from scripts/gen.sh (step sandboxe2e).
#
# Environment: GVX_SANDBOX_E2E_DEBUG=1 makes the C# runsc write debug logs to
# KIT/logs/CASE; GVX_SANDBOX_E2E_RUNTIME=go runs the tests against the Go
# runsc of the kit, which checks the harness itself; BENCH_RUNS sets the number of timed starts (default 10);
# BENCH_FLAGS adds runsc flags to every bench run.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
mode=test
case "${1:-}" in
  test|kit|bench) mode="$1"; shift ;;
esac
kit="$(realpath -m "${1:-/tmp/gvx-sandbox-e2e}")"
export PATH="/root/.dotnet:$PATH"
dotnet="${DOTNET:-$(command -v dotnet || echo /root/.dotnet/dotnet)}"

if [ "$(id -u)" != 0 ]; then
  echo "sandbox-e2e: runsc needs root" >&2
  exit 1
fi

build_kit() {
  (cd "$root/oracle" && go run . sandboxe2e-kit "$kit")
  # The C# runsc is self-contained: the sandbox process runs with an empty
  # environment, so an app host could not find a shared .NET runtime.
  rm -rf "$kit/cs"
  "$dotnet" publish "$root/tools/Gvx.Runsc.Cli" -c Release -r linux-x64 --self-contained -o "$kit/cs" -v quiet -nologo
  "$dotnet" publish "$root/tools/Gvx.Sentry.Cli" -c Release -r linux-x64 --self-contained -o "$kit/cs/gvisor-bin" -v quiet -nologo
  cp "$kit"/sidecars/* "$kit/cs/gvisor-bin/"
  # Without directfs the sandbox runs as nobody; it must reach the sidecars.
  chmod -R o+rX "$kit"
  d="$(dirname "$kit")"
  while [ "$d" != / ]; do
    if [ -z "$(find "$d" -maxdepth 0 -perm -o+x)" ]; then
      echo "sandbox-e2e: warning: $d is not searchable by others; the --directfs=false cases will fail. Pick a KIT elsewhere." >&2
    fi
    d="$(dirname "$d")"
  done
}

if [ "$mode" != bench ] || [ ! -x "$kit/cs/runsc" ]; then
  build_kit
fi
[ "$mode" = kit ] && exit 0

if [ "$mode" = test ]; then
  GVX_SANDBOX_E2E="$kit" "$dotnet" test --project "$root/tests/Gvx.Tests" -- --filter-trait "Category=Sandbox"
  exit
fi

# bench: wall time from `runsc run` to its exit for a trivial static binary,
# then the microbench probe inside the sandbox.
runs="${BENCH_RUNS:-10}"
work="$(mktemp -d /tmp/sandbox-e2e-bench.XXXXXX)"
chmod 755 "$work"
cleanup() {
  grep -o " $work/[^ ]*" /proc/self/mountinfo | sort -r | while read -r m; do umount -l "$m" || true; done
  rm -rf "$work"
}
trap cleanup EXIT
# bundle ARGS...: writes a fresh bundle and prints its directory.
bundle() {
  local b
  b="$(mktemp -d "$work/b.XXXXXX")"
  chmod 755 "$b"
  cp -a --link "$kit/rootfs" "$b/rootfs"
  local args
  args="$(printf '"%s",' "$@")"
  cat > "$b/config.json" <<EOF
{"ociVersion":"1.0.0","process":{"terminal":false,"user":{"uid":0,"gid":0},"args":[${args%,}],"env":["PATH=/bin"],"cwd":"/","noNewPrivileges":true},
"root":{"path":"rootfs","readonly":false},"hostname":"runsc",
"mounts":[{"destination":"/proc","type":"proc","source":"proc"},{"destination":"/tmp","type":"tmpfs","source":"tmpfs"}],
"linux":{"namespaces":[{"type":"pid"},{"type":"network"},{"type":"ipc"},{"type":"uts"},{"type":"mount"}]}}
EOF
  echo "$b"
}
# run RUNTIME BUNDLE: runs the bundle; prints its output; returns runsc's status.
run() {
  local b="$2"
  env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin "$kit/$1/runsc" --root="$work/root-$1" --platform=systrap --network=none ${BENCH_FLAGS:-} \
    run --bundle="$b" "bench-$(basename "$b" | tr -d .)" < /dev/null
}
mkdir -p "$work/root-go" "$work/root-cs"
# Process start cost: runsc execs itself (gofer) and the Sentry for every
# container, so each start pays it three times.
for rt in go cs; do
  t0=$(date +%s%N)
  for _ in $(seq "$runs"); do env -i "$kit/$rt/runsc" --version > /dev/null; done
  t1=$(date +%s%N)
  echo "cli-start $rt: $(((t1 - t0) / runs / 1000000)) ms mean over $runs runs (runsc --version)"
done
for rt in go cs; do
  total=0 ok=0 status=0 err=""
  for _ in $(seq "$runs"); do
    b="$(bundle /cstatic)"
    t0=$(date +%s%N)
    if out="$(run "$rt" "$b" 2>&1)"; then
      t1=$(date +%s%N)
      total=$((total + t1 - t0)); ok=$((ok + 1))
    else
      status=$?; err="$(echo "$out" | tail -1)"
    fi
  done
  if [ "$ok" -gt 0 ]; then
    echo "start-to-exit $rt: $((total / ok / 1000000)) ms mean over $ok runs (cstatic)"
  else
    echo "start-to-exit $rt: failed (exit $status): $err"
  fi
done
for rt in go cs; do
  b="$(bundle /microbench getpid open_close pipe_pingpong futex_pingpong)"
  if out="$(run "$rt" "$b" 2>&1)"; then
    echo "$out" | sed -n 's/^MICROBENCH {"name":"\([^"]*\)".*"ns_per_op":\([0-9.]*\).*/microbench '"$rt"' \1: \2 ns\/op/p'
  else
    echo "microbench $rt: failed: $(echo "$out" | tail -1)"
  fi
done

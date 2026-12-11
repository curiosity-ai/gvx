#!/usr/bin/env bash
# Run the Go reference benchmarks and their C# twins, then write a comparison
# table to docs/port/benchmarks.md. Exits non-zero if any C# benchmark is
# slower than Go by more than the noise tolerance (default 5%).
#
#   scripts/bench-compare.sh [filter] [gofilter]
#
# filter is a C# BenchmarkDotNet glob (default '*'). gofilter is a Go -bench
# regexp (default '.'); pass one on shared machines to skip unrelated Go runs.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
filter="${1:-*}"
gofilter="${2:-.}"
out="$root/artifacts/bench"
rm -rf "$out" && mkdir -p "$out"
dotnet="${DOTNET:-$(command -v dotnet || echo /root/.dotnet/dotnet)}"
export DOTNET="$dotnet" DOTNET_ROOT="${DOTNET_ROOT:-$(dirname "$(readlink -f "$dotnet")")}"
export PATH="$DOTNET_ROOT:$PATH"

# syscallsgolden holds the syscall benchmarks: importing pkg/sentry/syscalls/linux
# registers the real syscall tables, which the main oracle package must not see.
(cd "$root/oracle" && go test -run '^$' -bench "$gofilter" -benchmem -count 5 -benchtime 300ms . ./syscallsgolden) > "$out/go.txt"
"$dotnet" run -c Release --project "$root/bench/Gvx.Benchmarks" -- \
    --filter "$filter" --artifacts "$out/dotnet" > "$out/dotnet.log"
python3 "$root/scripts/bench_report.py" "$out/go.txt" "$out/dotnet/results" "$root/docs/port/benchmarks.md"

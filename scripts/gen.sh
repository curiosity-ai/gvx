#!/usr/bin/env bash
# Regenerate golden data and generated C# sources from the Go reference.
# Outputs are deterministic; CI-style check: run, then `git diff --exit-code`.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/oracle"
# The ABI generator writes the Go struct registry that the golden step compiles.
go run . abi-cs "$root/src/Gvx.Abi/Generated" "$root/oracle/abi_registry_gen.go"
# The state golden step saves statefixture types; regenerate their stateify code.
go run z.gfire.dev/gvx/tools/gostateify -root . -partition-by-tier=false -pkg ./statefixture
# Build into a scratch directory so a failing step keeps the old data.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
go run . golden "$tmp/golden"
# The compiled image is mostly block padding; store it compressed.
gzip -9n "$tmp/golden/erofs/test.img"
rm -rf "$root/tests/golden"
mv "$tmp/golden" "$root/tests/golden"
go run . errno-cs "$root/src/Gvx.Base/Errors/Errno.g.cs"
go run . cpuid-cs "$root/src/Gvx.Base/Cpuid/Generated"
echo "gen: ok"

#!/usr/bin/env bash
# Regenerate golden data and generated C# sources from the Go reference.
# Outputs are deterministic; CI-style check: run, then `git diff --exit-code`.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/oracle"
# The ABI generator writes the Go struct registry that the golden step compiles.
go run . abi-cs "$root/src/Gvx.Abi/Generated" "$root/oracle/abi_registry_gen.go"
rm -rf "$root/tests/golden"
go run . golden "$root/tests/golden" 2>/dev/null
# The compiled image is mostly block padding; store it compressed.
gzip -9n "$root/tests/golden/erofs/test.img"
go run . errno-cs "$root/src/Gvx.Base/Errors/Errno.g.cs"
echo "gen: ok"

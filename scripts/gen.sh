#!/usr/bin/env bash
# Regenerate golden data and generated C# sources from the Go reference.
# Outputs are deterministic; CI-style check: run, then `git diff --exit-code`.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/oracle"
rm -rf "$root/tests/golden"
go run . golden "$root/tests/golden" 2>/dev/null
# The compiled image is mostly block padding; store it compressed.
gzip -9n "$root/tests/golden/erofs/test.img"
go run . errno-cs "$root/src/Gvx.Base/Errors/Errno.g.cs"
echo "gen: ok"

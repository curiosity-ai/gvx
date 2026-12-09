#!/usr/bin/env bash
# Regenerate golden data and generated C# sources from the Go reference.
# Outputs are deterministic; CI-style check: run, then `git diff --exit-code`.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/oracle"
# Golden steps share one process. A second os.File on another File's
# descriptor lets a finalizer close the number after a later step reused it.
if grep -rn --include='*.go' 'os\.NewFile([^)]*\.Fd()' . ; then
  echo "gen: wrap a dup of the descriptor instead (see CLAUDE.md section 2)" >&2
  exit 1
fi
# The ABI generator writes the Go struct registry that the golden step compiles.
go run . abi-cs "$root/src/Gvx.Abi/Generated" "$root/oracle/abi_registry_gen.go"
# Real segment set instantiations for the segment golden step (oracle/segsetgen.go).
go run . segset-go "$root/oracle/segset_gen.go"
# Copies of systrap files for the benchmarks of bench_systrap_test.go.
go run . systrap-bench-go "$root/oracle/systrapbench"
# A package copy of the kvm shadow for the benchmarks of bench_kvm_test.go.
go run . kvm-bench-go "$root/oracle/testdata/kvmbench"
# A package copy of the slimvm shadow for the benchmarks of bench_slimvm_test.go.
go run . slimvm-bench-go "$root/oracle/testdata/slimvmbench"
# The state golden step saves statefixture types; regenerate their stateify code.
go run z.gfire.dev/gvx/tools/gostateify -root . -partition-by-tier=false -pkg ./statefixture
# Build into a scratch directory so a failing step keeps the old data.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
go run . golden "$tmp/golden"
# The compiled image is mostly block padding; store it compressed.
if [ -e "$tmp/golden/erofs/test.img" ]; then
  gzip -9n "$tmp/golden/erofs/test.img"
fi
if [ -z "${GVX_GOLDEN_ONLY:-}" ]; then
  # A full run replaces everything, so data of removed steps disappears.
  rm -rf "$root/tests/golden"
  mv "$tmp/golden" "$root/tests/golden"
else
  # A partial run replaces only the directories of the steps it ran.
  mkdir -p "$root/tests/golden"
  for d in "$tmp/golden"/*/; do
    [ -d "$d" ] || continue
    name="$(basename "$d")"
    rm -rf "$root/tests/golden/$name"
    mv "$d" "$root/tests/golden/$name"
  done
fi
go run . errno-cs "$root/src/Gvx.Base/Errors/Errno.g.cs"
go run . cpuid-cs "$root/src/Gvx.Base/Cpuid/Generated"
go run . x86asm-cs "$root/src/Gvx.Platform/X86asm/Generated"
go run . hostfs-fold-cs "$root/src/Gvx.Sentry/Fsimpl/Hostfs/Generated/FoldTable.g.cs"
go run . gorand-cs "$root/src/Gvx.Base/MathRand/RngCooked.g.cs"
# The custom metrics of netstack.Metrics (oracle/netstackmetricgolden).
go run . netstack-metrics-cs "$root/src/Gvx.Sentry/Socket/Netstack/Generated/NetstackMetrics.g.cs"
# The C# state model of Sentry checkpoints (oracle/stateifycs.go).
go run . stateify-cs "$root/src/Gvx.Sentry/StateModel/Generated" "$root/oracle/stateify_types.txt"
(cd "$root" && python3 scripts/tcpip-stats-cs.py src/Gvx.Sentry/Socket/Netstack/TcpipStatsModel.cs)
# Protobuf messages: the Go tree ships only .pb.go files, so the oracle dumps
# their embedded descriptors and protoc (from the Grpc.Tools package) emits C#.
dotnet="${DOTNET:-$(command -v dotnet || echo /root/.dotnet/dotnet)}"
"$dotnet" restore "$root/src/Gvx.Proto/Gvx.Proto.csproj" >/dev/null
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) rid=linux_x64 ;; Linux-aarch64) rid=linux_arm64 ;;
  Darwin-*) rid=macosx_x64 ;; *) rid=windows_x64 ;;
esac
protoc="${NUGET_PACKAGES:-$HOME/.nuget/packages}/grpc.tools/2.86.0/tools/$rid/protoc"
chmod +x "$protoc" 2>/dev/null || true
go run . proto-descriptors "$tmp/protos.pb"
protos="$(cd "$root/.references" && grep -h '^// source:' $(find pkg sandboxexec -path '*_go_proto/*.pb.go') | sed 's|// source: ||' | sort -u)"
# The containerd and cgroups APIs that internal/gvxshim and pkg/shim/v1 use.
protos="$protos $(cat "$tmp/protos.pb.containerd")"
rm -rf "$root/src/Gvx.Proto/Generated" && mkdir -p "$root/src/Gvx.Proto/Generated"
"$protoc" --descriptor_set_in="$tmp/protos.pb" --csharp_out="$root/src/Gvx.Proto/Generated" \
    --csharp_opt=file_extension=.g.cs,base_namespace=Gvx $protos
# gRPC service stubs for the files that declare services (those with a
# _grpc.pb.go twin), from the grpc_csharp_plugin that ships next to protoc.
grpcprotos="$(cd "$root/.references" && grep -h '^// source:' $(find pkg sandboxexec -path '*_go_proto/*_grpc.pb.go') | sed 's|// source: ||' | sort -u)"
grpcplugin="$(dirname "$protoc")/grpc_csharp_plugin"
chmod +x "$grpcplugin" 2>/dev/null || true
"$protoc" --descriptor_set_in="$tmp/protos.pb" --plugin=protoc-gen-grpc="$grpcplugin" \
    --grpc_out="$root/src/Gvx.Proto/Generated" --grpc_opt=file_suffix=Grpc.g.cs,base_namespace=Gvx $grpcprotos
python3 "$root/scripts/proto-fixup.py" $(find "$root/src/Gvx.Proto/Generated" -name '*.g.cs')
echo "gen: ok"

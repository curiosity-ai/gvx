"""Generate the package checklist section of TODO.md from the Go import graph.

Usage: python3 scripts/gen-todo.py > /tmp/pkgs.md
Packages are grouped by dependency level (0 = imports no gvx package), so
porting in level order never needs an unported dependency. Status comes from
PORTED below; update it when a package lands.
"""
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
REF = os.path.join(ROOT, ".references")
P = "z.gfire.dev/gvx/"

# Package path -> C# location. "partial" marks packages only partly ported.
PORTED = {
    "pkg/bits": "Gvx.Base/Bits.cs",
    "pkg/bitmap": "Gvx.Base/Bitmap.cs",
    "pkg/hostarch": "Gvx.Base/HostArch/",
    "pkg/abi/linux/errno": "Gvx.Base/Errors/Errno.g.cs",
    "pkg/errors/linuxerr": "Gvx.Base/Errors/LinuxErr.cs",
    "pkg/errors": "Gvx.Base/Errors/LinuxErr.cs (Errno replaces errors.Error)",
    "pkg/tcpip/checksum": "Gvx.Base/Tcpip/Checksum.cs",
    "pkg/erofs": "Gvx.Erofs/",
    "pkg/marshal": "Gvx.Base/Marshalling/Marshaller.cs (generic over unmanaged T)",
    "pkg/marshal/primitive": "Gvx.Base/Marshalling/Marshaller.cs (generic over unmanaged T)",
    "pkg/abi/sentry": "Gvx.Abi/Generated/Sentry (1 constant)",
    "pkg/abi/gasket": "Gvx.Abi/Generated/Gasket (4 structs, Ioctl type), Gvx.Abi/Gasket/Gasket.cs (ioctls, Ioctl.ToString)",
    "pkg/abi/tpu": "Gvx.Abi/Generated/Tpu (14 constants), Gvx.Abi/Tpu/Tpu.cs (interrupt maps)",
    "pkg/abi/ib": "Gvx.Abi/Generated/Ib (163 constants, 6 structs), Gvx.Abi/Ib/Ib.cs (RDMAVerbsIoctl, sizes)",
    "pkg/abi/nvgpu": "Gvx.Abi/Generated/Nvgpu (555 constants, 174 structs, 188 accessors), Gvx.Abi/Nvgpu/Nvgpu.cs (interfaces, 12 hand-ported methods, sizes)",
    "pkg/abi/linux": "Gvx.Abi/Generated and Gvx.Abi/Linux.*.cs (TaskSize host probing moves to the platform layer)",
    "pkg/abi": "Gvx.Abi/Flag.cs, Gvx.Abi/OS.cs",
    "pkg/safemem": "Gvx.Memory/Block.cs, BlockSeq.cs, IO.cs",
    "pkg/usermem": "Gvx.Memory/Usermem/",
    "pkg/waiter": "Gvx.Base/Waiter/Waiter.cs",
    "pkg/context": "Gvx.Base/Context/Context.cs",
    "pkg/buffer": "Gvx.Buffer/",
    "pkg/tcpip/seqnum": "Gvx.Tcpip/Seqnum/Seqnum.cs",
    "pkg/tcpip/hash/jenkins": "Gvx.Tcpip/Hash/Jenkins/Sum32.cs",
    "pkg/rand": "Gvx.Base/Rand/Rand.cs",
    "pkg/ringdeque": "Gvx.Base/Ringdeque/",
    "pkg/binary": "Gvx.Base/Binary/Binary.cs",
    "pkg/cleanup": "Gvx.Base/Cleanup.cs",
    "pkg/fspath": "Gvx.Base/Fspath/",
    "pkg/linewriter": "Gvx.Base/Linewriter/Writer.cs",
    "pkg/pool": "Gvx.Base/Pool.cs",
    "pkg/ilist": "Gvx.Base/Ilist/List.cs",
    "pkg/syserr": "Gvx.Base/Syserr/Syserr.cs",
    "pkg/log": "Gvx.Base/Log/",
    "pkg/sentry/limits": "Gvx.Sentry/Limits/",
    "pkg/sentry/arch": "Gvx.Sentry/Arch/ (registers proto conversion pending)",
    "pkg/sentry/arch/fpu": "Gvx.Sentry/Arch/Fpu/",
    "pkg/sentry/ktime": "Gvx.Sentry/Ktime/",
    "pkg/timing": "Gvx.Sentry/Timing/",
    "runsc/starttime": "Gvx.Sentry/Starttime/",
    "pkg/seccomp": "Gvx.Sentry/Seccomp/ (SetFilterInChild not ported)",
    "pkg/seccomp/precompiledseccomp": "Gvx.Sentry/Seccomp/",
    "pkg/state/pretty": "Gvx.State/Pretty/",
    "pkg/refs": "Gvx.Base/Refs/Refs.cs",
    "internal/weakmap": "Gvx.Base/Weakmap/WeakMap.cs",
    "pkg/tcpip/transport/tcpconntrack": "Gvx.Tcpip/Transport/Tcpconntrack/",
    "pkg/bpf": "Gvx.Abi/Bpf/",
    "pkg/sentry/unimpl": "Gvx.Sentry/Unimpl/",
    "pkg/sentry/uniqueid": "Gvx.Sentry/UniqueId/",
    "pkg/sentry/socket/netlink/nlmsg": "Gvx.Sentry/Socket/Netlink/Nlmsg/",
    "pkg/sentry/state/checkpointfiles": "Gvx.Sentry/State/CheckpointFiles.cs",
    "pkg/state/wire": "Gvx.State/Wire/",
    "pkg/compressio": "Gvx.State/Compressio/ (compressed bytes differ from Go; cross-decoding proven)",
    "pkg/state/statefile": "Gvx.State/Statefile/",
    "pkg/atomicbitops": "Gvx.Base/AtomicBitops/",
    "pkg/sync": "Gvx.Base/Sync/",
    "pkg/sync/locking": "not needed: debug-only lock-order checker, no-ops in normal builds",
    "pkg/sleep": "Gvx.Base/Sleep/",
    "pkg/cpuid": "Gvx.Base/Cpuid/ (Darwin and Windows arm64 probing uses .NET intrinsics)",
    "pkg/tcpip": "Gvx.Tcpip/*.cs",
    "pkg/tcpip/header": "Gvx.Tcpip/Header/",
    "pkg/tcpip/faketime": "Gvx.Tcpip/Faketime/",
    "pkg/tcpip/ports": "Gvx.Tcpip/Ports/",
    "pkg/tcpip/transport": "Gvx.Tcpip/Transport/",
    "pkg/tcpip/internal/tcp": "Gvx.Tcpip/Internal/Tcp/",
    "pkg/secio": "Gvx.Base/Secio/Secio.cs",
    "pkg/goid": "Gvx.Interop/HostThread.cs (ManagedId)",
    "pkg/hosttid": "Gvx.Interop/HostThread.cs (Current)",
    "pkg/gohacks": "not needed: spans, MemoryMarshal, and Encoding replace the unsafe string and slice casts",
    "pkg/sentry/loader/vdsodata": "Gvx.Sentry/Loader/VdsoData.cs (images embedded from .references)",
    "pkg/sentry/hostcpu": "Gvx.Sentry/HostCpu.cs",
    "pkg/sentry/kernel/sched": "Gvx.Sentry/Kernel/Sched.cs",
    "pkg/sentry/kernel/version": "Gvx.Sentry/Kernel/Version.cs",
    "pkg/sentry/platform/interrupt": "Gvx.Sentry/Platform/Interrupt.cs",
    "pkg/oci": "Gvx.Oci/ (tar to EROFS compile path; registry, store, and cache pending)",
}
PARTIAL = {
    "pkg/state": "Gvx.State/State/ plus the Gvx.State.Generators source generator; legacy wire engine only, graph engine pending",
    "pkg/tcpip/stack": "Gvx.Tcpip/Stack/ (PacketBuffer, NIC, routes, Stack, demuxer); remaining: neighbor cache, policy rules, DAD, iptables, GRO",
}


def main():
    env = dict(os.environ, GOOS="linux", GOARCH="amd64")
    out = subprocess.run(["go", "list", "-f", "{{.ImportPath}}|{{join .Imports \" \"}}", "./..."],
                         cwd=REF, env=env, capture_output=True, text=True, check=True).stdout
    deps = {}
    for line in out.splitlines():
        p, imps = line.split("|")
        deps[p] = [i for i in imps.split() if i.startswith(P)]
    lvl = {}

    def level(p, stack=()):
        if p in lvl:
            return lvl[p]
        if p in stack:
            return 0
        ds = [d for d in deps.get(p, []) if d in deps]
        lvl[p] = 0 if not ds else 1 + max(level(d, stack + (p,)) for d in ds)
        return lvl[p]

    for p in deps:
        level(p)

    def lines(rel):
        d = os.path.join(REF, rel)
        return sum(sum(1 for _ in open(os.path.join(d, f)))
                   for f in os.listdir(d) if f.endswith(".go") and not f.endswith("_test.go"))

    by_level = {}
    for p in deps:
        by_level.setdefault(lvl[p], []).append(p[len(P):])
    total = done = 0
    body = []
    for L in sorted(by_level):
        body.append(f"\n### Level {L}\n")
        for rel in sorted(by_level[L]):
            n = lines(rel)
            total += n
            if rel in PORTED:
                done += n
                body.append(f"- [x] `{rel}` ({n} lines): `{PORTED[rel]}`")
            elif rel in PARTIAL:
                body.append(f"- [ ] `{rel}` ({n} lines): partial, `{PARTIAL[rel]}`")
            else:
                body.append(f"- [ ] `{rel}` ({n} lines)")
    print(f"Ported: {len(PORTED)} of {len(deps)} packages, {done} of {total} non-test Go lines ({100 * done / total:.2f}%).")
    print("\n".join(body))


if __name__ == "__main__":
    main()

# Port To-Do List

This file tracks the C# port of `.references/` (about 929,000 in-scope non-test Go lines in 387 packages for `linux/amd64`, plus host-specific files for Windows and macOS; Android is out of scope). Work top to bottom. Section 4 lists every Go package in dependency order. Regenerate it with `python3 scripts/gen-todo.py` after a package lands, then paste the output over Section 4.

## 1. Infrastructure

- [x] Move the Go tree into `.references/` and disable `.github/workflows/*.yml`.
- [x] Install the .NET 11 SDK; create `gvx.slnx`, `Directory.Build.props`, central package versions.
- [x] Go oracle module (`oracle/`) with golden-data writer and generated C# (`Errno.g.cs`).
- [x] Differential test harness (`tests/Gvx.Tests`, `tests/golden`).
- [x] Benchmark harness and Go comparison gate (`bench/`, `scripts/bench-compare.sh`).
- [x] New C# CI workflow (`.github/workflows/dotnet.yml`): build, test, `gen.sh` cleanliness, benchmark smoke run on linux-x64, linux-arm64, win-x64, win-arm64, osx-arm64. Removed: CI and CD run only in Azure DevOps (`.azure-devops/`).
- [x] Code generator replacing `tools/gostateify` (`*_state_autogen.go`): a Roslyn source generator that emits checkpoint save and load code.
- [x] Replace `go_marshal` (`*_abi_autogen_unsafe.go`): `oracle/abigen.go` emits blittable structs; `Marshaller` generics replace per-type methods.
- [x] Port the Go template generics (`*_list.go`, `*_set.go`, `*_refs.go` instantiations) as C# generics: `ilist` as `List<T, TLinker>` (`Gvx.Base/Ilist/List.cs`), segment sets as `SegmentSet<TKey, TValue, TFunctions>` (`Gvx.Base/Segment/Set.cs`), and the reference counts of `refs` as `AtomicRefCount` (`Gvx.Base/Refs/Refs.cs`).
- [x] Native AOT publishing for `rungvx` with trimming warnings as errors (`tools/Gvx.Rungvx.Cli`, `IlcTreatWarningsAsErrors`). `rungvx --version` takes 12 to 15 ms, against 26 to 29 ms in Go; `--help` 15 ms against 23 ms (`scripts/rungvx-e2e.sh bench`).
- [x] Native AOT publishing for `runsc` and `gvisor_sentry` (`tools/Directory.Build.props`: non-PIE, no dehydration). `runsc --version` takes 3.5 ms, as Go does.
- [x] Source-generate the `Gvx.Specs` type model (`SpecGenerator` in `Gvx.State.Generators`). Reading the spec cost 5 ms per process under Native AOT, against 0.7 ms in Go; the timeline step now takes 0.3 ms.

## 2. Phases

Each phase ends with its subsystem passing differential tests against the Go oracle and the benchmark gate.

1. **Foundations (levels 0 to 4).** Utilities, ABI, errors, sync primitives, atomics, buffers, logging, `safemem`, `usermem`, `marshal`, `state`.
2. **Netstack (`pkg/tcpip/**`).** Headers, buffer views, link endpoints, IPv4/IPv6, TCP, UDP, ICMP, NAT. Golden data: packets produced by the Go stack; benchmark: TCP throughput over a loopback pair.
3. **Images (`pkg/oci`, `pkg/erofs`).** Tar to EROFS compiler, layer cache, registry pull. Golden data: byte-identical `.erofs` output for the same tar.
4. **Sentry core (`pkg/sentry/kernel`, `mm`, `vfs`, `fsimpl/*`, `syscalls/linux`).** The largest phase. Golden data: syscall traces from guest probes in `internal/acceptprog`.
5. **Platforms.** `systrap` and `ptrace` (Linux; `kvm` and `slimvm` are intentionally not ported, see `docs/port/divergences.md`), `whpx` and `winsystrap` (Windows, P/Invoke to `WinHvPlatform.dll`), `hvf` (macOS, `Hypervisor.framework`). These need `Gvx.Interop`.
6. **Host lockdown (`pkg/hostlockdown`), networking backend (`pkg/netbackend`), `pkg/gvx` sandbox API, control protocol `gvx-ctrl/2`.**
7. **Front ends.** `cmd/rungvx` CLI, containerd shim (`internal/gvxshim`), `ext/` GPU extension. Android packaging is out of scope.
8. **End-to-end.** Port `e2e/` black-box tests to xUnit; run the same suite against the Go and C# binaries.

## 3. Current Order

Agreed with the owner: Linux first, then macOS and Windows. Android is out of scope.

1. **Linux boot.** Finish the `boot` command gaps (chroot setup, `--apply-caps`, rootless, OCI seccomp profiles, tundev) and strace, then run a container end to end with the C# `runsc`. Done: the C# `runsc` matches Go on all 43 `sandbox-e2e` cases (ptrace and systrap, directfs on and off), including gcc, python3, and an HTTP server run from the host root file system, the netgofer, and ID-mapped mounts.
2. **Whole-system validation.** Run the `internal/acceptprog` guest programs and real workloads under the Go and the C# `runsc` on the same bundles and compare their output. Cover ptrace and systrap. Real images: `scripts/container-e2e.sh` runs 31 cases in 10 pinned images (busybox, alpine, debian, python, node, golang with gcc, temurin, redis, postgres, nginx) under both runtimes (`docs/port/container-validation.md`); the checkpoint cases wait for whole-container checkpoint.
3. **Whole-system performance.** Compare container start time, syscall, file, pipe, and network benchmarks between the two runtimes. Close the package-level gaps (netbackend link, stateipc wake, aio hand-off, misaligned copies, systrap Switch, and the WireGuard transport AEAD: Seal and Open of 64 and 1420 bytes run 2 to 15% slower than Go's assembly, which interleaves ChaCha20 with Poly1305 in one pass). Run the full `bench-compare.sh` gate on a quiet machine.
4. **macOS and Windows** (`pkg/gvx`, `pkg/rungvx`, `internal/gvxshim`, `pkg/shim/v1/runsc`, the hostfs, ext4lite, and pgalloc host backends, booting through WHPX and HVF), in parallel with **checkpoint and restore** (kernel `SaveTo`/`LoadFrom`, file system, socket, and cgroup state).
5. **Remaining features** as needed: cgroup limit enforcement, GPU and TPU proxies, WireGuard netlink (done but for link save and restore).

## 4. Package Checklist
Ported: 366 of 371 packages, 824039 of 911460 non-test Go lines (90.41%).

### Level 0

- [x] `internal/testelf` (1022 lines): `none: fixtures come from oracle/testelfshadow`
- [x] `internal/weakmap` (184 lines): `Gvx.Base/Weakmap/WeakMap.cs`
- [x] `internal/xsys/unix` (53978 lines): `replaced by targeted P/Invoke in Gvx.Interop.Posix (add calls as ports need them)`
- [x] `pkg/abi` (172 lines): `Gvx.Abi/Flag.cs, Gvx.Abi/OS.cs`
- [x] `pkg/abi/linux/errno` (190 lines): `Gvx.Base/Errors/Errno.g.cs`
- [x] `pkg/abi/sentry` (39 lines): `Gvx.Abi/Generated/Sentry (1 constant)`
- [x] `pkg/abi/tpu` (166 lines): `Gvx.Abi/Generated/Tpu (14 constants), Gvx.Abi/Tpu/Tpu.cs (interrupt maps)`
- [x] `pkg/binary` (269 lines): `Gvx.Base/Binary/Binary.cs`
- [x] `pkg/bits` (178 lines): `Gvx.Base/Bits.cs`
- [x] `pkg/cleanup` (64 lines): `Gvx.Base/Cleanup.cs`
- [x] `pkg/coverage` (491 lines): `Gvx.Base/Coverage/ (default build; kcov needs Go compiler coverage counters)`
- [x] `pkg/eventchannel/eventchannel_go_proto` (132 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/gohacks` (122 lines): `not needed: spans, MemoryMarshal, and Encoding replace the unsafe string and slice casts`
- [x] `pkg/goid` (28 lines): `Gvx.Interop/HostThread.cs (ManagedId)`
- [x] `pkg/gvx/hostcerts` (1031 lines): `Gvx.Runsc/Hostcerts/`
- [x] `pkg/gvx/tuning` (556 lines): `Gvx.Base/Tuning/`
- [x] `pkg/hosttid` (33 lines): `Gvx.Interop/HostThread.cs (Current)`
- [x] `pkg/metric/metric_go_proto` (701 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/ringdeque` (154 lines): `Gvx.Base/Ringdeque/`
- [x] `pkg/secio` (142 lines): `Gvx.Base/Secio/Secio.cs`
- [x] `pkg/sentry/arch/registers_go_proto` (804 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/control/control_api_go_proto` (358 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/control/tpu_control_proto_go_proto` (906 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/fscheckpoint/fscheckpoint_proto_go_proto` (371 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/hostcpu` (324 lines): `Gvx.Sentry/HostCpu.cs`
- [x] `pkg/sentry/kernel/memevent/memory_events_go_proto` (131 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/kernel/sched` (122 lines): `Gvx.Sentry/Kernel/Sched.cs`
- [x] `pkg/sentry/kernel/version` (62 lines): `Gvx.Sentry/Kernel/Version.cs`
- [x] `pkg/sentry/loader/vdsodata` (70 lines): `Gvx.Sentry/Loader/VdsoData.cs (images embedded from .references)`
- [x] `pkg/sentry/pgalloc/pgalloc_metadata_go_proto` (448 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/platform/systrap/rseqarea` (91 lines): `Gvx.Sentry/Platform/Systrap/Rseqarea/`
- [x] `pkg/sentry/seccheck/points/points_go_proto` (5142 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/socket/netstack/events_go_proto` (124 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/state/checkpointfiles` (61 lines): `Gvx.Sentry/State/CheckpointFiles.cs`
- [x] `pkg/sentry/strace/strace_go_proto` (318 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/vfs/events_go_proto` (122 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/shim/v1/extension` (108 lines): `Gvx.Shim/`
- [x] `pkg/shim/v1/runtimeoptions` (430 lines): `Gvx.Shim/`
- [x] `pkg/shim/v1/taskserver/task_server_go_proto` (993 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/tcpip/checksum` (256 lines): `Gvx.Base/Tcpip/Checksum.cs`
- [x] `pkg/tcpip/hash/jenkins` (82 lines): `Gvx.Tcpip/Hash/Jenkins/Sum32.cs`
- [x] `pkg/tcpip/seqnum` (65 lines): `Gvx.Tcpip/Seqnum/Seqnum.cs`
- [x] `runsc/boot/pprof` (27 lines): `Gvx.Runsc/ (no-op, as upstream)`
- [x] `runsc/flag` (63 lines): `Gvx.Runsc/`
- [x] `runsc/mitigate` (436 lines): `Gvx.Runsc/`
- [x] `runsc/sandbox/bpf` (37 lines): `Gvx.Runsc/`
- [x] `runsc/version` (34 lines): `Gvx.Runsc/`
- [x] `sandboxexec/proto/sandbox_options_go_proto` (833 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`

### Level 1

- [ ] `internal/gvxshim` (4007 lines): partial, `Gvx.Runsc/Gvxshim/ (host-independent core), Gvx.Shim/Gvxshim/ (ttRPC service; Linux and macOS lifecycle, pinning, log, stop server, main; macOS LOCAL_PEERCRED and pthread_fchdir_np bind; Windows DACL and owner checks, NtCreateFile opens, file identities, LockFileEx locks, protected named pipes behind the IShimListener seam, WaitNamedPipeW absence check, pipe log sink, CancelSynchronousIo bounded I/O; Windows os.Root pinning (WinRoot), handle-relative rename, start path with a detached CreateProcessW child, delete path; start and delete flows pinned by the gvxshimwin host golden); remaining: a first pass of that host golden on a Windows runner`
- [x] `pkg/errors` (43 lines): `Gvx.Base/Errors/LinuxErr.cs (Errno replaces errors.Error)`
- [x] `pkg/fdchannel` (199 lines): `Gvx.Host/Fdchannel/`
- [x] `pkg/fspath` (299 lines): `Gvx.Base/Fspath/`
- [x] `pkg/gvx/control` (4128 lines): `Gvx.Runsc/Control/ (Linux, macOS, Windows)`
- [x] `pkg/hostlockdown` (4769 lines): `Gvx.Host/Hostlockdown/ (Linux, Windows, macOS)`
- [x] `pkg/hostos` (140 lines): `Gvx.Host/Hostos/`
- [x] `pkg/hostsyscall` (49 lines): `Gvx.Host/Hostsyscall/`
- [x] `pkg/memutil` (839 lines): `Gvx.Host/Memutil/`
- [x] `pkg/prometheus` (1982 lines): `Gvx.Prometheus/`
- [x] `pkg/rawfile` (777 lines): `Gvx.Host/Rawfile/`
- [x] `pkg/sentry/devices/tpuproxy/util` (59 lines): `Gvx.Sentry/Devices/Tpuproxy/Tpuproxy.cs (Util)`
- [x] `pkg/sentry/kernel/uncaught_signal_go_proto` (162 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/sentry/unimpl/unimplemented_syscall_go_proto` (134 lines): `Gvx.Proto/Generated/ (protoc from embedded descriptors)`
- [x] `pkg/shim/v1/runsccmd` (938 lines): `Gvx.Shim/V1/Runsccmd/ (go-runc subset in Gvx.Shim/GoRunc/)`
- [x] `pkg/shim/v1/taskserver` (134 lines): `Gvx.Shim/`
- [x] `pkg/state/wire` (839 lines): `Gvx.State/Wire/`
- [x] `pkg/sync` (1823 lines): `Gvx.Base/Sync/`
- [x] `runsc/console` (109 lines): `Gvx.Runsc/Console/`
- [x] `runsc/coretagprime` (85 lines): `Gvx.Runsc/Coretagprime/`

### Level 2

- [x] `cmd/containerd-shim-gvx-v2` (7 lines): `tools/Gvx.Gvxshim.Cli/`
- [x] `internal/lockdownprobe` (75 lines): `Gvx.Host/Hostlockdown/Report.cs (report only)`
- [x] `pkg/compressio` (1472 lines): `Gvx.State/Compressio/ (compressed bytes differ from Go; cross-decoding proven)`
- [x] `pkg/errors/linuxerr` (500 lines): `Gvx.Base/Errors/LinuxErr.cs`
- [x] `pkg/linewriter` (84 lines): `Gvx.Base/Linewriter/Writer.cs`
- [x] `pkg/pool` (78 lines): `Gvx.Base/Pool.cs`
- [x] `pkg/rand` (268 lines): `Gvx.Base/Rand/Rand.cs`
- [x] `pkg/state` (11220 lines): `Gvx.State/State/ plus the Gvx.State.Generators source generator (both engines)`
- [x] `pkg/sync/locking` (1221 lines): `not needed: debug-only lock-order checker, no-ops in normal builds`

### Level 3

- [x] `pkg/atomicbitops` (1783 lines): `Gvx.Base/AtomicBitops/`
- [x] `pkg/bitmap` (496 lines): `Gvx.Base/Bitmap.cs`
- [x] `pkg/hostarch` (1278 lines): `Gvx.Base/HostArch/`
- [x] `pkg/ilist` (328 lines): `Gvx.Base/Ilist/List.cs`
- [x] `pkg/log` (933 lines): `Gvx.Base/Log/`
- [x] `pkg/sentry/checkpoint` (86 lines): `Gvx.Sentry/Checkpoint/`
- [x] `pkg/sentry/socket/netlink/port` (160 lines): `Gvx.Sentry/Socket/Netlink/Port/`
- [x] `pkg/sleep` (608 lines): `Gvx.Base/Sleep/`
- [x] `pkg/state/pretty` (341 lines): `Gvx.State/Pretty/`
- [x] `pkg/state/statefile` (363 lines): `Gvx.State/Statefile/`
- [x] `pkg/tcpip/link/stopfd` (114 lines): `Gvx.Tcpip/Link/Stopfd/`
- [x] `pkg/waiter` (707 lines): `Gvx.Base/Waiter/Waiter.cs`

### Level 4

- [x] `pkg/context` (284 lines): `Gvx.Base/Context/Context.cs`
- [x] `pkg/cpuid` (3930 lines): `Gvx.Base/Cpuid/ (Darwin and Windows arm64 probing uses .NET intrinsics)`
- [x] `pkg/fd` (909 lines): `Gvx.Host/Fd/`
- [x] `pkg/fdnotifier` (568 lines): `Gvx.Host/Fdnotifier/`
- [x] `pkg/gomaxprocs` (173 lines): `Gvx.Base/Gomaxprocs/`
- [x] `pkg/marshal` (273 lines): `Gvx.Base/Marshalling/Marshaller.cs (generic over unmanaged T)`
- [x] `pkg/sentry/devices/nvproxy/nvconf` (586 lines): `Gvx.Sentry/Devices/Nvproxy/Nvconf/`
- [x] `pkg/sentry/fscheckpoint` (318 lines): `Gvx.Sentry/Fscheckpoint/`
- [x] `pkg/sentry/platform/interrupt` (124 lines): `Gvx.Sentry/Platform/Interrupt.cs`
- [x] `pkg/sentry/usage` (880 lines): `Gvx.Sentry/Usage/`
- [x] `pkg/syncevent` (652 lines): `Gvx.Base/Syncevent/`
- [x] `pkg/tcpip/link/sharedmem/pipe` (502 lines): `Gvx.Tcpip/Link/Sharedmem/Pipe/`
- [x] `pkg/timing` (990 lines): `Gvx.Sentry/Timing/`
- [x] `pkg/xdp` (1099 lines): `Gvx.Host/Xdp/ (the eBPF loader subset that replaces github.com/cilium/ebpf is Gvx.Host/Xdp/Ebpf)`
- [x] `webhook/pkg/injector` (266 lines): `Gvx.Runsc/Webhook/ (admission handler over the generated k8s.io type model, resource.Quantity, metav1.Time, jsonpatch, CreateConfiguration through the client-go subset)`

### Level 5

- [x] `pkg/abi/nvgpu` (26138 lines): `Gvx.Abi/Generated/Nvgpu (555 constants, 174 structs, 188 accessors), Gvx.Abi/Nvgpu/Nvgpu.cs (interfaces, 12 hand-ported methods, sizes)`
- [x] `pkg/marshal/primitive` (1742 lines): `Gvx.Base/Marshalling/Marshaller.cs (generic over unmanaged T)`
- [x] `pkg/refs` (378 lines): `Gvx.Base/Refs/Refs.cs`
- [x] `pkg/ring0/pagetables` (5904 lines): `Gvx.Platform/`
- [x] `pkg/sentry/platform/platformdesc` (136 lines): `Gvx.Sentry/Platform/Platformdesc/`
- [x] `pkg/sentry/seccheck/sinks/remote/wire` (156 lines): `Gvx.Sentry/Seccheck/`
- [x] `pkg/sentry/unimpl` (48 lines): `Gvx.Sentry/Unimpl/`
- [x] `pkg/sentry/uniqueid` (63 lines): `Gvx.Sentry/UniqueId/`
- [x] `pkg/tcpip/link/sharedmem/queue` (390 lines): `Gvx.Tcpip/Link/Sharedmem/Queue/`
- [x] `runsc/starttime` (136 lines): `Gvx.Sentry/Starttime/`
- [x] `webhook/pkg/cli` (122 lines): `Gvx.Runsc/Webhook/Cli.cs (flags, in-cluster config, HTTPS server, ChooseHostInterface)`

### Level 6

- [x] `pkg/abi/linux` (38348 lines): `Gvx.Abi/Generated and Gvx.Abi/Linux.*.cs (TaskSize host probing moves to the platform layer)`
- [x] `pkg/buffer` (1779 lines): `Gvx.Buffer/`
- [x] `runsc/config` (3011 lines): `Gvx.Runsc/Config/`
- [x] `webhook` (26 lines): `tools/Gvx.Webhook.Cli/ (WebhookCli.Main)`

### Level 7

- [x] `pkg/abi/gasket` (514 lines): `Gvx.Abi/Generated/Gasket (4 structs, Ioctl type), Gvx.Abi/Gasket/Gasket.cs (ioctls, Ioctl.ToString)`
- [x] `pkg/abi/ib` (1109 lines): `Gvx.Abi/Generated/Ib (163 constants, 6 structs), Gvx.Abi/Ib/Ib.cs (RDMAVerbsIoctl, sizes)`
- [x] `pkg/aio` (517 lines): `Gvx.Host/Aio/`
- [x] `pkg/bpf` (2469 lines): `Gvx.Abi/Bpf/`
- [x] `pkg/coretag` (107 lines): `Gvx.Host/Coretag/`
- [x] `pkg/ebpf` (307 lines): `Gvx.Abi/Ebpf/`
- [x] `pkg/erofs` (2184 lines): `Gvx.Erofs/`
- [x] `pkg/flipcall` (1094 lines): `Gvx.Gofer/Flipcall/`
- [x] `pkg/p9` (625 lines): `Gvx.Gofer/P9/ (this fork's p9 holds only type helpers)`
- [x] `pkg/pinring` (155 lines): `Gvx.Host/Pinring/`
- [x] `pkg/rdma` (713 lines): `Gvx.Host/Rdma/`
- [x] `pkg/sentry/fsimpl/lock` (3038 lines): `Gvx.Sentry/Fsimpl/Lock/`
- [x] `pkg/sentry/kernel/auth` (5219 lines): `Gvx.Sentry/Kernel/Auth/`
- [x] `pkg/sentry/ktime` (4070 lines): `Gvx.Sentry/Ktime/`
- [x] `pkg/sentry/limits` (466 lines): `Gvx.Sentry/Limits/`
- [x] `pkg/sentry/socket/netlink/nlmsg` (546 lines): `Gvx.Sentry/Socket/Netlink/Nlmsg/`
- [x] `pkg/sighandling` (268 lines): `Gvx.Host/Sighandling/`
- [x] `pkg/tcpip` (9312 lines): `Gvx.Tcpip/*.cs`
- [x] `runsc/cgroup` (3178 lines): `Gvx.Runsc/Cgroup/ (systemd D-Bus calls not ported)`
- [x] `runsc/cmd/metricserver/metricservercmd` (66 lines): `Gvx.Runsc/Cmd/Metricserver/`
- [x] `runsc/cmd/nvproxy` (155 lines): `Gvx.Runsc/Cmd/Nvproxy/`
- [x] `runsc/cmd/util` (299 lines): `Gvx.Runsc/Cmd/Util/`

### Level 8

- [x] `pkg/oci` (8802 lines): `Gvx.Oci/ (compile path, references, registry client, credentials, layer cache, image store, prune, archive save and load, push)`
- [x] `pkg/safecopy` (675 lines): `Gvx.Memory/Safecopy/ (fault recovery not portable)`
- [x] `pkg/seccomp` (3387 lines): `Gvx.Sentry/Seccomp/ (SetFilterInChild not ported)`
- [x] `pkg/tcpip/faketime` (456 lines): `Gvx.Tcpip/Faketime/`
- [x] `pkg/tcpip/header` (8425 lines): `Gvx.Tcpip/Header/`
- [x] `pkg/tcpip/internal/tcp` (86 lines): `Gvx.Tcpip/Internal/Tcp/`
- [x] `pkg/tcpip/ports` (850 lines): `Gvx.Tcpip/Ports/`
- [x] `pkg/tcpip/transport` (68 lines): `Gvx.Tcpip/Transport/`
- [x] `runsc/boot/procfs` (113 lines): `Gvx.Runsc/`
- [x] `runsc/specutils` (3437 lines): `Gvx.Runsc/Specutils/ and Gvx.Runsc/Specs/ (StartInNS, SetUIDGIDMappings, MaybeRunAsRoot pending)`

### Level 9

- [x] `pkg/eventfd` (225 lines): `Gvx.Host/Eventfd/`
- [x] `pkg/safemem` (984 lines): `Gvx.Memory/Block.cs, BlockSeq.cs, IO.cs`
- [x] `pkg/seccomp/precompiledseccomp` (614 lines): `Gvx.Sentry/Seccomp/`
- [x] `pkg/sentry/arch/fpu` (819 lines): `Gvx.Sentry/Arch/Fpu/`
- [x] `pkg/shim/v1/utils` (1090 lines): `Gvx.Shim/V1/Utils/`
- [x] `pkg/syserr` (784 lines): `Gvx.Base/Syserr/ plus Gvx.Tcpip/SyserrNetstack.cs`
- [x] `pkg/tcpip/transport/tcpconntrack` (508 lines): `Gvx.Tcpip/Transport/Tcpconntrack/`
- [x] `runsc/autoplatform` (242 lines): `Gvx.Runsc/Autoplatform/`
- [x] `runsc/donation` (136 lines): `Gvx.Runsc/Donation/`
- [x] `runsc/gofer/net/egressfilter` (149 lines): `Gvx.Runsc/`
- [x] `runsc/gvisorbinaries` (390 lines): `Gvx.Runsc/Gvisorbinaries/`
- [x] `sandboxexec/sandbox` (1470 lines): `Gvx.Runsc/Sandboxexec/Sandbox/`

### Level 10

- [x] `pkg/fsutil` (317 lines): `Gvx.Host/Fsutil/`
- [x] `pkg/sentry/hostfd` (273 lines): `Gvx.Sentry/Hostfd/`
- [x] `pkg/sentry/hostmm` (392 lines): `Gvx.Sentry/Hostmm/`
- [x] `pkg/sentry/memmap` (3478 lines): `Gvx.Sentry/Memmap/`
- [x] `pkg/sentry/platform/ptrace/stubfilter` (199 lines): `Gvx.Platform/Ptrace/Stubfilter.cs`
- [x] `pkg/sentry/platform/systrap/stubfilter` (378 lines): `Gvx.Platform/Systrap/Stubfilter/`
- [x] `pkg/shim/v1/proc` (2214 lines): `Gvx.Shim/V1/Proc/ (containerd console, fifo, mount, errdefs subset in Gvx.Shim/Containerd/)`
- [ ] `pkg/tcpip/stack` (26632 lines): partial, `Gvx.Tcpip/Stack/ (save and restore of a stack with loopback NICs and its transport endpoints through Gvx.Sentry/Socket/Netstack/TcpipState*.cs, preserved NICs and routes, virtual preserved NICs rebuilt from their loaded links with their addresses, multicast memberships, and neighbor entries in every state, incomplete ones with their waiting packets (TcpipNicStateLoad.cs, LinkChainState.cs; the netwg, netveth, and netneigh scenarios), multicast report and IGMPv1 jobs and router solicitation of preserved NICs (the netmcast and netrs scenarios), resumable endpoints, ResetConfig and Restore); remaining: NDP routes, prefixes, and SLAAC state of preserved NICs (Sentry stacks have no NDP dispatcher and leave SLAAC off), IP reassembly, and multicast routes`
- [x] `pkg/unet` (839 lines): `Gvx.Urpc/Unet/`
- [x] `pkg/usermem` (849 lines): `Gvx.Memory/Usermem/`
- [x] `runsc/cli` (584 lines): `Gvx.Runsc/Cli/`
- [x] `runsc/cmd/alias/bwrap` (1227 lines): `Gvx.Runsc/Cmd/Alias/ (parser, sandbox options, launch through sandboxexec/sandbox)`
- [x] `runsc/gofer/filter` (401 lines): `Gvx.Runsc/Gofer/Filter/`

### Level 11

- [x] `pkg/eventchannel` (419 lines): `Gvx.Metric/Eventchannel/`
- [x] `pkg/gvx/shm` (751 lines): `Gvx.Runsc/Shm/ (Linux, Darwin, Windows)`
- [x] `pkg/ipset` (3644 lines): `Gvx.Sentry/Ipset/`
- [x] `pkg/lisafs` (14013 lines): `Gvx.Gofer/Lisafs/ (sample_message.go has no caller but its generated marshalling; the stateify of the server's refs and lists is unused, since the gofer server is never saved)`
- [x] `pkg/sentry/arch` (4458 lines): `Gvx.Sentry/Arch/ (registers proto conversion pending)`
- [x] `pkg/sentry/kernel/futex` (1427 lines): `Gvx.Sentry/Kernel/Futex/`
- [x] `pkg/sentry/platform/hvcommon` (2323 lines): `Gvx.Platform/Hvcommon/`
- [x] `pkg/sentry/socket/unix/transport` (4749 lines): `Gvx.Sentry/Socket/Unix/Transport/`
- [x] `pkg/sentry/state/stateio` (1916 lines): `Gvx.Sentry/State/Stateio/`
- [x] `pkg/shim/v1/runsc` (2540 lines): `Gvx.Shim/V1/Runsc/ (containerd reaper, cgroups, mount, shutdown subset in Gvx.Shim/Containerd/)`
- [x] `pkg/tcpip/header/parse` (256 lines): `Gvx.Tcpip/Header/Parse/`
- [x] `pkg/tcpip/link/channel` (741 lines): `Gvx.Tcpip/Link/Channel/`
- [x] `pkg/tcpip/link/loopback` (300 lines): `Gvx.Tcpip/Link/Loopback/`
- [x] `pkg/tcpip/link/muxed` (325 lines): `Gvx.Tcpip/Link/Muxed/`
- [x] `pkg/tcpip/link/nested` (238 lines): `Gvx.Tcpip/Link/Nested/`
- [x] `pkg/tcpip/link/pipe` (311 lines): `Gvx.Tcpip/Link/Pipe/`
- [x] `pkg/tcpip/link/qdisc` (152 lines): `Gvx.Tcpip/Link/Qdisc/`
- [x] `pkg/tcpip/link/sharedmem` (2554 lines): `Gvx.Tcpip/Link/Sharedmem/`
- [x] `pkg/tcpip/link/veth` (661 lines): `Gvx.Tcpip/Link/Veth/`
- [x] `pkg/tcpip/link/waitable` (351 lines): `Gvx.Tcpip/Link/Waitable/`
- [x] `pkg/tcpip/network/internal/fragmentation` (1163 lines): `Gvx.Tcpip/Network/Internal/Fragmentation/`
- [x] `pkg/tcpip/network/internal/ip` (2601 lines): `Gvx.Tcpip/Network/Internal/Ip/ (DAD and GMP Restore included)`
- [x] `pkg/tcpip/network/internal/multicast` (580 lines): `Gvx.Tcpip/Network/Internal/Multicast/`
- [x] `pkg/tcpip/nftables` (12090 lines): `Gvx.Sentry/Tcpip/Nftables/`
- [x] `pkg/tcpip/stack/gro` (1023 lines): `Gvx.Tcpip/Stack/Gro/`
- [x] `pkg/tcpip/transport/internal/network` (1363 lines): `Gvx.Tcpip/Transport/Internal/Network/`
- [x] `pkg/tcpip/transport/internal/noop` (218 lines): `Gvx.Tcpip/Transport/Internal/Noop/`
- [x] `pkg/tcpip/transport/packet` (1480 lines): `Gvx.Tcpip/Transport/Packet/`
- [x] `pkg/urpc` (749 lines): `Gvx.Urpc/`
- [x] `runsc/cmd/alias` (58 lines): `Gvx.Runsc/Cmd/Alias/`
- [x] `runsc/gofer/fs/filter/config` (837 lines): `Gvx.Runsc/Gofer/Fs/Filter/Config.cs`
- [x] `runsc/gofer/net/filter/config` (605 lines): `Gvx.Runsc/Gofer/Net/Filter/Config/`
- [x] `runsc/hostsettings` (374 lines): `Gvx.Runsc/Hostsettings/`

### Level 12

- [x] `pkg/control/api` (41 lines): `Gvx.Control/`
- [x] `pkg/control/client` (36 lines): `Gvx.Control/`
- [x] `pkg/control/server` (172 lines): `Gvx.Control/Control/Server.cs`
- [x] `pkg/devutil` (198 lines): `Gvx.Gofer/Devutil/`
- [x] `pkg/metric` (2776 lines): `Gvx.Metric/`
- [ ] `pkg/ring0` (2175 lines): partial, `Gvx.Platform/Ring0/ (host side; guest entry assembly not ported)`
- [x] `pkg/sentry/control/controlapi` (788 lines): `Gvx.Control/Sentry/Control/Controlapi/`
- [x] `pkg/sentry/pgalloc` (18402 lines): `Gvx.Sentry/Pgalloc/ (Linux memfd, macOS anonymous, and Windows VirtualAlloc and section backings; SaveTo with pages files written synchronously, and LoadFrom with asynchronous page loading in AsyncPageLoad.cs)`
- [x] `pkg/sentry/platform` (1269 lines): `Gvx.Sentry/Platform/`
- [x] `pkg/sentry/state/stateipc` (2761 lines): `Gvx.Control/Sentry/State/Stateipc/`
- [x] `pkg/shim/v1` (832 lines): `Gvx.Shim/V1/ (containerd pkg/shim framework and events publisher in Gvx.Shim/Containerd/)`
- [x] `pkg/sigframe` (108 lines): `Gvx.Platform/Sigframe/ (layout only; stack switch not ported)`
- [x] `pkg/tcpip/link/ethernet` (175 lines): `Gvx.Tcpip/Link/Ethernet/`
- [x] `pkg/tcpip/link/fdbased` (2764 lines): `Gvx.Tcpip/Link/Fdbased/`
- [x] `pkg/tcpip/link/packetsocket` (98 lines): `Gvx.Tcpip/Link/Packetsocket/`
- [x] `pkg/tcpip/link/qdisc/fifo` (309 lines): `Gvx.Tcpip/Link/Qdisc/Fifo/`
- [x] `pkg/tcpip/link/qdisc/tbf` (374 lines): `Gvx.Tcpip/Link/Qdisc/Tbf/`
- [x] `pkg/tcpip/link/sniffer` (531 lines): `Gvx.Tcpip/Link/Sniffer/`
- [x] `pkg/tcpip/network/arp` (729 lines): `Gvx.Tcpip/Network/Arp/`
- [x] `pkg/tcpip/network/ipv4` (5309 lines): `Gvx.Tcpip/Network/Ipv4/`
- [x] `pkg/tcpip/network/ipv6` (8247 lines): `Gvx.Tcpip/Network/Ipv6/`
- [x] `pkg/tcpip/transport/raw` (1347 lines): `Gvx.Tcpip/Transport/Raw/`
- [x] `runsc/checkpointgofer/gcs` (1879 lines): `Gvx.Runsc/Checkpointgofer/Gcs/ (with the storage client subset over HttpClient)`
- [x] `runsc/gofer/fs` (1580 lines): `Gvx.Runsc/Gofer/Fs/`
- [x] `runsc/gofer/fs/extension` (124 lines): `Gvx.Runsc/Gofer/Fs/Extension/`
- [x] `runsc/gofer/fs/filter` (103 lines): `Gvx.Runsc/Gofer/Fs/Filter/`
- [x] `runsc/gofer/net/filter` (95 lines): `Gvx.Runsc/Gofer/Net/Filter/`

### Level 13

- [x] `pkg/sentry/fsmetric` (143 lines): `Gvx.Sentry/Fsmetric/`
- [x] `pkg/sentry/fsutil` (13302 lines): `Gvx.Sentry/Fsutil/`
- [x] `pkg/sentry/platform/hvf` (5037 lines): `Gvx.Platform/Hvf/ (real-hypervisor runs only on macOS; no self-sign and re-exec)`
- [x] `pkg/sentry/platform/ptrace` (2670 lines): `Gvx.Platform/Ptrace/ (linux/amd64 engine; arm64 host pieces pending, and Go's own arm64 engine does not start in the arm64 VM, docs/port/arm64-vm.md)`
- [x] `pkg/sentry/platform/systrap/sysmsg` (788 lines): `Gvx.Platform/Systrap/Sysmsg/`
- [x] `pkg/sentry/platform/whpx` (6328 lines): `Gvx.Platform/Whpx/ (real-hypervisor runs only on WHPX hosts)`
- [x] `pkg/sentry/seccheck` (1782 lines): `Gvx.Sentry/Seccheck/`
- [x] `pkg/sentry/time` (2367 lines): `Gvx.Sentry/Time/`
- [x] `pkg/shim/v1/plugin` (55 lines): `Gvx.Shim/V1/Plugin/`
- [x] `pkg/tcpip/link/tun` (1111 lines): `Gvx.Tcpip/Link/Tun/`
- [x] `pkg/tcpip/link/wgtun` (242 lines): `Gvx.Tcpip/Link/Wgtun/`
- [x] `pkg/tcpip/link/xdp` (588 lines): `Gvx.Tcpip/Link/Xdp/`
- [x] `pkg/tcpip/transport/icmp` (1474 lines): `Gvx.Tcpip/Transport/Icmp/`
- [x] `pkg/tcpip/transport/tcp` (17342 lines): `Gvx.Tcpip/Transport/Tcp/ (save and restore through Gvx.Sentry/Socket/Netstack/TcpipTcpState*.cs)`
- [x] `pkg/tcpip/transport/udp` (2020 lines): `Gvx.Tcpip/Transport/Udp/`
- [x] `runsc/checkpointgofer` (177 lines): `Gvx.Runsc/Checkpointgofer/Checkpointgofer.cs, tools/Gvx.CheckpointGofer.Cli/`
- [x] `runsc/profile` (288 lines): `Gvx.Runsc/Profile/ (no pprof data)`
- [x] `tools/xdp/cmd` (730 lines): `Gvx.Runsc/Tools/Xdp/Cmd/ (the xdp_loader subcommands over the eBPF loader subset in Gvx.Host/Xdp/Ebpf, which replaces github.com/cilium/ebpf)`

### Level 14

- [x] `pkg/sentry/seccheck/sinks/null` (49 lines): `Gvx.Sentry/Seccheck/`
- [x] `pkg/sentry/seccheck/sinks/remote` (298 lines): `Gvx.Sentry/Seccheck/`
- [x] `pkg/sentry/vfs` (19123 lines): `Gvx.Sentry/Vfs/ (save and restore through the state model, with epoll, inotify, and file locks; mount promises; Landlock without the unused CheckAccessFS walk)`
- [x] `pkg/tcpip/adapters/gonet` (744 lines): `Gvx.Tcpip/Adapters/Gonet/`
- [x] `pkg/tcpip/link/vxlan` (1721 lines): `Gvx.Tcpip/Link/Vxlan/`
- [x] `shim/v1/cli` (37 lines): `Gvx.Shim/V1/Cli/`

### Level 15

- [x] `pkg/netbackend` (9880 lines): `Gvx.Netbackend/ (NAT forwarder and DNS relay, port, dynamic, and control forwarders, NAT policy, specs, resolver config, dial answers, WireGuard endpoint over Gvx.Wireguard, packet link, bandwidth shaper)`
- [x] `pkg/sentry/blockdev` (1132 lines): `Gvx.Sentry/Blockdev/`
- [x] `pkg/sentry/fdcollector` (116 lines): `Gvx.Sentry/Fdcollector/`
- [x] `pkg/sentry/fsimpl/ebpffd` (119 lines): `Gvx.Sentry/Fsimpl/Ebpffd/`
- [x] `pkg/sentry/fsimpl/eventfd` (502 lines): `Gvx.Sentry/Fsimpl/Eventfd/ (save and restore through the state model)`
- [x] `pkg/sentry/fsimpl/fsconfigfd` (702 lines): `Gvx.Sentry/Fsimpl/Fsconfigfd/`
- [x] `pkg/sentry/fsimpl/fsutilx` (489 lines): `Gvx.Sentry/Fsimpl/Fsutilx/`
- [x] `pkg/sentry/fsimpl/kernfs` (6326 lines): `Gvx.Sentry/Fsimpl/Kernfs/ (save and restore of dentries, ordered children, static symlinks, generic directory FDs, and dynamic bytes FDs through the state model)`
- [x] `pkg/sentry/fsimpl/mountfd` (125 lines): `Gvx.Sentry/Fsimpl/Mountfd/`
- [x] `pkg/sentry/fsimpl/rpcfs` (2742 lines): `Gvx.Sentry/Fsimpl/Rpcfs/ (filesystem, file descriptions, watch reconciler, lifecycle Handle, quiesce, attach and detach, CompleteRestore, save and restore through the state model)`
- [x] `pkg/sentry/fsimpl/timerfd` (213 lines): `Gvx.Sentry/Fsimpl/Timerfd/`
- [x] `pkg/sentry/kernel/ipc` (521 lines): `Gvx.Sentry/Kernel/Ipc/`
- [x] `pkg/sentry/kernel/mq` (957 lines): `Gvx.Sentry/Kernel/Mq/`
- [x] `pkg/sentry/kernel/pipe` (1521 lines): `Gvx.Sentry/Kernel/Pipe/`
- [x] `pkg/sentry/vfs/memxattr` (219 lines): `Gvx.Sentry/Vfs/Memxattr/`
- [x] `runsc/boot/portforward` (1016 lines): `Gvx.Runsc/Boot/Portforward/`
- [x] `runsc/boot/sentryapi` (1484 lines): `Gvx.Runsc/Boot/Sentryapi/`
- [x] `shim` (26 lines): `tools/Gvx.ShimRunsc.Cli/`

### Level 16

- [x] `pkg/sentry/fsimpl/chunkcache` (1000 lines): `Gvx.Sentry/Fsimpl/Chunkcache/`
- [x] `pkg/sentry/fsimpl/erofs` (3195 lines): `Gvx.Sentry/Fsimpl/Erofs/ (save and restore through the state model)`
- [x] `pkg/sentry/fsimpl/mqfs` (917 lines): `Gvx.Sentry/Fsimpl/Mqfs/`
- [x] `pkg/sentry/fsimpl/nsfs` (567 lines): `Gvx.Sentry/Fsimpl/Nsfs/`
- [x] `pkg/sentry/fsimpl/overlay` (7705 lines): `Gvx.Sentry/Fsimpl/Overlay/ (tar, save and restore through the state model, Landlock slots not ported)`
- [x] `pkg/sentry/fsimpl/pipefs` (337 lines): `Gvx.Sentry/Fsimpl/Pipefs/`
- [x] `pkg/sentry/fsimpl/sockfs` (237 lines): `Gvx.Sentry/Fsimpl/Sockfs/`
- [x] `pkg/sentry/fsimpl/tmpfs` (6897 lines): `Gvx.Sentry/Fsimpl/Tmpfs/ (save and restore of regular files, directories, symbolic links, device files, and named pipes through the state model; the tar writer and reader (TarUpperLayer, SourceTar) and filesystem checkpoints (FSCheckpoint.cs))`
- [x] `pkg/sentry/kernel/msgqueue` (1096 lines): `Gvx.Sentry/Kernel/Msgqueue/ (save and restore through the state model)`
- [x] `pkg/sentry/kernel/semaphore` (1200 lines): `Gvx.Sentry/Kernel/Semaphore/ (save and restore through the state model)`
- [x] `pkg/sentry/kernel/shm` (1083 lines): `Gvx.Sentry/Kernel/Shm/`
- [x] `runsc/cmd/sandboxsetup` (1770 lines): `Gvx.Runsc/Cmd/Sandboxsetup/`
- [x] `runsc/cmd/sentry/forwardcmd` (845 lines): `Gvx.Runsc/Cmd/Sentry/Forwardcmd/`
- [x] `runsc/sandbox` (5754 lines): `Gvx.Runsc/Sandbox/ (netgofer proxy link, --reproduce-nat and --reproduce-nftables in SandboxNat.cs, RDMA netdevs; xdp.go of the xdp build tag in SandboxXdp.cs behind Sandbox.XdpBuild, over the eBPF loader subset in Gvx.Host/Xdp/Ebpf; the default build compiles no_xdp.go)`

### Level 17

- [x] `pkg/sentry/fsimpl/dev` (267 lines): `Gvx.Sentry/Fsimpl/Dev/`
- [x] `pkg/sentry/fsimpl/ext4lite` (15207 lines): `Gvx.Sentry/Fsimpl/Ext4lite/ (engine, JBD2 journal and replay, fsckLite, compaction, hole punching, fallocate modes, VFS filesystem with mapped pages, Linux, macOS, and Windows storage backends, checkpoint save and restore)`
- [x] `pkg/sentry/fsimpl/hostfs` (26730 lines): `Gvx.Sentry/Fsimpl/Hostfs/ (Linux: all modes, journal, lock, orphans, watcher, O_TMPFILE, RENAME_EXCHANGE and RENAME_WHITEOUT; macOS backend: stat, flags, readdir, renameatx_np, statfs, case probe, volume trust, kqueue watcher backend; name codec wired into every host boundary); Windows handle backend: NtCreateFile opens, file ids and OpenFileById, POSIX rename and delete, reparse points, LockFileEx meta lock, punch, statfs, allocate, file size, open-handle registry, counted directory link counts, ReadDirectoryChangesW watcher backend with handle quiescing (IWatchBackend; the inotify script runs on every host through the hostfswatch host golden), exchange through a swap file; the exported path API of Workspace; save and restore through the state model with restore revalidation against the host workspace`
- [x] `pkg/sentry/inet` (2165 lines): `Gvx.Sentry/Inet/`
- [x] `pkg/sentry/mm` (13929 lines): `Gvx.Sentry/Mm/ (save and restore through the state model, with the map units and uncached internal mappings of async page loading)`
- [x] `runsc/container` (4099 lines): `Gvx.Runsc/Container/`
- [x] `runsc/gofer/net` (1071 lines): `Gvx.Runsc/Gofer/Net/ (proxy and passt modes)`

### Level 18

- [x] `pkg/sentry/fsimpl/devtmpfs` (147 lines): `Gvx.Sentry/Fsimpl/Devtmpfs/ (save and restore through the state model)`
- [x] `pkg/sentry/loader` (1905 lines): `Gvx.Sentry/Loader/ (save/restore not ported)`
- [x] `pkg/sentry/socket/plugin` (135 lines): `Gvx.Sentry/Socket/Plugin/`
- [x] `runsc/client` (130 lines): `Gvx.Runsc/Client/`
- [x] `runsc/cmd/netgofer` (31 lines): `tools/Gvx.Netgofer.Cli/, Gvx.Runsc/Cli/Cli.cs (Netgofercli)`
- [x] `runsc/cmd/profile` (694 lines): `Gvx.Runsc/Cmd/Profile/`
- [x] `runsc/cmd/trace` (557 lines): `Gvx.Runsc/Cmd/Trace/`
- [x] `runsc/metricserver/containermetrics` (101 lines): `Gvx.Runsc/Metricserver/Containermetrics/`

### Level 19

- [x] `pkg/sentry/kernel` (35965 lines): `Gvx.Sentry/Kernel/ (tasks, namespaces, signals, exit/wait, clone, exec, FD tables, timekeeper, timers, seccomp, rseq, pidfd, setns/unshare, identity, ptrace, TTY hooks, usertrap, session keyrings with keyctl as Go implements it, kcov, vsyscall emulation, seccomp without user notification (as Go), CPU meters and cpu.max budgets, SaveTo and LoadFrom through the state model in Gvx.Sentry/StateModel/ with pages files and AsyncMFLoader, checkpoint generations and save status, filesystem checkpoints (FSSave) and split checkpoints)`
- [x] `runsc/cmd` (7729 lines): `Gvx.Runsc/Cmd/ (gofer process body in Gofer.cs and GoferHost.cs; symbolize gives the default build's no-coverage error; the Sentry's metric-metadata in Sentry/Forwardcmd/Forwardcmd.cs)`
- [x] `runsc/metricserver` (1581 lines): `Gvx.Runsc/Metricserver/ (profile endpoints answer 501)`

### Level 20

- [x] `pkg/sentry/devices/memdev` (957 lines): `Gvx.Sentry/Devices/Memdev/ (with /dev/kmsg)`
- [x] `pkg/sentry/devices/nvproxy` (8470 lines): `Gvx.Sentry/Devices/Nvproxy/ (frontend, UVM, UVM tools, and nvidia-caps devices, driver ABI tables, DriverABIInfo generated by oracle/nvabiinfo, seccomp rules, device remapping, save and restore of files and driver objects through the state model)`
- [x] `pkg/sentry/devices/rdmaproxy` (1978 lines): `Gvx.Sentry/Devices/Rdmaproxy/ (uverbs devices, RDMA_VERBS_IOCTL translation, page mirroring, event FDs, driver registry, seccomp rules)`
- [x] `pkg/sentry/devices/tpuproxy/accel` (2994 lines): `Gvx.Sentry/Devices/Tpuproxy/Accel/ (gasket device files, buffer pinning, interrupts, mmap; like Go, a kernel with accel devices does not save)`
- [x] `pkg/sentry/devices/tpuproxy/vfio` (4089 lines): `Gvx.Sentry/Devices/Tpuproxy/Vfio/ (container, TPU group, and PCI device files, DMA pinning, mmap, device remapping, save and restore through the state model)`
- [x] `pkg/sentry/devices/ttydev` (95 lines): `Gvx.Sentry/Devices/Ttydev/`
- [x] `pkg/sentry/fsimpl/cgroup2fs` (9008 lines): `Gvx.Sentry/Fsimpl/Cgroup2fs/ (memory.max enforcer and cpu.max budgets; save and restore through the state model, with child cgroups, controller control files, event files, open control files, and the root state of memory.stat)`
- [x] `pkg/sentry/fsimpl/cgroupfs` (4358 lines): `Gvx.Sentry/Fsimpl/Cgroupfs/ (Go stores the v1 memory and cpu limits without enforcing them; save and restore through the state model)`
- [x] `pkg/sentry/fsimpl/devpts` (3641 lines): `Gvx.Sentry/Fsimpl/Devpts/`
- [x] `pkg/sentry/fsimpl/fuse` (6024 lines): `Gvx.Sentry/Fsimpl/Fuse/`
- [x] `pkg/sentry/fsimpl/iouringfs` (1042 lines): `Gvx.Sentry/Fsimpl/Iouringfs/`
- [x] `pkg/sentry/fsimpl/signalfd` (233 lines): `Gvx.Sentry/Fsimpl/Signalfd/`
- [x] `pkg/sentry/fsimpl/user` (564 lines): `Gvx.Sentry/Fsimpl/User/`
- [x] `pkg/sentry/kernel/fasync` (501 lines): `Gvx.Sentry/Kernel/Fasync/`
- [x] `pkg/sentry/kernel/memevent` (119 lines): `Gvx.Sentry/Kernel/Memevent/`
- [x] `pkg/sentry/platform/systrap/usertrap` (1315 lines): `Gvx.Platform/Systrap/Usertrap.cs (encodings), Gvx.Platform/Systrap/Linux/UsertrapState.cs (State over kernel.Task)`
- [x] `pkg/sentry/socket` (743 lines): `Gvx.Sentry/Socket/ (Unix sockets with SCM_RIGHTS and SCM_CREDENTIALS messages, bound, abstract, and listening sockets with pending connections, and netstack sockets with packet mmap rings save and restore through the state model)`
- [x] `pkg/sentry/socket/netfilter` (10680 lines): `Gvx.Sentry/Socket/Netfilter/`
- [x] `pkg/sentry/syscalls` (131 lines): `Gvx.Sentry/Syscalls/`
- [x] `pkg/sentry/watchdog` (496 lines): `Gvx.Sentry/Watchdog/`
- [x] `runsc/cli/maincli` (117 lines): `Gvx.Runsc/Cli/`
- [x] `runsc/cmd/metricserver` (74 lines): `Gvx.Runsc/Cmd/Metricserver/, tools/Gvx.MetricServer.Cli`

### Level 21

- [x] `pkg/sentry/devices/rdmaproxy/cxproxy` (124 lines): `Gvx.Sentry/Devices/Rdmaproxy/Cxproxy/`
- [x] `pkg/sentry/devices/rdmaproxy/efaproxy` (74 lines): `Gvx.Sentry/Devices/Rdmaproxy/Efaproxy/`
- [x] `pkg/sentry/devices/rdmaproxy/genericproxy` (51 lines): `Gvx.Sentry/Devices/Rdmaproxy/Genericproxy/`
- [x] `pkg/sentry/devices/tpuproxy` (246 lines): `Gvx.Sentry/Devices/Tpuproxy/ (TPUv4 and TPUv5 registration, seccomp rules)`
- [ ] `pkg/sentry/platform/systrap` (29706 lines): partial, `Gvx.Platform/Systrap/ (Linux engine for amd64 with usertrap State and for arm64, selected at run time, with the arm64 stub, trampoline page, register helpers, pointer authentication, and store emulation pinned by goldens; Windows host engine; pure logic; the arm64 engine passes EngineArm64 and the whole-system sandbox and container cases on an emulated linux/arm64 kernel, docs/port/arm64-vm.md); remaining: a run on real arm64 hardware (the VM's TCG timings mean nothing), Switch benchmark gate, engine runs on Windows CI`
- [x] `pkg/sentry/socket/control` (821 lines): `Gvx.Sentry/Socket/Control/`
- [x] `pkg/sentry/socket/netstack/packetmmap` (885 lines): `Gvx.Sentry/Socket/Netstack/Packetmmap/`
- [x] `pkg/sentry/state` (398 lines): `Gvx.Control/Sentry/State/State.cs (SaveOpts.Save with pages files and filesystem bundles, save status, BeforeResume, and ValidateMetadata, which reaches the gofer's PrepareSave through Gvx.Sentry/Vfs/PrepareSaveOptions.cs)`
- [x] `runsc` (68 lines): `tools/Gvx.Runsc.Cli/ (Maincli.Main after Coretagprime.Prime)`

### Level 22

- [x] `pkg/sentry/platform/platforms` (99 lines): `Gvx.Platform/Platforms.cs (call Platforms.Register())`
- [x] `pkg/sentry/socket/hostinet` (2975 lines): `Gvx.Sentry/Socket/Hostinet/ (save and restore with listening sockets re-created by Stack.Restore)`
- [x] `pkg/sentry/socket/netstack` (10400 lines): `Gvx.Sentry/Socket/Netstack/ (the stack, TCP, UDP, raw, and packet sockets save and restore, packet mmap rings included; restoredStackCreator)`

### Level 23

- [x] `pkg/sentry/devices/tundev` (284 lines): `Gvx.Sentry/Devices/Tundev/`
- [x] `pkg/sentry/fsimpl/sys` (4691 lines): `Gvx.Sentry/Fsimpl/Sys/ (extension topologies of ext_xplat.go, the RDMA tree of rdma.go; save and restore through the state model, link, disk, error, and bpffs inodes included; the kcov file, which sysfs creates only when Coverage.KcovSupported, as in Go; host inodes are not ported)`
- [x] `pkg/sentry/socket/unix` (1334 lines): `Gvx.Sentry/Socket/Unix/`
- [x] `runsc/boot/filter/config` (1740 lines): `Gvx.Runsc/Boot/Filter/Config/`

### Level 24

- [x] `pkg/sentry/fsimpl/host` (2371 lines): `Gvx.Sentry/Fsimpl/Host/ (save and restore of imported pipes, files, and host TTYs exposed through devpts external replicas, through the state model, including partly read pipe buffers and host file mappings, with host FDs remapped by restore key)`
- [x] `pkg/sentry/fsimpl/proc` (13497 lines): `Gvx.Sentry/Fsimpl/Proc/ (save and restore of the static tree, /proc/sys with its conntrack files, per-link conf and neigh files, and bridge switches, task directories, net directories, and the checkpoint, mem, status, and namespace file descriptions through the state model; cgroup contents, the Seccomp and NoNewPrivs lines of status, Pid and NSpid of pidfd fdinfo, and the TTY fields of stat)`
- [x] `pkg/sentry/socket/netlink` (1947 lines): `Gvx.Sentry/Socket/Netlink/`
- [x] `runsc/boot/filter` (162 lines): `Gvx.Runsc/Boot/Filter/`

### Level 25

- [x] `pkg/sentry/fdimport` (259 lines): `Gvx.Sentry/Fdimport/`
- [x] `pkg/sentry/fsimpl/gofer` (12619 lines): `Gvx.Sentry/Fsimpl/Gofer/ (lisafs and directfs modes, save and restore through the state model)`
- [x] `pkg/sentry/socket/netlink/genetlink` (724 lines): `Gvx.Sentry/Socket/Netlink/Genetlink/`
- [x] `pkg/sentry/socket/netlink/netfilter` (3336 lines): `Gvx.Sentry/Socket/Netlink/Netfilter/`
- [x] `pkg/sentry/socket/netlink/rdma` (322 lines): `Gvx.Sentry/Socket/Netlink/Rdma/`
- [x] `pkg/sentry/socket/netlink/route` (2214 lines): `Gvx.Sentry/Socket/Netlink/Route/`
- [x] `pkg/sentry/socket/netlink/uevent` (101 lines): `Gvx.Sentry/Socket/Netlink/Uevent/`
- [x] `pkg/sentry/syscalls/linux` (18338 lines): `Gvx.Sentry/Syscalls/Linux/ (sysinfo is the gvx table's sysinfoXplat in SysCapMisc.cs)`

### Level 26

- [x] `pkg/sentry/socket/netlink/genetlink/wireguard` (2488 lines): `Gvx.Sentry/Socket/Netlink/Genetlink/Wireguard/ (constants, policies, the UAPI text and attribute codecs, the link kind over a Gvx.Wireguard device, the family operations, the chunked dump, the UDP bind over the creating stack, memory accounting, the save lifecycle hooks, and the save and load of links in WireguardState.cs, pinned by the kernelsave scenario netwg)`
- [x] `pkg/sentry/strace` (3595 lines): `Gvx.Sentry/Strace/`
- [x] `runsc/specutils/seccomp` (455 lines): `Gvx.Runsc/Specutils/Seccomp/`

### Level 27

- [ ] `pkg/gvx` (24901 lines): partial, `Gvx.Runsc/Sdk/ (Config normalization and every parser, mount validation, CPU profiles, user resolution, command composition, ELF checks, backend selection and hints, checkpoint manifest and restore checks, layer preparation and pull policy, Sandbox New/Run/Close on Linux systrap, kernel runner and memory guard, boot VFS and image volumes, stdio and TTY, none/NAT/link networking and port forwards, hostfs mount opening, keyctl and reboot hooks, Linux host lockdown filter, the named volume store, ext4lite volumes (named, image, read-only shared, ephemeral, root, overlay lower and upper), system information, boot-time Unix forwards and guest socket port forwards, the control server and its handlers with the control-protocol Unix forwards, WHPX, HVF, and Windows systrap platform opening, the Windows lockdown bridges, Windows and macOS host RAM, Windows volume sizes and ephemeral files, the Windows and macOS terminal, the Windows volume directory junction, the macOS and Windows volume store stat, the macOS ephemeral staging file, the extension SPI and runner with helper processes on Linux, macOS, and Windows, rpcfs mounts through mount.serve with the stream rpcfs client, hostfs bind attachment by directory descriptor); Checkpoint and CheckpointStream with the checkpoint control methods, Restore of bundles that the port saved, with terminals, rpcfs mounts, and ServeMounts with a client or a host path (the local rpcfs client), and hostfs binds and hostfs volumes (workspaces reopened in restore mode); and the macOS Seatbelt file extensions of bind attachment; remaining: a test of that Seatbelt path on a macOS host`
- [x] `pkg/sentry/control` (3372 lines): `Gvx.Control/Sentry/Control/ (StateControl: Save, ConvertToStateSaveOpts, PostResume, PostRestore, the save/restore exec, cuda-checkpoint, and TPU hooks; Lifecycle external networking toggles; Profile writes pprof files of .NET runtime totals, see divergences)`

### Level 28

- [x] `pkg/rungvx` (12888 lines): `Gvx.Runsc/Rungvx/ (every command: run, exec, images, image group, load, save, pull, login, tag, rmi, inspect, cp, export, mount with the rpcfs server and its watcher, net-policy, port, volume, system, control commands, checkpoint, completion, license, version, flag parsing, env files, the --format template engine), restore, push`
- [x] `runsc/boot` (10600 lines): `Gvx.Runsc/Boot/ (loader, controller, network, mounts, boot command, checkpoint and restore in LoaderSave.cs and LoaderRestore.cs, filesystem checkpoints and filestore restore in FSCheckpoint.cs, rootfs upper tar files, rootfs upper layer extraction, autosave in Autosave.cs, the NAT blob, the compatibility log in Compat.cs, and plugin networks as the default build compiles them, without a plugin stack)`

### Level 29

- [x] `cmd/rungvx` (26 lines): `tools/Gvx.Rungvx.Cli/ (Native AOT)`
- [x] `runsc/cmd/sentry/sentrycmd` (1631 lines): `Gvx.Runsc/Cmd/Sentry/Sentrycmd/`

### Level 30

- [x] `runsc/cli/sentrycli` (46 lines): `Gvx.Runsc/Cli/`

### Level 31

- [x] `runsc/cmd/sentry` (57 lines): `tools/Gvx.Sentry.Cli/ (Sentrycli.Main with Gvisorbinaries.GvisorSentry)`

### Out of scope

- `e2e` (72 lines): test-only: helpers of the Go e2e suite, which scripts/*-e2e.sh replaces by running both binaries
- `internal/acceptprog` (1573 lines): guest test program, run inside sandboxes
- `internal/acceptprog/brkgrow` (71 lines): guest test program, run inside sandboxes
- `internal/acceptprog/checkpointprobe` (1334 lines): guest test program, run inside sandboxes
- `internal/acceptprog/codewrite` (1243 lines): guest test program, run inside sandboxes
- `internal/acceptprog/compatprobe/report` (128 lines): guest test program, run inside sandboxes
- `internal/acceptprog/cowprobe` (332 lines): guest test program, run inside sandboxes
- `internal/acceptprog/cpumaxprobe` (1014 lines): guest test program, run inside sandboxes
- `internal/acceptprog/ctprobe` (441 lines): guest test program, run inside sandboxes
- `internal/acceptprog/eintrprobe` (462 lines): guest test program, run inside sandboxes
- `internal/acceptprog/gostatic` (128 lines): guest test program, run inside sandboxes
- `internal/acceptprog/guestcpu` (1364 lines): guest test program, run inside sandboxes
- `internal/acceptprog/membarrierprobe` (312 lines): guest test program, run inside sandboxes
- `internal/acceptprog/microbench` (474 lines): guest test program, run inside sandboxes
- `internal/acceptprog/nodeprobe` (8025 lines): guest test program, run inside sandboxes
- `internal/acceptprog/parityprobe` (3375 lines): guest test program, run inside sandboxes
- `internal/acceptprog/ptracegs` (237 lines): guest test program, run inside sandboxes
- `internal/acceptprog/spareprobe` (375 lines): guest test program, run inside sandboxes
- `internal/acceptprog/statprobe` (226 lines): guest test program, run inside sandboxes
- `internal/acceptprog/svcprobe` (238 lines): guest test program, run inside sandboxes
- `internal/acceptprog/warmhttp` (82 lines): guest test program, run inside sandboxes
- `internal/benchreport` (421 lines): test-only: CI tool that parses Go e2e benchmark logs; scripts/bench-compare.sh writes the C# report
- `internal/hvtest` (121 lines): test-only: hypervisor probe for skipping Go e2e tests
- `internal/pjdfsreport` (284 lines): test-only: CI tool that compares pjdfstest runs of the Go e2e suite
- `internal/testdns` (149 lines): test-only: loopback DNS server for the Go hostdns tests of pkg/gvx and pkg/rungvx
- `internal/testimage` (322 lines): test-only: OCI tarball server for Go e2e tests; OciRegistryFixture.cs is the C# fixture
- `pkg/sentry/socket/plugin/cgo` (731 lines): cgo bindings to a third-party C network stack (network_plugins build tag)
- `tools/checklocks` (3383 lines): Go lock-annotation checker
- `tools/gostateify/stateify` (2565 lines): replaced by Gvx.State.Generators
- `tools/gvisorlint/checkconst` (524 lines): Go linter
- `tools/gvisorlint/checklinkname` (634 lines): Go linter
- `tools/licenses` (1885 lines): Go build tool
- `tools/slimlink` (618 lines): Go linker tool
- `tools/snapshotimage` (1050 lines): test-only: builds the Docker context of a pre-warmed image for the Go e2e suite
- `internal/acceptprog/compatprobe` (1654 lines): guest test program, run inside sandboxes
- `internal/acceptprog/forkprobe` (325 lines): guest test program, run inside sandboxes
- `internal/acceptprog/fsfeatures` (383 lines): guest test program, run inside sandboxes
- `internal/acceptprog/regprobe` (279 lines): guest test program, run inside sandboxes
- `internal/acceptprog/sigframeprobe` (557 lines): guest test program, run inside sandboxes
- `internal/acceptprog/voltree` (189 lines): guest test program, run inside sandboxes
- `internal/testelf/cmd/mkelf` (47 lines): test-only: writes the tiny guest ELF that the Go CI boots
- `tools/checklocks/cmd/checklocks` (23 lines): Go lock-annotation checker
- `tools/gostateify` (65 lines): replaced by Gvx.State.Generators
- `tools/gvisorlint` (235 lines): Go linter
- `tools/upstream` (6651 lines): Go repository tool
- `tools/gostateify/internal/testfixture` (339 lines): replaced by Gvx.State.Generators
- `tools/androidprobe` (422 lines): Android is out of scope
- `pkg/sentry/platform/kvm/mmapfilter` (68 lines): serves only the kvm platform
- `pkg/sentry/platform/slimvm` (3125 lines): guest entry runs the Go runtime in guest ring 0, which .NET cannot do; removed by decision
- `pkg/sentry/platform/kvm` (8858 lines): guest entry runs the Go runtime in guest ring 0, which .NET cannot do; removed by decision
- `pkg/sentry/socket/plugin/stack` (1479 lines): links only with network_plugins, which needs cgo (plugin/cgo)
- `internal/systraptest` (145 lines): test-only: systrap probe for skipping Go e2e tests
- `internal/lockdownprobe/cmd/lockdownprobe` (429 lines): test-only: escape probe of the Go e2e suite; the report it prints is Gvx.Host/Hostlockdown/Report.cs
- `pkg/gvx/exttest` (222 lines): test-only: helpers that ext/ GPU tests import; the ext/ GPU extension is not ported

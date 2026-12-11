# Running the Port on an arm64 Kernel

The port selects its arm64 paths at run time (the systrap arm64 engine, the arm64 stub and sysmsg layout, signal frames, FPU state, vDSO, system call numbers), and on an amd64 host only goldens and a qemu-user trampoline run checked them. `scripts/arm64-vm.sh` boots a full-system emulated linux/arm64 VM with qemu, so the tests, the whole-system sandbox harness, and real containers run on an arm64 kernel, with the Go oracle as the reference in the same VM.

## The VM

| Item | Value |
| :--- | :--- |
| Emulator | qemu-system-aarch64 8.2.2, `-machine virt -cpu max,pauth-impdef=on -accel tcg,thread=multi`, 3 vCPUs, 4 GiB, UEFI (qemu-efi-aarch64), virtio disk and network, ssh forwarded to 127.0.0.1:2264 |
| Guest | Ubuntu 24.04 arm64 cloud image (`noble-server-cloudimg-arm64.img`), a copy-on-write qcow2 disk, a cloud-init seed with an ssh key |
| Guest kernel | 6.8.0-147-generic (Ubuntu), 4 KiB pages, 48-bit virtual addresses, `CONFIG_SECCOMP_FILTER=y`, Yama `ptrace_scope` 1 (root may trace) |
| CPU features | `-cpu max`: SVE and SVE2, pointer authentication, BTI, LSE atomics; no `PR_SET_SYSCALL_USER_DISPATCH` |
| .NET | the arm64 runtime of the host's version (11.0.0), copied in from the host |
| Go | 1.24.7 for arm64 in the guest (oracle/hostgolden steps build package copies); the oracle's `go.mod` pins toolchain 1.27.4 |

The host has no `/dev/kvm`, so the guest runs under TCG: 10 to 50 times slower than the host. Timings in the VM mean nothing, and no benchmark may use them.

`-cpu max` keeps SVE, so the kernel's signal frames carry an SVE record, as on current arm64 servers. `pauth-impdef=on` makes pointer authentication cheap under TCG. A 6 GiB guest was killed by the host's memory cgroup while the host ran .NET builds next to it; 4 GiB is the default.

## Workflow

```bash
scripts/arm64-vm.sh setup       # image, disk, key, seed in /tmp/a64-vm (A64_VM_DIR)
scripts/arm64-vm.sh start       # boot; waits for ssh
scripts/arm64-vm.sh provision   # guest packages, the host's proxy CA, .NET runtime, Go
scripts/arm64-vm.sh kit         # build for arm64 on the host and copy into the guest
scripts/arm64-vm.sh tests -class 'Gvx.Tests.Systrap*'   # xUnit runner arguments
scripts/arm64-vm.sh e2e         # Go records the sandbox cases in the guest; the C# runsc replays them
scripts/arm64-vm.sh containers  # busybox and alpine arm64 images under the Go and the C# runsc
scripts/arm64-vm.sh stop
```

`kit` copies the tree to `/tmp/a64-src` (A64_VM_SRC) and builds there, so the worktree's own build stays amd64. The guest keeps the copy at the same path, because the tests find their golden data through compile-time source paths. The pieces:

* The test binary is IL. `dotnet build -p:AppHostRuntimeIdentifier=linux-arm64` gives it and the tool executables that tests start (shims, metric server, webhook) arm64 app hosts.
* `runsc`, `gvisor_sentry`, `runsc-netgofer`, and `checkpointgofer` are Native AOT, cross-compiled with `-r linux-arm64`. The host needs `clang`, `lld`, `gcc-aarch64-linux-gnu`, and `libc6-dev-arm64-cross`; clang finds the cross toolchain without a sysroot setting.
* `GVX_E2E_GOARCH=arm64 GVX_E2E_CC=aarch64-linux-gnu-gcc go run . sandboxe2e-kit` cross-builds the Go runsc, its sidecars, and the probes.
* The oracle's main package does not build for arm64 (its amd64 goldens use amd64 types). `go run . sandboxe2e-recorder OUT` builds a recorder for `GVX_E2E_GOARCH` from the sandbox, bubblewrap, and container harness files alone. In the guest it records the sandbox cases with the Go runsc (`record-arm64 KIT OUT`), unpacks images (`container-images`), and runs container cases (`containere2e-run`).
* `oracle/hostgolden` cross-builds as is.

The guest reaches HTTPS through the host's TLS proxy, so `provision` installs the proxy's CA in the guest. Every runsc run in the guest starts in a private mount namespace, as on the host.

## Results

### Tests in the guest

The arm64-only tests ran first: `SystrapLinuxArm64GoldenTests` (including `EngineArm64InChildProcess`, the arm64 systrap engine end to end), `VdsoDataTests`, and `BootFilterGoldenTests.Arm64` pass.

The targeted classes (`Systrap*`, `Ptrace*`, `Ring0*`, `Pagetables*`, `*Fpu*`, `Sigframe*`, `Safecopy*`, `Futex*`, `Kernel*`, `Arch*`, `Cpuid*`, `Vdso*`, `Seccomp*`, `Host*`): 569 tests, 523 passed, 37 skipped, 9 failed before the fixes below. The skips are amd64 goldens, the linux/amd64-only ptrace engine and safecopy handler, and host goldens without `GVX_HOST_GOLDEN`.

A full-suite run (every class except `SandboxE2ETests`) went through most of the suite before a host container restart cut it off, so it has no total. Its failures, by cause:

| Tests | Cause | Status |
| :--- | :--- | :--- |
| `HostlockdownLinuxTests` (5 tests) | The tests opened directories with the amd64 `O_DIRECTORY`, which is `O_DIRECT` on arm64. | Fixed in the tests; they pass in the guest. |
| `MemeventTests`, `GvxSdkBootGoldenTests`, `SentryTimeGoldenTests.Trace` | amd64-only: a fixture of amd64 guest binaries, amd64 system call numbers, and the amd64 sample overhead. | Skipped off amd64, as the other amd64 goldens are. |
| `WebhookGoldenTests.ClientRequests`, `RunscContainerGoldenTests`, `RunscSandboxRpcGoldenTests` | The goldens hold `runtime.GOARCH` in a user agent, or amd64 open flags. | The tests translate to the host's values; they pass in the guest. |
| `FutexDeferredWakeTests.UnlockPIWakesBlockedThread` | A race in the test under TCG. | Fixed on the port branch. |
| `GvxshimProcGoldenTests`, `ShimV1GoldenTests` | A shim exits with SIGSEGV or SIGABRT: a static lambda cache (`<>c.<>9`) reads as null in `ShimErrors.Join`, and the runtime's handling of the resulting fault faults again until the stack overflows. It happens in about 1 of 15 standalone runs and in most runs inside the test. | Not resolved. A plain .NET program's null dereferences are handled correctly in the guest; the cause may be the runtime under TCG. Needs a run on real arm64 hardware. |
| `HostfsGoldenTests`, `HostfsShadowTests.JournalMatchesGo` | Not every run: a record of a missing file survives in the metadata table. The hostfs identity probe depends on the file system's inode reuse and timestamp granularity, which differ between the guest's ext4 and the host's. | Not confirmed against a Go run in the guest. |
| `SandboxNatGoldenTests` | The guest kernel supports `NETLINK_RDMA`, so `rdmaNetdevs` returns an empty set, not nil, as Go's does there; the golden comes from a host without it. | Host dependent. |
| `SentrycmdGoldenTests.RealChrootInMountNamespace` | The chroot does not contain `/tmp/a64-src`, where the test binary lives in the guest. | Harness path only. |
| `MetricserverGoldenTests` | The metric server did not start within 30 s under TCG. | Not confirmed. |
| `GoferClientGoldenTests` | `translate` returns ranges of 0x3000 where the golden has 0x4000. | Not investigated. |

### Sandbox harness

`scripts/arm64-vm.sh e2e` recorded all 70 cases of the `sandboxe2e` and `bwrape2e` steps with the Go runsc on arm64 and replayed them with the C# runsc. Before the fixes, 16 cases differed. After them, 67 match and 3 differ for reasons outside the port:

| Case | Why it differs |
| :--- | :--- |
| `netstack-ptrace-sandboxprobe`, `netgofer-proxy-ptrace` | Neither runtime runs ptrace here. Go's arm64 ptrace platform panics with "ptrace status unexpected: got 159" (its stub dies of SIGSYS), and the C# ptrace engine is linux/amd64 only (docs/port/divergences.md). The other 12 ptrace cases match, because both runtimes fail with the same message; these two print a host pid. |
| `lisafs` | `sandboxprobe` prints the `State` of `/proc/thread-self` after the goroutine may have moved to another thread. Under TCG, Go's own runs print `S` or `R` from run to run, and so do `netstack-sandboxprobe` and `nonroot-sandboxprobe`, which matched in the last run. |

The checkpoint cases pass, including the `-cross` variants, where the C# runsc restores images that the Go runsc saved on arm64.

### Containers

`scripts/arm64-vm.sh containers` unpacked the arm64 busybox and alpine images (`tests/containers/images-arm64.txt`, pinned by digest) with the Go unpacker and ran the 7 cases that use them under both runtimes on systrap: `busybox`, `busybox-lisafs`, `alpine`, `stress`, `stress-overlay-none`, `stress-overlay-none-lisafs`, and the checkpoint case `cgroup-ckp`. The C# runsc matches the Go runsc on all 7.

### Host Goldens

`oracle/hostgolden` cross-builds for arm64 and started in the guest, but its run was cut off when the host's memory cgroup killed the VM, and it was not repeated. The `HostGolden` tests are unverified on arm64.

## Bugs Found and Fixed

| Bug | Effect on arm64 | Fix | Test |
| :--- | :--- | :--- | :--- |
| `CycleCounter` had no Linux arm64 reader, so the Sentry calibrated the guest vDSO against Stopwatch ticks while the vDSO read `CNTVCT_EL0`. | `CLOCK_MONOTONIC` stood still in the sandbox; Go guests slept about a second per millisecond, and `eintrprobe` hit its watchdog. | Read `CNTVCT_EL0` after an `ISB`, as Go's `Rdtsc` does, and `CNTFRQ_EL0`; the sampler's default overhead follows Go's `sampler_arm64.go`. | `HostThreadsAndCyclesTests` |
| `LandlockHost` opened `/proc/self/task` with the amd64 `O_DIRECTORY`, which is `O_DIRECT` on arm64. | Every hostlockdown Landlock fallback failed with EINVAL. | Per-architecture flags. | `HostlockdownLinuxTests` |
| hostlockdown, `SandboxCheckpoint`, and the v1 shim used amd64 values of `O_DIRECTORY`, `O_NOFOLLOW`, and `O_DIRECT`. | Wrong probe opens; checkpoint pages files opened with `O_DIRECTORY` instead of `O_DIRECT`. | The `Gvx.Abi.Linux` selectors. | `HostlockdownLinuxTests` |
| hostfs passed `O_LARGEFILE` 0x20000 on arm64. | None visible (the kernel forces it), but Go passes `unix.O_LARGEFILE`, which is 0. | Pass 0, as Go does. | None (not observable). |
| `/proc/cpuinfo` used the amd64 feature set on every host. | Reading it crashed the Sentry with a null reference (`compatprobe`). | The host architecture's feature set, as Go's `k.FeatureSet()`. | `compatprobe` in the VM |
| The state model was linux/amd64 only. | Checkpoints saved no task contexts, every restore failed with a null reference, and Go's arm64 images did not load. | `stateify-cs` emits the arm64 forms of the types Go saves differently (registers, FPU state, CPUID feature set) under `GVX_ARM64`, set by `GvxStateArch=arm64` for arm64 runtime identifiers; `StateModelArch` refuses a save or restore on the other architecture. | `StateModelArchTests`; the checkpoint cases in the VM |
| `SystrapEngineGoldenTests.Filters` built the host's rules against an amd64 golden. | A null reference on arm64. | Build the amd64 rules on every host, as the arm64 test builds the arm64 ones. | itself |
| Tests used amd64 open flags or amd64-only goldens (`HostlockdownLinuxTests`, `DevutilGoldenTests`, `MemeventTests`, `WebhookGoldenTests`, `RunscContainerGoldenTests`, `RunscSandboxRpcGoldenTests`, `SentryTimeGoldenTests`, `GvxSdkBootGoldenTests`). | False failures on arm64. | Host flags, a skip for the amd64 guest fixture, and the host architecture in client-go's user agent. | themselves |

## Not Covered

* The C# ptrace engine on arm64: not ported, and Go's own fails in this VM.
* `pkg/gvx` sandboxes (`Gvx.Sdk`) on arm64: `Sandbox.New` still builds an amd64 feature set.
* Timings, benchmarks, and anything that needs real hardware speed.
* The hostfs goldens depend on the host file system's inode reuse and timestamp granularity. In the guest's ext4, `HostfsGoldenTests` and `HostfsShadowTests.JournalMatchesGo` see stable file identities where the host does not, and keep a record that the goldens drop. The logic is the same on both architectures; the goldens describe the host's file system.

# Whole-System Sandbox Harness

The package goldens check each layer of the boot path alone. This harness checks the integrated system: the Go runsc and the C# runsc run the same container workloads, and the C# output must match the Go output. The C# runsc passes every case.

## Parts

| Part | Role |
| :--- | :--- |
| `oracle/golden_sandboxe2e.go` | Golden step `sandboxe2e`. Builds the kit, runs every case twice under the Go runsc, fails if the two runs differ, and writes `tests/golden/sandboxe2e/cases.jsonl`. `go run . sandboxe2e-kit DIR` builds the kit alone. |
| `oracle/sandboxprobe` | A static guest probe for what the acceptprog probes leave out: gofer and tmpfs file I/O, pipes, Unix sockets with descriptor passing, loopback TCP and UDP, `/proc`, signals, threads, fork and exec, mmap, and exit status. `sandboxprobe lo-up` also brings up loopback in a host network namespace for the harness. |
| `tools/Gvx.Runsc.Cli`, `tools/Gvx.Sentry.Cli` | The `runsc` and `gvisor_sentry` executables, as `runsc/main.go` and `runsc/cmd/sentry/sentry_main.go`. |
| `tests/Gvx.Tests/SandboxE2ETests.cs` | Trait `Category=Sandbox`. Runs the kit's C# runsc on each golden case and compares stdout, stderr, and exit status. Skips unless `GVX_SANDBOX_E2E` names a kit. |
| `scripts/sandbox-e2e.sh` | Builds the kit, publishes the C# runsc into it, and runs the tests (`test`), or times both runtimes (`bench`). |

## Kit Layout

| Path | Contents |
| :--- | :--- |
| `rootfs/` | The acceptprog probes (static, `-trimpath`), `cstatic` (gcc `-static -no-pie`), `sandboxprobe`, and `data/` files that `sandboxprobe` reads. Each case hard-links it into a fresh bundle. |
| `go/runsc`, `go/gvisor-bin/` | The Go runsc, `gvisor_sentry`, `runsc-netgofer`, and the C sidecars. |
| `sidecars/` | The C sidecars (`gvisor-sentry-prewarmer`, `runsc-fd-parking`, `gvisor-proc-umounter`). The tree has no build rule for them; they build freestanding with `cc -O2 -static -nostdlib -fno-stack-protector -fno-builtin`. |
| `cs/runsc`, `cs/gvisor-bin/` | The C# runsc, Sentry, and `runsc-netgofer` (`tools/Gvx.Netgofer.Cli`), published self-contained, plus the C sidecars. |

The C# executables must be self-contained. The Sentry starts with an empty environment (only `TMPDIR`), so a framework-dependent app host cannot find the .NET runtime.

## Host-Rootfs Cases

Cases marked `hostRoot` run real distribution programs. Their bundle holds only `config.json`, whose root is the host's `/`, read-only, with `/proc` and a tmpfs `/tmp`. The process is `/bin/sh -c SCRIPT`:

| Case | Workload |
| :--- | :--- |
| `host-shell`, `ptrace-host-shell`, `lisafs-host-shell` | `uname`, `/etc/os-release`, counting `/usr/bin` with `ls` and with python3, python3 printing its version and pid, `grep` of `/proc/self/status`, `id`. |
| `host-build`, `ptrace-host-build`, `lisafs-host-build` | gcc compiles and runs an 8-thread pthreads program written to `/tmp`; python3 runs a `ThreadPoolExecutor`, `sha256sum` in a subprocess, and `hashlib` over `/usr/bin/gcc`. |
| `netstack-host-http` | `python3 -m http.server` on 127.0.0.1 and a python3 client in a second process, on the sandbox netstack with loopback up. |

The `lisafs-` variants pass `--directfs=false`. Each case lists the host programs it needs in `requires`; the C# test skips a case whose programs are missing, and the golden step keeps the committed data on a host without gcc, python3, or sha256sum.

## Netgofer Cases

`netgofer-proxy`, `netgofer-proxy-ptrace`, and `netgofer-proxy-lisafs` run with `--network=sandbox --netgofer=proxy-loopback`. The harness makes their network namespace with `unshare --net=FILE sandboxprobe proxy-netns`, which adds loopback, an `eth0` (one end of a veth pair) with 10.0.2.15/24 and a default route, and serves TCP and UDP echo on 127.0.0.2 until the case ends. Inside the sandbox, `sandboxprobe proxy-client` reaches those servers through `runsc-netgofer`, then dials a closed port and a link-local address, which the netgofer refuses.

## ID-Mapped Mount Cases

`idmap-mount` and `idmap-mount-lisafs` bind the kit's `rootfs/idmap` directory (files owned by 0:0 and 1001:1002) at `/idm` with `uidMappings` and `gidMappings`, and again at `/plain` without them. runsc opens `/idm` for the gofer through the gofer-to-host RPC: a helper user namespace, `open_tree`, and `mount_setattr(MOUNT_ATTR_IDMAP)`. `sandboxprobe stat` prints the owners the sandbox sees. Specs may name the bundle as `$BUNDLE`; both harnesses substitute it.

## Cgroup Limit Cases

`cgroup-cpu-max` and `cgroup-memory-max` run with `--in-sandbox-cgroup=v2` and a `cgroup2` mount at `/sys/fs/cgroup`. `sandboxprobe cgroup-cpu` enables the cpu and memory controllers, makes a child cgroup with `cpu.max` "10000 100000", and moves a burner into it that spins for 600 ms of wall time. It prints whether the burner got less than half a CPU and whether `cpu.stat` counts throttled periods. `sandboxprobe cgroup-memory` makes a child cgroup with `memory.max` of 32 MiB and runs two hogs in it: 4 MiB survives, and 128 MiB, which holds its memory, is killed with SIGKILL and counted in `memory.events`. The probes print verdicts, not timings, so the output does not follow the host's load.

`kernfeat` and `ptrace-kernfeat` run `sandboxprobe kernfeat`: session keyrings through keyctl (key IDs print only their sign), add_key and request_key (EACCES), seccomp without user notification (the listener flag, the notification sizes, and the receive ioctl fail), the Pid and NSpid lines of a pidfd's fdinfo, the Seccomp and NoNewPrivs lines of status around a filter, and the absent kcov file.

## Multi-Step Cases

A case with `steps` runs a sequence of runsc commands instead of `runsc run`, each in a fresh private mount namespace. `multi-container` and `multi-container-lisafs` create and start a sandbox whose init sleeps, create and start a second container (`spec2`, bundle `$BUNDLE2`, annotated as a container of that sandbox), wait for it, run two processes in the sandbox with `runsc exec` (one exits with status 4, one runs as uid 1000 in `/tmp`), delete the exited container, and stop the sandbox with a forced delete (a wait or a delete after a kill races the sandbox's exit). Each step records its exit status, stdout, and stderr. A container keeps the streams of the runsc command that started it and may write to them after that command exits, so both harnesses capture every step in files and compare them after the last step. The pid of an exec'd process follows the threads that the Go runtime of init started, so a rule hides it.
## Bubblewrap Cases

Golden step `bwrape2e` (`oracle/golden_bwrape2e.go`, data in `tests/golden/bwrape2e/cases.jsonl`) adds one-step cases that run `runsc bwrap ...`. Bwrap writes its own bundle, starts the sandbox with `runsc run --detach` (the runsc executable itself, through `RUNSC_PATH`), runs the command with `runsc exec`, and deletes the sandbox. Each case binds the host's root read-only and runs host programs (`sh`, `stat`, `ls`, `cat`, `id`): binds and writable binds, tmpfs with `--perms` and `--dir`, `--proc` and `--dev`, environment changes, `--chdir`, `--hostname`, `--argv0`, `--clearenv`, the unshare flags, `--die-with-parent`, `--new-session`, `--as-pid-1`, a user namespace with `--uid` and `--gid`, and two command lines that fail before a sandbox starts. `SandboxE2ETests` replays them with the other cases.

## Checkpoint Cases

`checkpoint-restore` and `checkpoint-restore-tcp` create and start a sandbox whose init is `sandboxprobe ckp`, which fills a heap buffer, writes a tmpfs file, keeps a descriptor into it at an offset, and with `tcp` keeps a loopback TCP connection with data in flight (network `sandbox`, loopback up). It prints `before` and waits. The steps pause (`__sleep`, a harness pseudo-step), run `runsc checkpoint --image-path=$BUNDLE-img`, delete the container, pause again, and `runsc restore` a new container from the image. The probe detects the restore from the jump between `CLOCK_REALTIME` and `CLOCK_MONOTONIC` (the monotonic clock stops while the sandbox is saved), checks its state, and prints the verdicts. The restored stdout starts with seven NUL bytes: the restored host stdout keeps the file offset of the first container's stdout. The `-cross` variants checkpoint with `--state-engine=wire`; their first five steps carry `runtime: go`, so the C# test runs them with the kit's Go runsc and restores Go's image with the C# runsc. The graph engine's images load only into the binary that saved them. `checkpoint-restore-ipc` and its `-cross` variant run `sandboxprobe ckp ipc` (`oracle/sandboxprobe/ckpipc.go`), which adds IPC state: a child that received a tmpfs file over SCM_RIGHTS sleeps in one `nanosleep` call across the checkpoint, a second SCM_RIGHTS message with a pipe end waits in its socket, an SCM_CREDENTIALS message waits in a datagram socket with SO_PASSCRED, a named pipe holds data, and an abstract and a path-bound listener each hold a pending connection. The child reports that its sleep returned 0 after its full duration.

`fscheckpoint-create`, `fscheckpoint-workload`, and `checkpoint-restore-fs` cover filesystem checkpoints. `sandboxprobe fsckp` changes the root file system, the upper layer of the rootfs overlay, a disk-backed tmpfs whose filestore lives in the rootfs directory: it writes files and a multi-page file, makes a directory and a symbolic link, changes a mode, removes a lower file, and adds a file to a lower directory. `fscheckpoint-create` waits for `written` (`__wait STEP TEXT SECONDS`, a harness pseudo-step), saves with `runsc fscheckpoint --leave-running`, stops the sandbox, and runs a second container (`$BUNDLE2`, a fresh rootfs) with `--fs-restore-image-path`; `sandboxprobe fsckp-check` prints what it sees. `fscheckpoint-workload` enables `/proc/gvisor/fscheckpoint` with the spec's annotations; the probe writes `1` to it and reads the result. `checkpoint-restore-fs` runs `sandboxprobe ckp fs` and checkpoints with `--fs-checkpoint-paths=/`, then restores with `--fs-restore-image-path`. `GVX_SANDBOXE2E_ONLY=a,b` makes the golden step rerun only the named cases and keep the committed lines of the others.

`autosave-resume` and `autosave-restore` run `sandboxprobe autosave`, which fills a heap buffer, writes a tmpfs file, prints `before`, and calls `init_module`, after which a sandbox created with `--TESTONLY-autosave-image-path=$BUNDLE` saves itself. With `--TESTONLY-autosave-resume` the save discards the state and the probe goes on in the same sandbox; without it the sandbox exits after the save (`runsc wait` reports status 0), and `runsc restore --image-path=$BUNDLE` continues the probe after the call. The probe prints the errno of `init_module`, whether its state is intact, and whether the clock gap shows a restore.

## KVM Cases

None. The port removes the kvm and slimvm backends (docs/port/divergences.md), so the C# Sentry rejects `--platform=kvm` with "unknown platform: kvm".

## Safety

`runsc gofer` pivots the root of its mount namespace. The golden step and the C# test start every `runsc run` through `unshare -m --propagation private`, and `scripts/sandbox-e2e.sh` re-execs itself in a private mount namespace too. Never run `runsc` by hand in the session's own mount namespace.

## Host Setup

The Go runsc runs every case on a Linux amd64 host where the harness runs as root with full capabilities, without extra setup:

* Platforms `systrap` and `ptrace` both work. Yama is absent (`/proc/sys/kernel/yama` does not exist), so ptrace needs no change.
* Cgroups are v1 with a v2 `unified` mount; runsc creates its cgroups under them. `--ignore-cgroups` is not needed.
* Namespaces: runsc creates user, PID, mount, IPC, UTS, and network namespaces as root. No sysctl gates them.
* runsc looks for its sidecars in `gvisor-bin/` next to its executable (or in `GVISOR_SIDECAR_BINARIES_DIR`). `gvisor_sentry`, `gvisor-sentry-prewarmer`, and `gvisor-proc-umounter` are required. Without `runsc-fd-parking` runsc only logs a warning; the metric server is not used here. The `netgofer-proxy*` cases start `runsc-netgofer`.
* With `--directfs=false` the Sentry runs as `nobody` in a new user namespace. Every directory above the kit and the bundle must then be searchable by others. Use a kit under `/tmp`, not under a mode 0700 directory.
* `--network=sandbox` copies the interfaces of the container's network namespace. A fresh namespace has no interface that is up, so the sandbox gets no loopback (case `netstack-empty-netns`). The other netstack cases bind a namespace made with `unshare --net=FILE sandboxprobe lo-up`.
* runsc binds a network namespace file into its `--root` directory (`null-netns`). Unmount it before removing the directory.
* `go`, `cc` (gcc with static glibc), and `unshare(1)` must be installed. Without root, `cc`, or `unshare`, the golden step keeps the committed data and prints why. `GVX_SANDBOXE2E_SKIP=1` forces that.

Nothing in the Go runsc needed `--rootless`, `--ignore-cgroups`, or `--TESTONLY-unsafe-nonroot` on this host. The goldens also include `--TESTONLY-unsafe-nonroot --directfs=false` cases, which skip the Sentry chroot and the capability re-exec of the gofer and the Sentry.

## Running

```bash
scripts/sandbox-e2e.sh                     # build the kit in /tmp/gvx-sandbox-e2e and run the Sandbox tests
GVX_SANDBOX_E2E_DEBUG=1 scripts/sandbox-e2e.sh   # also keep C# runsc debug logs in KIT/logs/CASE
GVX_SANDBOX_E2E_CASES=checkpoint-restore,checkpoint-restore-tcp scripts/sandbox-e2e.sh   # run only the named cases
GVX_SANDBOX_E2E=/tmp/gvx-sandbox-e2e GVX_SANDBOX_E2E_RUNTIME=go \
  dotnet test --project tests/Gvx.Tests -- --filter-trait "Category=Sandbox"   # check the harness with the Go runsc
scripts/sandbox-e2e.sh bench               # start-to-exit, microbench, and sysbench timings
BENCH_PARTS=sysbench BENCH_PLATFORMS=ptrace BENCH_SYSBENCH_NAMES="getpid read1" \
  scripts/sandbox-e2e.sh bench             # only some system call timings on one platform
GVX_GOLDEN_ONLY=sandboxe2e scripts/gen.sh  # regenerate the goldens
```

The committed goldens are linux/amd64. On another architecture, `GVX_E2E_GOARCH` and `GVX_E2E_CC` make `sandboxe2e-kit` cross-build the kit, `go run . sandboxe2e-recorder OUT` builds a recorder that runs the cases with the kit's Go runsc there, and `GVX_SANDBOX_E2E_GOLDEN` points `SandboxE2ETests` at its output. `scripts/arm64-vm.sh e2e` does this in the arm64 VM (docs/port/arm64-vm.md).

`sandboxprobe sysbench` times a null system call, one-byte reads and writes, a futex wake without waiters, `sched_yield`, and futex and pipe round trips between two threads. The bench runs it natively and under each runtime on systrap and ptrace. `BENCH_PARTS` picks the parts (`start`, `microbench`, `sysbench`), `BENCH_RUNTIMES` the runtimes (`native`, and any kit directory with a `runsc`, so a copy of `cs` gives an A/B pair), `BENCH_MICROBENCH_NAMES` and `BENCH_SYSBENCH_NAMES` the cases, and `-ms=N` in `BENCH_SYSBENCH_NAMES` the length of each run, for profiling.

## Normalization

Each case lists its rules in `cases.jsonl`; both sides apply them in order. Paths of the bundle, the root directory, the kit, and the case directory become `$BUNDLE`, `$ROOT`, `$KIT`, and `$CASE`. Hex numbers of eight digits or more become `0xADDR`. `regprobe` reports the vector register size of the host CPU, which becomes `N`. `codewrite` timing lines (`INFO code-`) are dropped. The `compatprobe` JSON report becomes one line per probe (name, verdict, digest), the benchmark names, and the overall verdict; its fingerprint and timings are dropped. `microbench` is timed, not compared. The host-rootfs cases hide what follows the host's installed packages: the `PRETTY_NAME` of `/etc/os-release`, the number of entries in `/usr/bin`, the python3 version, and the sha256 of gcc. The count and the hash are each also computed a second way inside the sandbox, and the case prints whether the two agree. The pids and the kernel release are the sandbox's own and are kept.

## pkg/gvx Sandboxes

`scripts/gvx-boot-e2e.sh` compares sandboxes that the embedding API boots in-process: `oracle/gvxbootdriver` calls `gvx.New`, `Run`, and `Close` of `pkg/gvx`, and `tools/Gvx.SdkBoot.Cli` (Native AOT, `gvxbootdriver`) calls `Gvx.Sdk.Sandbox` with the same flags. The golden step `gvxboot` (`oracle/golden_gvxboot.go`) runs each case of the Go driver twice and writes `tests/golden/gvxboot/cases.jsonl`; `GvxBootE2ETests` runs the C# driver on the same kit and compares stdout, stderr, and the exit status. The cases cover a single static binary, an OCI layer tar, PATH lookup, a missing executable, a guest user and working directory, a read-only host mount, a tmpfs mount, a read-only root, stdin, exit statuses and signals, NAT with loopback sockets, and the host lockdown. The `checkpoint-restore` case checkpoints a running probe through the control socket into a bundle (`-checkpoint-dir`), which stops the guest, and restores the bundle in three new processes (`-restore`): with the binary as the layer source, from the layer cache alone, and under the host lockdown. Go and C# bundles do not cross, because pkg/gvx saves with the graph engine.

Every driver runs under `unshare -m --propagation private`, and the script itself re-execs in a private mount namespace. The drivers need `HOME` for the layer cache; the harness sets it to `KIT/home`.

```bash
scripts/gvx-boot-e2e.sh                 # build the kit in /tmp/gvx-boot-e2e and run GvxBootE2ETests
GVX_BOOT_E2E_RUNTIME=go scripts/gvx-boot-e2e.sh   # check the harness with the Go driver
scripts/gvx-boot-e2e.sh bench           # boot-to-exit time and the bytes each driver allocates
GVX_GOLDEN_ONLY=gvxboot scripts/gen.sh  # regenerate the goldens
```

### Boot-to-exit results

Measured on 2026-12-09 with `scripts/gvx-boot-e2e.sh bench`'s workload (`-binary sandboxprobe -- exit 0`), 60 interleaved runs per driver on a 4-core host under a load average near 27, so the spread is wide: Go median 136 ms (p25 120, p75 167), C# median 161 ms (p25 142, p75 190). One boot allocates 13.6 MB in Go (18.6k objects) and 12.9 MB in .NET. Of the C# `New`, about 30 ms is the compile of the single-binary layer into the EROFS cache (Go compiles it on every boot too, because the layer has no digest), and the rest of the gap is in `New`; `Run` takes 17 to 40 ms and `Close` under 1 ms. The gap is open: compare the layer compile with the `BenchmarkOci` twins before tuning the boot path.

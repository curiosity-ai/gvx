# Container Validation

The sandbox harness (`docs/port/sandbox-e2e.md`) runs static probes and the host's own programs. This harness runs real container images: the Go runsc and the C# runsc run the same workload in the same image, and the C# results must match the Go results after normalization.

## Parts

| Part | Role |
| :--- | :--- |
| `tests/containers/images.txt` | The images, pinned by index digest and linux/amd64 manifest digest. |
| `oracle/containerimages.go` | `go run . container-images DIR` fetches the pinned images anonymously, verifies every blob against its digest, and flattens the layers (with OCI whiteouts) into `DIR/rootfs/NAME`. It is Go code, independent of the port under test. `container-images-resolve LIST` repins the tags. |
| `oracle/containere2e_workloads.go` | The workload scripts. |
| `oracle/golden_containere2e.go` | Golden step `containere2e`: runs every case twice under the Go runsc, fails if the runs differ, and writes `tests/golden/containere2e/cases.jsonl`. `go run . containere2e-run KIT IMAGES RUNTIMES [CASE...]` replays the committed cases with the go or cs runsc of the kit or the host runc (`native`), interleaving a comma-separated list, and prints the differences, the wall time, and the peak memory. |
| `tests/Gvx.Tests/ContainerE2ETests.cs` | Trait `Category=Container`. Runs the kit's C# runsc on each case and compares stdout, stderr, and the exit status (of every step, for checkpoint cases). Skips unless `GVX_CONTAINER_E2E` names the kit and `GVX_CONTAINER_IMAGES` names the image directory. |
| `scripts/container-e2e.sh` | Builds the kit (the sandbox-e2e kit), prepares the images, and runs the tests (`test`), times runc, the Go runsc, and the C# runsc (`bench`), or rerecords the goldens (`golden`). It re-execs itself in a private mount namespace. |

The image cache lives outside the repository, in `/var/tmp/gvx-images` by default: 786 MB of compressed blobs (the JRE blobs included) and 2.1 GB of unpacked trees. Each case hard-links the unpacked tree into a fresh bundle (the sandbox writes to its overlay), so a case costs no extra disk; the `overlay-none` cases copy the busybox tree.

## Images

| Name | Image | Index digest | linux/amd64 manifest |
| :--- | :--- | :--- | :--- |
| busybox | `library/busybox:1.37.0` | `sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec` | `sha256:66a6306db78bf2dbf3487f293aa8d6990d8e506fdffab9cc43fe422becf886e4` |
| alpine | `library/alpine:3.21` | `sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab` | `sha256:2d8a11041a92082ba21e364dec73559ce44f1de69b60fa68315f6d3774e59117` |
| debian | `library/debian:bookworm-slim` | `sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e` | `sha256:311f7a192fd9a92b165a86b32fa3aae9005b11849bfb1db2d4fd784559ee464f` |
| python | `library/python:3.12-slim-bookworm` | `sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64` | `sha256:1475c4f5b6bcb7d35e57661d6f5d7429ec4041275633c15f2b49350ac898276d` |
| node | `library/node:22-bookworm-slim` | `sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb` | `sha256:d20a7b8b4184bf74fe77499b5460a3d69e582bc733d50287e40c3fe791764851` |
| golang | `library/golang:1.23-bookworm` | `sha256:167053a2bb901972bf2c1611f8f52c44d5fe7e762e5cab213708d82c421614db` | `sha256:e87b2a5f6df2dff71ea330d55d54f4979eb380ae58a7e3aabc9d53121243e689` |
| temurin | `library/eclipse-temurin:21-jdk-alpine` | `sha256:c07bb82e004a166b5d3d63b84ad70e2e822f228505e2e0c0b8dfdc2890d22f13` | `sha256:2537ea1d5dea808ac260397dccf99d1c98b386677bb316a7c8554c504d232645` |
| redis | `library/redis:7.4-alpine` | `sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe` | `sha256:e4ee3e03ce8f75471f40937a7c6b2b0e500390b6812fcdf5cb32c01295ded446` |
| postgres | `library/postgres:17-alpine` | `sha256:cc4e2396139bef278ab10859a6c70354cdf388d845381a01ca0aadce12f104c0` | `sha256:a47ffc115cc828d446c940effea9911ff81d845434449b821e260fbeab6bbf11` |
| nginx | `library/nginx:1.27-alpine` | `sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10` | `sha256:62223d644fa234c3a1cc785ee14242ec47a77364226f1c811d2f669f96dc2ac8` |

The images come from `mirror.gcr.io`, which mirrors Docker Hub without its pull limit. Two substitutions:

* No separate `gcc` image. `library/gcc` unpacks to 1.4 GB; `golang:1.23-bookworm` already carries gcc 12 and glibc's static libraries, so the `gcc` case runs there.
* `eclipse-temurin:21-jdk-alpine` instead of the JRE. A JRE has no `javac`, and the source launcher (`java Main.java`) needs it. The JDK also runs the compiler in HotSpot.

## Workloads

Every case runs `/bin/sh -c SCRIPT` (bash for debian) with the image's environment and a spec close to Docker's: Docker's default capabilities and mounts (`/proc`, `/dev` tmpfs, `/dev/pts`, `/dev/shm` of 64 MiB, `/dev/mqueue`, read-only `/sys`), `RLIMIT_NOFILE` 65536, the default overlay over the root file system, and `--network=sandbox` in a network namespace with loopback up. Scripts print only what is deterministic: counts, digests, verdicts, and versions the image pins.

| Case | Image | Exercises |
| :--- | :--- | :--- |
| `busybox` | busybox | Shell and core utilities: file tree operations, awk, sed, sort, dd, md5sum, tar and gzip, background jobs, traps and signals, `/proc/self/status`. |
| `alpine` | alpine | musl: the dynamic loader run as a static-PIE program and as an interpreter, `ldd`, `apk` and its database, `getent`, `iconv`. |
| `debian` | debian | glibc and bash (arrays, process substitution, coproc), coreutils (split, join, comm, factor, numfmt, stat, truncate, links), `/etc` lookups, `/proc` and `/sys` reads, `dpkg --verify` over every installed file, a tar of `/usr/share`. |
| `python` | python | Threads, multiprocessing with fork and spawn, subprocess, sqlite3 in WAL mode, hashlib over a 64 MiB file, epoll and select, file and shared anonymous mmap across fork, a loopback TCP server and client, UDP. |
| `node` | node | V8 JIT, worker threads, fs promises, crypto, an http server with parallel clients on loopback. |
| `golang` | golang | `go vet` and `go build` with an empty cache (the toolchain compiles the standard library), then a program with goroutines, channels, timers, a ticker, a signal, and os/exec. |
| `gcc` | golang | gcc compiles a pthreads, fork, pipe, shared-mmap, and exec program three ways (dynamic, `-static`, `-static-pie`) and runs each. |
| `java` | temurin | `java Main.java` (javac in the JVM), 32-thread pool hashing, a contended `ConcurrentHashMap`, two million allocations under G1, a JIT loop, then the serial collector. |
| `redis` | redis | `redis-server` with `redis-cli` commands, `DEBUG POPULATE`, `redis-benchmark` on loopback, `BGSAVE` (fork) and `redis-check-rdb`. |
| `postgres` | postgres | As the postgres user: `initdb` (shared memory probing, fsync), `pg_ctl start`, psql over a Unix socket (100k-row table, index, rollback, jsonb, a parallel scan with worker processes and dynamic shared memory, `CHECKPOINT`), `pg_ctl stop`. |
| `nginx` | nginx | nginx with a master and two workers, curl over loopback: static files, 404, ranges, HEAD, 20 parallel requests, `nginx -s quit`. |
| `stress` | busybox | 2000 small files, rename, link, and unlink, fsync, a 64 MiB sequential write and copy with `conv=fsync`, random 4 KiB writes and reads, a 1 GiB sparse file, then an awk memory hog killed under `memory.max` (in-sandbox cgroup v2). |
| `limits` | python | A fork storm under `pids.max` of 40 (39 forks succeed, 61 fail with EAGAIN) and a 128 MiB hog under `memory.max` of 64 MiB (killed with SIGKILL, counted in `memory.events`). Python forks because a busybox shell exits when a fork fails. |
| `python-ckp`, `redis-ckp`, `postgres-ckp` | python, redis, postgres | Checkpoint and restore: the workload builds state (a dict, a thread, sqlite, a socket pair with data in flight; a populated redis; a postgres table), prints `before`, and waits until it detects the restore; then it checks the state. The steps are `create`, `start`, wait for `before`, `checkpoint`, `delete`, `restore`. |
| `cgroup-ckp` | busybox | Checkpoint and restore with `--in-sandbox-cgroup=v2`: a child cgroup of the in-sandbox cgroup2 mount with `pids.max`, `memory.max`, and a member process survives the restore; then the workload reads its limits, makes and removes a grandchild, kills the member, and removes the cgroup. |

The matrix: `busybox`, `debian`, `python`, and `postgres` also run with `--directfs=false` (`-lisafs`), on ptrace (`-ptrace`), and both (`-ptrace-lisafs`). `stress` also runs with `--overlay2=none` (writes reach the gofer) with and without directfs.

## Running

```bash
scripts/container-e2e.sh                      # kit in /tmp/gvx-container-e2e, images in /var/tmp/gvx-images, then the Container tests
GVX_CONTAINER_E2E_RUNTIME=go scripts/container-e2e.sh   # run the tests against the Go runsc, to check the harness
scripts/container-e2e.sh bench                # runc (native), Go, and C#, BENCH_RUNS (3) interleaved runs per case; results in KIT/results
scripts/container-e2e.sh bench /tmp/gvx-container-e2e redis 'stress*'   # selected cases, in this order (BENCH_STEPS=1 adds the checkpoint cases)
scripts/container-e2e.sh golden               # rerecord the Go results (about 20 minutes)
GVX_CONTAINER_E2E_ONLY=redis,nginx scripts/container-e2e.sh golden      # rerecord some cases, keep the others
```

`scripts/gen.sh` keeps the committed data unless `GVX_CONTAINER_IMAGES` names the prepared images, because a full run takes about 20 minutes. To narrow down a difference, `CT_SHOW=1` makes `containere2e-run` run the cases as the step defines them now and print their outputs; `CT_SCRIPT` replaces the workload, `CT_FLAGS` adds runsc flags (`--strace`), and `GVX_CONTAINER_E2E_DEBUG=DIR` keeps runsc debug logs:

```bash
cd oracle && CT_SHOW=1 CT_SCRIPT='apk --version' CT_FLAGS=--strace GVX_CONTAINER_E2E_DEBUG=/tmp/ct-logs \
  unshare -m --propagation private -- go run . containere2e-run /tmp/gvx-container-e2e /var/tmp/gvx-images cs alpine
```

Like every runsc command, the harness runs runsc only in a private mount namespace.

`GVX_CONTAINER_ARCH=arm64` makes `container-images` unpack the arm64 images of `tests/containers/images-arm64.txt` (busybox and alpine, same index digests). The goldens are linux/amd64, so `CT_REFERENCE=go` makes each case's Go run the reference of its C# run. `scripts/arm64-vm.sh containers` runs the busybox and alpine cases this way in the arm64 VM (docs/port/arm64-vm.md).

## Normalization

Each case lists its rules; both sides apply them in order. Paths of the bundle, the root directory, the kit, and the case directory become `$BUNDLE`, `$ROOT`, `$KIT`, and `$CASE`, and hex numbers of eight digits or more become `0xADDR` (ldd's load addresses). The scripts avoid the rest: they print digests instead of data, drop timings (`redis-benchmark` keeps only its test names), and keep nginx's and initdb's timestamps out of the output. A restored container's stdout starts with seven NUL bytes, as in the sandbox harness: the restored host stdout keeps the file offset of the first container's stdout.

## Results

Correctness, 2026-12-09, at commit 6f510ed3 plus the fix 9ede3c87: the Go runsc gives identical results on two runs of every case (golden step), and the C# runsc matches them on all 27 cases without steps (`ContainerE2ETests`: 31 tests, 28 pass, 3 skipped). The three checkpoint cases pass under Go and are pending under C#: `runsc checkpoint` fails with "Gvx.Sentry.Fsimpl.Overlay.Dentry is not saved by the port", the blocker that keeps `checkpoint-restore` pending in the sandbox harness. The C# test lifts them automatically when that entry leaves `SandboxE2ETests.Pending`.

Performance, from `scripts/container-e2e.sh bench` on the same day: each case ran three times under each runtime, interleaved (runc, Go, C#), and the table gives the medians. The host has 4 cores and other agents ran sandboxes and builds at the same time, so differences under about 20% are noise. "native" is the host's runc 1.5.3 on an overlayfs root, the runtime Docker uses under containerd; "peak" is the container's memory cgroup peak (`memory.max_usage_in_bytes`, page cache included); "RSS" is the peak resident set of the largest process of the runtime's tree (usually the Sentry). An asterisk marks native runs whose output differs from the Go golden data, so their time covers a different amount of work: `stress` and `limits` stop at the cgroup2 mount, which runc cannot provide on this cgroup v1 host, and `debian` shows the host's `/proc`, mounts, and kernel. The native stress peak counts the host page cache of the files it writes, which gVisor keeps in its own memory file.

| Case | C# vs Go | native (s) | Go (s) | C# (s) | C#/Go | native peak (MiB) | Go peak (MiB) | C# peak (MiB) | Go RSS (MiB) | C# RSS (MiB) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `redis` | pass | 0.5 | 6.9 | 14.8 | 2.13 | 9 | 59 | 60 | 82 | 91 |
| `stress` | pass | 6.4* | 36.6 | 63.7 | 1.74 | 1071* | 171 | 171 | 187 | 197 |
| `stress-overlay-none` | pass | 5.8* | 36.0 | 47.8 | 1.33 | 1174* | 1218 | 1179 | 59 | 67 |
| `stress-overlay-none-lisafs` | pass | 6.5* | 38.8 | 43.5 | 1.12 | 1263* | 1270 | 1245 | 59 | 72 |
| `busybox` | pass | 0.3 | 1.3 | 1.6 | 1.22 | 12 | 24 | 30 | 57 | 59 |
| `alpine` | pass | 0.1 | 0.7 | 0.8 | 1.13 | 5 | 18 | 27 | 57 | 57 |
| `debian` | pass | 0.4* | 3.0 | 3.0 | 1.02 | 11* | 40 | 64 | 58 | 87 |
| `debian-lisafs` | pass | 0.4* | 3.4 | 3.9 | 1.15 | 11* | 44 | 63 | 58 | 78 |
| `debian-ptrace` | pass | 0.4* | 4.5 | 4.7 | 1.05 | 11* | 43 | 58 | 59 | 82 |
| `debian-ptrace-lisafs` | pass | 0.4* | 5.9 | 5.9 | 1.01 | 11* | 46 | 60 | 59 | 82 |
| `python` | pass | 1.1 | 2.8 | 3.0 | 1.08 | 91 | 122 | 125 | 145 | 155 |
| `python-lisafs` | pass | 0.8 | 2.4 | 2.7 | 1.16 | 91 | 123 | 126 | 144 | 156 |
| `python-ptrace` | pass | 0.8 | 2.5 | 3.3 | 1.32 | 91 | 123 | 126 | 144 | 156 |
| `python-ptrace-lisafs` | pass | 1.0 | 3.1 | 4.2 | 1.36 | 93 | 122 | 126 | 143 | 155 |
| `limits` | pass | 0.1* | 1.4 | 1.8 | 1.23 | 0* | 225 | 255 | 242 | 279 |
| `node` | pass | 0.6 | 1.4 | 1.6 | 1.14 | 59 | 79 | 84 | 104 | 100 |
| `golang` | pass | 11.8 | 20.3 | 19.7 | 0.97 | 283 | 317 | 326 | 245 | 242 |
| `gcc` | pass | 0.4 | 2.3 | 2.2 | 0.95 | 34 | 48 | 53 | 58 | 58 |
| `java` | pass | 6.4 | 14.8 | 14.5 | 0.98 | 210 | 242 | 224 | 173 | 166 |
| `postgres` | pass | 1.9 | 11.6 | 13.5 | 1.17 | 138 | 166 | 171 | 142 | 149 |
| `postgres-lisafs` | pass | 1.9 | 10.2 | 10.0 | 0.98 | 138 | 167 | 174 | 141 | 159 |
| `postgres-ptrace` | pass | 2.0 | 19.6 | 18.0 | 0.92 | 210 | 211 | 215 | 135 | 155 |
| `postgres-ptrace-lisafs` | pass | 2.0 | 23.3 | 18.3 | 0.78 | 138 | 169 | 172 | 136 | 157 |
| `nginx` | pass | 0.5 | 2.4 | 3.2 | 1.32 | 11 | 41 | 51 | 64 | 79 |

Findings:

* `redis` takes twice as long under C# (14.8 s against 6.9 s). `redis-benchmark` dominates. The performance agent found that a third of the C# Sentry's CPU goes to garbage collection triggered by `epoll_wait`, which allocates an event array of `maxevents` entries (redis passes about 10 000) on every call.
* `stress` takes 1.7 times as long under C# with the overlay (63.7 s against 36.6 s), and 1.1 to 1.3 times without it. The script runs about 1000 short processes (`mv`, `ln`, `rm`, `cat`, `seq`), and process creation is the cost: 300 runs of `/bin/true` from busybox sh take 0.8 s under runc, 6.4 s under Go, and 15.5 s under C# (one run each, `CT_SCRIPT` on the busybox case, on a loaded host), while 2000 shell-builtin file writes take 0.9 s under Go and 1.2 s under C#. Fork, exec, and process exit in the C# Sentry need profiling.
* The C# Sentry uses 5 to 25 MiB more memory per container (cgroup peak) and 5 to 30 MiB more RSS: the .NET runtime and its heap. Java and Go builds use slightly less.
* CPU-bound workloads (golang, gcc, java, postgres) run at Go's speed or faster; ptrace postgres runs 8 to 22% faster under C#.

## Known Differences

* Found and fixed: the C# Sentry died with SIGBUS on `apk --version` in alpine. musl's loader maps the data segment of libcrypto past the end of the file and zeroes the tail of the last file page; the copy-on-write break copies a huge-page-aligned range, which read a host page past the end of the file. Go stops that copy at the SIGBUS that safecopy catches; the port cannot catch it. The gofer's host-FD translations now stop at the page-rounded file size (`docs/port/divergences.md`, `fsimpl/gofer` host-FD translations; pinned by `GoferHostTranslateTests`). `fsimpl/host` translates host files the same way as Go and keeps the risk for host files mapped past their end.
* Pending: whole-container checkpoint (`python-ckp`, `redis-ckp`, `postgres-ckp`), as above.
* Not covered: images with a `USER` other than root are run as root except postgres; `/etc/hosts` and `/etc/resolv.conf` come from the image, not from the runtime as Docker writes them.

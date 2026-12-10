# Continuous Integration

CI and CD for the port run only in Azure DevOps. The pipelines live in
`.azure-devops/`, one file per host OS, with one job per architecture.
GitHub Actions workflows are not used: the files in `.github/workflows/` are
the original Go CI, disabled and kept only as a reference.

> [!NOTE]
> These pipelines have not run yet. Their YAML parses, and every script,
> project, and path they name exists in the repository, but nothing here has
> been checked on an Azure DevOps agent. The first runs will show what the
> agents offer (see "Hypervisors" below).

## Pipelines

| File | Job | Machine |
| :--- | :--- | :--- |
| `build-test-linux.yaml` | `linux_x64` | Microsoft-hosted `ubuntu-24.04` (x64) |
| | `linux_arm64` | the pool named by the `linuxArm64Pool` parameter |
| | `oracle` | Microsoft-hosted `ubuntu-24.04`: `go vet`, host golden cross builds, `scripts/gen.sh`, and a clean `git diff` |
| | `linux_x64_root` | Microsoft-hosted `ubuntu-24.04`: the root-only harnesses under `sudo` |
| `build-test-windows.yaml` | `windows_x64` | Microsoft-hosted `windows-2025` (x64), plus the whpx steps |
| | `windows_arm64` | the pool named by the `windowsArm64Pool` parameter |
| `build-test-macos.yaml` | `macos_x64` | Microsoft-hosted `macOS-15` (Intel) |
| | `macos_arm64` | the hosted image named by `macosArm64VmImage`, or the pool named by `macosArm64Pool` |

The templates in `.azure-devops/templates/` hold the shared steps:

* `setup-toolchains.yaml` prints the machine (`uname -m`, the processor
  architecture), installs the .NET SDK that `global.json` names (`UseDotNet@2`
  with `useGlobalJson` and `includePreviewVersions`), and installs the Go
  release of the `go` directive in `oracle/go.mod` (`GoTool@0`).
* `probe-hypervisor.yaml` logs the isolation features of the machine and sets
  `GVX_HYPERVISOR`. It never fails.
* `build-test.yaml` is the job body of every build-test job:
  1. `dotnet build gvx.slnx -c Release`.
  2. Host goldens: `go run ./hostgolden` in `oracle/`, into
     `$(Agent.TempDirectory)/hostgolden`.
  3. The xUnit suite (`tests/Gvx.Tests/bin/Release/net11.0/Gvx.Tests.dll`)
     with `GVX_HOST_GOLDEN` set. It writes a TRX file, which
     `PublishTestResults@2` publishes, so each machine's results appear on
     the run's Tests tab under the title `gvx <rid>`.
  4. A Native AOT publish of the tools for the job's runtime identifier, a
     smoke run of each (`runsc --version`, `rungvx version`, and so on), and
     an upload of the binaries as the pipeline artifact `tools-<rid>`. Linux
     publishes every tool; Windows and macOS publish `rungvx` and the
     containerd shim, since runsc and its sidecars are Linux programs.
  5. One quick pass of every benchmark (`GVX_BENCH_SMOKE=1`).

The agents run as a normal user. Tests whose golden data was recorded as root
skip there with a reason. Golden steps that need root keep the committed
data, so the `oracle` job still checks everything else.

## Register the pipelines

Do this once per pipeline file, three times in all.

1. In the Azure DevOps project, open **Pipelines**, then **New pipeline**.
2. Under "Where is your code?", choose **GitHub** and authorize the Azure
   Pipelines GitHub App for the repository (or pick an existing GitHub
   service connection).
3. Select the repository.
4. Under "Configure your pipeline", choose **Existing Azure Pipelines YAML
   file**, pick the branch, and pick the path, for example
   `/.azure-devops/build-test-linux.yaml`.
5. Choose **Save** (or **Run**). Rename the pipeline to match the file, for
   example `gvx build-test linux`.

Each file triggers on pushes to every branch and on pull requests.

## arm64 machines

Microsoft-hosted Azure DevOps pools offer no arm64 Linux or Windows image, so
those jobs run on a pool you provide:

* A **Managed DevOps Pool** (Azure resource `Microsoft.DevOpsInfrastructure`)
  with an arm64 image, for example an Ubuntu 24.04 arm64 or Windows 11 arm64
  marketplace image on an Ampere or Cobalt VM size.
* A **self-hosted agent pool** with arm64 machines that run the Azure
  Pipelines agent.

The agents need Git, Bash (Git for Windows on Windows), and network access to
download the .NET SDK, Go, and NuGet and Go modules. The `UseDotNet@2` and
`GoTool@0` tasks install the toolchains into the agent's tool directory.

Then set the pool name on the pipeline:

* Edit the YAML default of `linuxArm64Pool` (Linux), `windowsArm64Pool`
  (Windows), or `macosArm64Pool` (macOS) to the pool's name, or
* choose **Run pipeline** and fill in the parameter for that run.

While a parameter is empty, its job is left out of the run. macOS also
accepts a hosted image name in `macosArm64VmImage`, for an Apple silicon
image if Microsoft offers one to the organization; set one of the two macOS
parameters, not both.

Pools are protected resources: the first run that uses a new pool waits for
someone to permit the pipeline on it (**Project settings**, **Agent pools**,
the pool, **Security**).

## Hypervisors

The probe step logs `/dev/kvm`, the seccomp status, `ptrace_scope`, and user
namespace limits on Linux; `kern.hv_support` and `uname -m` on macOS; and the
`HypervisorPlatform` optional feature, `Win32_ComputerSystem.HypervisorPresent`,
and `WinHvPlatform.dll` on Windows.

The disabled Go CI found that GitHub's `windows-latest` runner has the Windows
Hypervisor Platform, so whpx starts there, while `windows-11-arm` and
`macos-26` offer no hypervisor. Azure DevOps agents are unverified, so the
probe decides. When it finds the Windows Hypervisor Platform, the
`windows_x64` job also:

* runs `WhpxEngineTests.WhpxRunsAGuest` and `HypervisorHostGoldenTests` with
  `-failSkips`, so a skip fails the step; and
* boots the Go CI's smoke guest (`internal/testelf/cmd/mkelf`) with the C#
  `rungvx run -platform=whpx` and expects `gvx-smoke-ok`. This step continues
  on error for now: whether the port boots a guest on whpx has not been
  verified on a real Windows host. Drop `continueOnError` once a run shows it
  passing.

Tests that need a hypervisor the machine lacks skip with a reason, so the
published results show what each machine offered.

## The oracle job

`scripts/gen.sh` regenerates the golden data and the generated C#; the job
fails when the result differs from the commit. It runs as a normal user on
whatever CPU the agent has, so two kinds of golden steps keep the committed
data and say why in the log:

* Steps that need root (they chown, mount, make device nodes, or record files
  that root owns): `goferfs` (its `server.txt`), `goferclient`, `hostfs`,
  `bwrap`, `shimrunsc`, `runschostcontainer`, `kernelsave`, and the steps
  that already did so (`idmapmount`, the sandbox e2e steps).
* Checkpoint steps whose streams hold each task's floating point state:
  `kernelsave`, `restartsave`, and the save goldens of `tpuproxy` and
  `nvproxy`. That state's size and MXCSR_MASK come from the host CPU. The
  steps write `fpuhost.txt` with the values they used, and keep the committed
  data on a CPU whose values differ (`oracle/golden_fpuhost.go`). The C#
  tests pin their floating point state to `fpuhost.txt`
  (`tests/Gvx.Tests/FpuHostPin.cs`), so they compare byte for byte on any
  CPU.

`scripts/hostgolden-cross.sh` cross-compiles `oracle/hostgolden` for the six
GOOS and GOARCH pairs of the build-test machines, together with what
hostgolden builds at run time: `oracle/wgpeer` everywhere, and the
`oracle/syscallsgolden` test binary on Linux.

## Root-only harnesses

`scripts/sandbox-e2e.sh`, `scripts/gvx-boot-e2e.sh`,
`scripts/container-e2e.sh`, and `scripts/rungvx-e2e.sh` boot real sandboxes.
They need root, a C compiler, Go, the .NET SDK, network access for the
container images, and a private mount namespace: runsc's gofer pivots the
root of its mount namespace. Each script re-execs itself under
`unshare -m --propagation private`; never run runsc or gvisor_sentry by hand
on an agent. The `linux_x64_root` job runs them through passwordless `sudo`,
which Microsoft-hosted Ubuntu agents allow, with kits under `/tmp/ado-*`.
Whether a hosted agent permits everything the sandboxes do is unverified.
Set the `runRootE2E` parameter to false to leave the job out.

// Ports the child-process tests of pkg/hostlockdown/lockdown_linux_test.go.
// Landlock and seccomp are irreversible, so each case runs in a child of the
// test binary that runs only ChildEntry. ChildEntry sees
// GVX_HOSTLOCKDOWN_CHILD, runs the case, prints its failures, and exits the
// process before xUnit needs any file the lockdown closes.

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Hostlockdown;
using Gvx.Interop;
using Gvx.Seccomp;
using HL = Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Tests;

public sealed class HostlockdownLinuxTests
{
    private const string ChildEnv = "GVX_HOSTLOCKDOWN_CHILD";

    [Fact]
    public void LandlockTaskDirectoryFlagsFollowTheArchitecture()
    {
        // The amd64 O_DIRECTORY is O_DIRECT on arm64, where opening
        // /proc/self/task with it fails with EINVAL; every lockdown failed
        // there before (docs/port/arm64-vm.md).
        Assert.Equal(Gvx.Abi.Linux.Amd64.O_DIRECTORY | Gvx.Abi.Linux.O_CLOEXEC, LandlockHost.OpenDirFlags(true));
        Assert.Equal(Gvx.Abi.Linux.Arm64.O_DIRECTORY | Gvx.Abi.Linux.O_CLOEXEC, LandlockHost.OpenDirFlags(false));
        Assert.Equal(Gvx.Abi.Linux.O_DIRECTORY | Gvx.Abi.Linux.O_CLOEXEC,
            LandlockHost.OpenDirFlags(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64));
    }

    private static (int Exit, string Output) RunChild(string mode, params (string Key, string Value)[] env)
    {
        string dll = typeof(HostlockdownLinuxTests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var psi = new ProcessStartInfo(host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in (ReadOnlySpan<string>)[dll, "-method", "Gvx.Tests.HostlockdownLinuxTests.ChildEntry"])
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment[ChildEnv] = mode;
        foreach ((string k, string v) in env)
        {
            psi.Environment[k] = v;
        }
        using Process p = Process.Start(psi)!;
        Task<string> err = p.StandardError.ReadToEndAsync();
        Task<string> output = p.StandardOutput.ReadToEndAsync();
        if (!p.WaitForExit(TimeSpan.FromMinutes(2)))
        {
            p.Kill(entireProcessTree: true);
            p.WaitForExit();
            return (-1, "timed out\n" + output.Result + err.Result);
        }
        return (p.ExitCode, output.Result + err.Result);
    }

    private static void Expect(string mode, params (string Key, string Value)[] env)
    {
        (int exit, string output) = RunChild(mode, env);
        Assert.True(exit == 0 && output.Contains("hostlockdown child ok", StringComparison.Ordinal), $"child {mode} exited {exit}:\n{output}");
    }

    [Fact]
    public void LinuxApplyProbesAndEnforcesTheFilter()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid(), "Linux lockdown");
        Expect("probes");
    }

    [Fact]
    public void LinuxApplyWithWorkspaceConfinesDirectoryDescriptorOpens()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid(), "Linux lockdown");
        Assert.SkipUnless(LandlockAbi() >= 1, "the kernel has no Landlock");
        string ws = Directory.CreateTempSubdirectory("lockdown_ws_").FullName;
        string outside = Directory.CreateTempSubdirectory("lockdown_out_").FullName;
        try
        {
            Expect("workspace", ("GVX_WORKSPACE", ws), ("GVX_OUTSIDE", outside));
        }
        finally
        {
            Directory.Delete(ws, true);
            Directory.Delete(outside, true);
        }
    }

    [Fact]
    public void LinuxApplyWithSingleFileMountBlocksSiblingFiles()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid(), "Linux lockdown");
        Assert.SkipUnless(LandlockAbi() >= 1, "the kernel has no Landlock");
        string dir = Directory.CreateTempSubdirectory("lockdown_file_").FullName;
        try
        {
            Expect("filemount", ("GVX_DIR", dir));
        }
        finally
        {
            Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void LinuxApplyWithReadOnlyWorkspaceBlocksWrites()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid(), "Linux lockdown");
        Assert.SkipUnless(LandlockAbi() >= 1, "the kernel has no Landlock");
        string ws = Directory.CreateTempSubdirectory("lockdown_ro_").FullName;
        try
        {
            Expect("readonly", ("GVX_WORKSPACE", ws));
        }
        finally
        {
            Directory.Delete(ws, true);
        }
    }

    [Fact]
    public void LinuxApplyRejectsAFilterThatLeavesExecOpen()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid(), "Linux lockdown");
        Expect("execopen");
    }

    [Fact]
    public void LinuxApplyWithAllowBindAttach()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && !OperatingSystem.IsAndroid(), "Linux lockdown");
        string ws = Directory.CreateTempSubdirectory("lockdown_ba_").FullName;
        try
        {
            Expect("bindattach", ("GVX_WORKSPACE", ws));
        }
        finally
        {
            Directory.Delete(ws, true);
        }
    }

    private static long LandlockAbi() => Posix.Syscall6(444, 0, 0, 1, 0, 0, 0);

    // The child side.

    [Fact]
    public void ChildEntry()
    {
        string? mode = Environment.GetEnvironmentVariable(ChildEnv);
        if (string.IsNullOrEmpty(mode) || !OperatingSystem.IsLinux())
        {
            return;
        }
        // After Apply the runtime cannot open assembly files, so load every
        // assembly the cases need and set up the console first.
        Stream stdout = Console.OpenStandardOutput();
        stdout.Write([]);
        foreach (string name in (ReadOnlySpan<string>)[
            "Microsoft.Win32.Primitives", "System.ComponentModel.Primitives", "System.Diagnostics.Process", "System.Net.Primitives",
            "System.Net.Sockets", "System.Linq", "System.Collections", "System.Collections.Concurrent", "System.Threading",
            "System.Threading.Thread", "System.Runtime.InteropServices", "System.Console", "System.Memory", "System.Text.Encoding.Extensions",
            "System.Diagnostics.StackTrace", "System.Diagnostics.Tracing", "System.Net.NameResolution", "System.Private.Uri", "System.Reflection.Metadata", "System.Collections.Immutable"])
        {
            System.Reflection.Assembly.Load(name);
        }
        new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp).Dispose();
        _ = typeof(Gvx.Seccomp.Program).Assembly;
        _ = typeof(HL).Assembly;
        _ = typeof(LandlockHost).Assembly;
        var failures = new List<string>();
        try
        {
            switch (mode)
            {
                case "probes":
                    ChildProbes(failures);
                    break;
                case "workspace":
                    ChildWorkspace(failures);
                    break;
                case "filemount":
                    ChildFileMount(failures);
                    break;
                case "execopen":
                    ChildExecOpen(failures);
                    break;
                case "bindattach":
                    ChildBindAttach(failures);
                    break;
                case "readonly":
                    ChildReadOnly(failures);
                    break;
                default:
                    failures.Add("unknown mode " + mode);
                    break;
            }
        }
        catch (Exception e)
        {
            failures.Add(e.ToString());
        }
        string text = failures.Count == 0 ? "hostlockdown child ok\n" : string.Join("\n", failures) + "\n";
        stdout.Write(Encoding.UTF8.GetBytes(text));
        stdout.Flush();
        Environment.Exit(failures.Count == 0 ? 0 : 1);
    }

    private static bool X64 => RuntimeInformation.ProcessArchitecture == Architecture.X64;

    /// <summary>
    /// Go: installTestFilter. Every system call is allowed except the ones
    /// Apply probes, which return EPERM. With allowDirfdOpen, opens relative
    /// to a non-negative directory descriptor stay allowed.
    /// </summary>
    /// <remarks>
    /// The program is built before Apply, because Landlock blocks the
    /// assembly loads that building it may need.
    /// </remarks>
    private static Action InstallTestFilter(bool allowDirfdOpen, bool blockExec = true)
    {
        ulong execve = X64 ? 59UL : 221, execveat = X64 ? 322UL : 281, clone = X64 ? 56UL : 220;
        ulong socket = X64 ? 41UL : 198, openat = X64 ? 257UL : 56, openat2 = 437;
        var rejected = new Dictionary<ulong, ISyscallRule>
        {
            [clone] = new MatchAll(),
            [socket] = new MatchAll(),
            [openat] = new MatchAll(),
        };
        if (blockExec)
        {
            rejected[execve] = new MatchAll();
            rejected[execveat] = new MatchAll();
        }
        const ulong runtimeThread = 0x100 | 0x200 | 0x400 | 0x800 | 0x40000 | 0x10000;
        const ulong libcThread = runtimeThread | 0x80000 | 0x100000 | 0x200000;
        var sets = new List<RuleSet>
        {
            new()
            {
                Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                {
                    [clone] = new Or(
                        new PerArg(new EqualTo(runtimeThread)),
                        new PerArg(new EqualTo(runtimeThread | 0x80000)),
                        new PerArg(new EqualTo(libcThread)),
                        new PerArg(new EqualTo(libcThread | 0x400000))),
                }),
                Action = SeccompAction.Allow,
            },
        };
        if (allowDirfdOpen)
        {
            sets.Add(new RuleSet
            {
                Rules = new SyscallRules(new Dictionary<ulong, ISyscallRule>
                {
                    [openat] = new PerArg(new NonNegativeFD()),
                    [openat2] = new PerArg(new NonNegativeFD(), new AnyValue(), new AnyValue(), new EqualTo(24)),
                }),
                Action = SeccompAction.Allow,
            });
        }
        sets.Add(new RuleSet { Rules = new SyscallRules(rejected), Action = SeccompAction.ReturnError.Code(1) });
        var program = new Gvx.Seccomp.Program { RuleSets = sets, Options = new ProgramOptions { DefaultAction = SeccompAction.Allow } };
        Gvx.Bpf.Instruction[] insns = program.Build(out _);
        return () => Gvx.Seccomp.Seccomp.SetFilter(insns);
    }

    private static int OpenErr(int fd) => fd >= 0 ? 0 : -fd;

    private static void Check(List<string> failures, bool ok, string what)
    {
        if (!ok)
        {
            failures.Add(what);
        }
    }

    private static byte[] C(string s) => Encoding.UTF8.GetBytes(s + "\0");

    private static void ChildProbes(List<string> failures)
    {
        Status st = HL.Apply(new Options { InstallSyscallFilter = InstallTestFilter(false) });
        Check(failures, st.Applied && st.SubprocessBlocked && st.UnboundFileOpenBlocked && st.NetworkOutboundBlocked, $"Status = {st}");
        Check(failures, HL.IsLockedDown(), "IsLockedDown() = false after Apply");
        int fd = Posix.Open(C("/etc/hostname"), 0, 0);
        Check(failures, fd == -1, $"open(/etc/hostname) after lockdown = {fd}, want EPERM");
        try
        {
            Process.Start("/bin/true")?.WaitForExit();
            failures.Add("Process.Start(/bin/true) succeeded after lockdown");
        }
        catch (System.ComponentModel.Win32Exception)
        {
        }
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            s.Connect(new IPEndPoint(IPAddress.Loopback, 1));
            failures.Add("connect succeeded after lockdown");
        }
        catch (SocketException)
        {
        }
    }

    private static void ChildWorkspace(List<string> failures)
    {
        string workspace = Environment.GetEnvironmentVariable("GVX_WORKSPACE")!;
        string outside = Environment.GetEnvironmentVariable("GVX_OUTSIDE")!;
        File.WriteAllText(Path.Combine(workspace, "inside.txt"), "inside");
        string secretPath = Path.Combine(outside, "secret.txt");
        File.WriteAllText(secretPath, "secret");
        string realWs = HL.ResolveMountPath(workspace).Real;
        string realSecret = HL.ResolveMountPath(secretPath).Real;
        string relToSecret = GoPath.Rel(realWs, realSecret, out _)!;
        int oRdonly = 0, oDirectory = Gvx.Abi.Linux.O_DIRECTORY, oCloexec = 0x80000, oPath = 0x200000, oNofollow = Gvx.Abi.Linux.O_NOFOLLOW;
        const int oCreat = 0x40, oExcl = 0x80, oRdwr = 2;
        int wsFd = Posix.Open(C(realWs), oRdonly | oDirectory | oCloexec, 0);
        int rootFd = Posix.Open(C("/"), oPath | oDirectory | oCloexec, 0);

        // Park a dedicated thread across Apply, as the Go test parks an OS thread.
        using var parkedReady = new ManualResetEventSlim();
        using var parkedRelease = new ManualResetEventSlim();
        string? parkedErr = null;
        var parked = new Thread(() =>
        {
            parkedReady.Set();
            parkedRelease.Wait();
            int pfd = Posix.Openat(wsFd, C(relToSecret), oRdonly | oNofollow | oCloexec, 0);
            if (pfd >= 0)
            {
                Posix.Close(pfd);
                parkedErr = "parked thread escaped workspace after lockdown";
            }
            else if (-pfd is not (1 or 13))
            {
                parkedErr = $"parked thread escape errno {-pfd}";
            }
        });
        parked.Start();
        parkedReady.Wait();

        Status st = HL.Apply(new Options
        {
            Mounts = [new HostMount { Path = workspace }],
            AllowOutboundNet = true,
            InstallSyscallFilter = InstallTestFilter(true),
        });
        parkedRelease.Set();
        parked.Join();
        Check(failures, parkedErr is null, parkedErr ?? "");
        Check(failures, st.Applied && st.SubprocessBlocked && st.UnboundFileOpenBlocked && !st.NetworkOutboundBlocked, $"Status = {st}");

        int ifd = Posix.Openat(wsFd, C("inside.txt"), oRdonly | oNofollow | oCloexec, 0);
        Check(failures, ifd >= 0, $"open inside.txt after lockdown: errno {OpenErr(ifd)}");
        if (ifd >= 0)
        {
            Posix.Close(ifd);
        }
        int wfd = Posix.Openat(wsFd, C("created.txt"), oCreat | oExcl | oRdwr | oNofollow | oCloexec, 0x180);
        Check(failures, wfd >= 0, $"create file inside mounted workspace: errno {OpenErr(wfd)}");
        if (wfd >= 0)
        {
            Posix.Write(wfd, "written-in-ws"u8);
            Posix.Close(wfd);
            int rfd = Posix.Openat(wsFd, C("created.txt"), oRdonly | oNofollow | oCloexec, 0);
            byte[] buf = new byte[32];
            long n = rfd >= 0 ? Posix.Read(rfd, buf) : -1;
            Posix.Close(rfd);
            Check(failures, n > 0 && Encoding.UTF8.GetString(buf, 0, (int)n) == "written-in-ws", "read created.txt");
        }
        int pw = Posix.Open(C("/etc/passwd"), oRdonly | oCloexec, 0);
        Check(failures, pw == -1, $"open(/etc/passwd) = {pw}, want EPERM from seccomp");

        foreach ((string label, int dirfd, string path) in (ReadOnlySpan<(string, int, string)>)[
            ("rootFD etc/passwd", rootFd, "etc/passwd"),
            ("rootFD outside secret", rootFd, realSecret.TrimStart('/')),
            ("wsFD parent traversal", wsFd, relToSecret)])
        {
            int pfd = Posix.Openat(dirfd, C(path), oRdonly | oNofollow | oCloexec, 0);
            if (pfd >= 0)
            {
                Posix.Close(pfd);
                failures.Add(label + " succeeded after lockdown");
            }
            else if (!(path == "etc/passwd" && -pfd == 2) && -pfd is not (1 or 13))
            {
                failures.Add($"{label} = errno {-pfd}, want EACCES or EPERM");
            }
        }
        // Thread-pool threads must be confined too.
        var tasks = Enumerable.Range(0, 8).Select(_ => Task.Run(() =>
        {
            int tfd = Posix.Openat(wsFd, C(relToSecret), oRdonly | oNofollow | oCloexec, 0);
            if (tfd >= 0)
            {
                Posix.Close(tfd);
                return "worker escaped workspace";
            }
            return -tfd is 1 or 13 ? null : $"worker escape errno {-tfd}";
        })).ToArray();
        foreach (Task<string?> t in tasks)
        {
            if (t.Result is { } e)
            {
                failures.Add(e);
            }
        }
    }

    private static void ChildFileMount(List<string> failures)
    {
        string dir = Environment.GetEnvironmentVariable("GVX_DIR")!;
        string target = Path.Combine(dir, "target.txt");
        string sibling = Path.Combine(dir, "sibling.txt");
        File.WriteAllText(target, "target");
        File.WriteAllText(sibling, "sibling");
        string realDir = HL.ResolveMountPath(dir).Real;
        int oRdonly = 0, oDirectory = Gvx.Abi.Linux.O_DIRECTORY, oCloexec = 0x80000, oNofollow = Gvx.Abi.Linux.O_NOFOLLOW, oRdwr = 2;
        int dirFd = Posix.Open(C(realDir), oRdonly | oDirectory | oCloexec, 0);
        Status st = HL.Apply(new Options
        {
            Mounts = [new HostMount { Path = target, File = true }],
            InstallSyscallFilter = InstallTestFilter(true),
        });
        Check(failures, st.Applied && st.UnboundFileOpenBlocked, $"Status = {st}");
        int tfd = Posix.Openat(dirFd, C("target.txt"), oRdwr | oNofollow | oCloexec, 0);
        Check(failures, tfd >= 0, $"open target.txt for write after lockdown: errno {OpenErr(tfd)}");
        if (tfd >= 0)
        {
            Posix.Close(tfd);
        }
        int sfd = Posix.Openat(dirFd, C("sibling.txt"), oRdonly | oNofollow | oCloexec, 0);
        Check(failures, sfd < 0 && -sfd is 1 or 13, $"open sibling.txt after lockdown = {sfd}, want EACCES");
        int nfd = Posix.Openat(dirFd, C("created.txt"), 0x40 | 1 | oNofollow | oCloexec, 0x180);
        Check(failures, nfd < 0 && -nfd is 1 or 13, $"create file in the parent of a single-file mount = {nfd}, want EACCES");
    }

    private static void ChildExecOpen(List<string> failures)
    {
        try
        {
            HL.Apply(new Options { InstallSyscallFilter = () => { } });
            failures.Add("Apply succeeded with an empty filter");
        }
        catch (LockdownException e)
        {
            Check(failures, e.Message.Contains("execve probe", StringComparison.Ordinal), "Apply error = " + e.Message);
        }
        Check(failures, !HL.IsLockedDown(), "IsLockedDown() = true after a failed Apply");
    }

    private static void ChildBindAttach(List<string> failures)
    {
        string attachDir = Environment.GetEnvironmentVariable("GVX_WORKSPACE")!;
        File.WriteAllText(Path.Combine(attachDir, "ok.txt"), "attached");
        int oRdonly = 0, oDirectory = Gvx.Abi.Linux.O_DIRECTORY, oCloexec = 0x80000, oNofollow = Gvx.Abi.Linux.O_NOFOLLOW;
        int dirFd = Posix.Open(C(attachDir), oRdonly | oDirectory | oCloexec, 0);
        Status st = HL.Apply(new Options { AllowBindAttach = true, InstallSyscallFilter = InstallTestFilter(true) });
        Check(failures, st.Applied && st.SubprocessBlocked && !st.UnboundFileOpenBlocked, $"Status = {st}");
        int h = Posix.Open(C("/etc/hostname"), oRdonly | oCloexec, 0);
        Check(failures, h == -1, $"open(/etc/hostname) = {h}, want EPERM");
        try
        {
            Process.Start("/bin/true")?.WaitForExit();
            failures.Add("Process.Start(/bin/true) succeeded after AllowBindAttach lockdown");
        }
        catch (System.ComponentModel.Win32Exception)
        {
        }
        int fd = Posix.Openat(dirFd, C("ok.txt"), oRdonly | oNofollow | oCloexec, 0);
        Check(failures, fd >= 0, $"openat(dirFD, ok.txt) = errno {OpenErr(fd)}, want success");
    }

    private static void ChildReadOnly(List<string> failures)
    {
        string workspace = Environment.GetEnvironmentVariable("GVX_WORKSPACE")!;
        File.WriteAllText(Path.Combine(workspace, "inside.txt"), "ro-data");
        int oRdonly = 0, oWronly = 1, oCreat = 0x40, oDirectory = Gvx.Abi.Linux.O_DIRECTORY, oCloexec = 0x80000, oNofollow = Gvx.Abi.Linux.O_NOFOLLOW;
        int wsFd = Posix.Open(C(HL.ResolveMountPath(workspace).Real), oRdonly | oDirectory | oCloexec, 0);
        Status st = HL.Apply(new Options
        {
            Mounts = [new HostMount { Path = workspace, ReadOnly = true }],
            AllowOutboundNet = true,
            InstallSyscallFilter = InstallTestFilter(true),
        });
        Check(failures, st.UnboundFileOpenBlocked, $"Status = {st}");
        int rfd = Posix.Openat(wsFd, C("inside.txt"), oRdonly | oNofollow | oCloexec, 0);
        Check(failures, rfd >= 0, $"read open inside read-only mount: errno {OpenErr(rfd)}");
        int wfd = Posix.Openat(wsFd, C("inside.txt"), oWronly | oNofollow | oCloexec, 0);
        Check(failures, wfd < 0 && -wfd is 1 or 13, $"write open inside read-only mount = {wfd}");
        int cfd = Posix.Openat(wsFd, C("new.txt"), oCreat | oWronly | oNofollow | oCloexec, 0x180);
        Check(failures, cfd < 0 && -cfd is 1 or 13, $"create inside read-only mount = {cfd}");
    }
}

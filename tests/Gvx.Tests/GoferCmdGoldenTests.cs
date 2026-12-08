// Tests the gofer command (runsc/cmd/gofer.go) against
// oracle/golden_gofercmd.go. Go's host calls in gofer.go are rewritten to
// recorders; FakeGoferHost records the same calls here, so both sides print
// the plan: the root setup, the /proc unmounter, the re-exec argv and
// capabilities, the chroot, the seccomp options, and each lisafs connection
// with its fsgofer configuration.

using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Gvx.Lisafs;
using Gvx.Runsc;
using Gvx.Runsc.Cmd;
using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Gofer.Fs.Filter.Config;
using Config = Gvx.Runsc.Config;
using Gvx.Runsc.Specutils;
using Gvx.Specs;
using FsConfig = Gvx.Runsc.Gofer.Fs.Config;
using LisafsServer = Gvx.Lisafs.Server;
using Process = System.Diagnostics.Process;
using SandboxsetupPkg = Gvx.Runsc.Cmd.Sandboxsetup.Sandboxsetup;
using UnetSocket = Gvx.Unet.Socket;

namespace Gvx.Tests;

/// <summary>Records the host calls of the gofer command in the oracle's format.</summary>
internal sealed class FakeGoferHost(Dictionary<string, int> fail, bool setgroupsAllowed) : IGoferHost
{
    public readonly List<string> Lines = [];
    private readonly Dictionary<string, int> _calls = [];
    private int _procSelf = -1;

    /// <summary>Descriptor numbers and the placeholders printed for them.</summary>
    public readonly Dictionary<string, string> FDNames = [];

    private static string Q(string s) => GoText.Quote(s);

    private static string B(bool b) => b ? "true" : "false";

    private bool Failed(string op)
    {
        int n = _calls[op] = _calls.GetValueOrDefault(op) + 1;
        return n <= 30 && (fail.GetValueOrDefault(op) & (1 << (n - 1))) != 0;
    }

    private void Fail(string op)
    {
        if (Failed(op))
        {
            throw new RunscException("injected " + op + " failure");
        }
    }

    private void P(string s) => Lines.Add(s);

    private string FD(long fd)
    {
        string k = fd.ToString(CultureInfo.InvariantCulture);
        return FDNames.GetValueOrDefault(k, k);
    }

    /// <summary>The re-exec argv, with the flags after the subcommand sorted, as the oracle prints it.</summary>
    private string ArgText(List<string> args)
    {
        var a = new List<string>(args);
        int i = a.IndexOf("gofer");
        if (i >= 0)
        {
            int j = i + 1;
            while (j < a.Count && a[j].StartsWith("--", StringComparison.Ordinal))
            {
                j++;
            }
            a.Sort(i + 1, j - i - 1, StringComparer.Ordinal);
        }
        var parts = new List<string>();
        foreach (string arg in a)
        {
            string s = arg;
            int eq = s.IndexOf('=', StringComparison.Ordinal);
            if (eq > 0 && FDNames.TryGetValue(s[(eq + 1)..], out string? name) && s[..eq].EndsWith("-fd", StringComparison.Ordinal))
            {
                s = s[..(eq + 1)] + name;
            }
            parts.Add(GoText.Quote(s));
        }
        return "[" + string.Join(' ', parts) + "]";
    }

    private static string CapsText(LinuxCapabilities c)
    {
        static string L(List<string>? v) => "[" + string.Join(',', (v ?? []).Order(StringComparer.Ordinal)) + "]";
        return $"b={L(c.Bounding)} e={L(c.Effective)} p={L(c.Permitted)} i={L(c.Inheritable)} a={L(c.Ambient)}";
    }

    public void SyncUsernsForRootless(int fd, uint uid, uint gid) => P($"syncuserns {FD(fd)} {uid} {gid}");

    public IDisposable NewRPCMountOpener(int fd, out MountOpener opener)
    {
        P($"rpcsocket {FD(fd)}");
        opener = (m, flags) => throw new RunscException("the fake opens no mounts");
        return new Closer(this);
    }

    private sealed class Closer(FakeGoferHost h) : IDisposable
    {
        public void Dispose() => h.P("rpcclose");
    }

    public GoFile OpenProcUmounter()
    {
        P("openumounter");
        int fd = Gvx.Interop.Posix.Open(GoOs.CString("/dev/null"), Gvx.Abi.Linux.O_RDONLY | Gvx.Abi.Linux.O_CLOEXEC, 0);
        Assert.True(fd >= 0);
        FDNames[fd.ToString(CultureInfo.InvariantCulture)] = "{UMOUNTER}";
        return new GoFile(fd, "/dev/null", FileAccess.Read);
    }

    public void SetupRootFS(Spec spec, Config conf, GoferMountConfFlags mountConfs, int devIoFD, MountOpener? mountOpener, Func<bool, Exception?> syncChroot, string containerID, string bundleDir)
    {
        P($"setuprootfs confs={mountConfs.String()} dev={devIoFD} opener={B(mountOpener is not null)} cid={Q(containerID)} bundle={Q(bundleDir)}");
        P(syncChroot(false) is { } err ? $"syncchroot err {Q(err.Message)}" : "syncchroot ok");
        Fail("setuprootfs");
    }

    public (ExecCmd? Cmd, GoFile W) ExecProcUmounter(GoFile umounter)
    {
        P($"procumounter {FD(umounter.Fd)}");
        Assert.Equal(0, Gvx.Interop.Posix.Pipe2(Gvx.Abi.Linux.O_CLOEXEC, out int r, out int w));
        Gvx.Interop.Posix.Close(r);
        FDNames[w.ToString(CultureInfo.InvariantCulture)] = "{SYNC}";
        return (null, new GoFile(w, "|1", FileAccess.Write));
    }

    public int ClearCloexec(int fd)
    {
        P($"clearcloexec {FD(fd)}");
        return Failed("clearcloexec") ? -(int)Gvx.Errors.Errno.EBADF : 0;
    }

    public void SetCapsAndCallSelf(List<string> args, LinuxCapabilities caps)
    {
        P($"setcapsandcallself {ArgText(args)} {CapsText(caps)}");
        Fail("callself");
        GoProcess.Exit(0);
    }

    public List<ResolvedMount> ResolveMounts(Config conf, IReadOnlyList<Mount>? mounts, string root, GoferMountConfFlags mountConfs)
    {
        P($"resolvemounts root={Q(root)} n={mounts?.Count ?? 0}");
        Fail("resolvemounts");
        var resolved = new List<ResolvedMount>();
        foreach (Mount m in mounts ?? [])
        {
            resolved.Add(new ResolvedMount { Spec = m, NonDir = Gvx.Runsc.Specutils.Specutils.HasMountConfig(m) && m.Destination.EndsWith(".file", StringComparison.Ordinal) });
        }
        return resolved;
    }

    public void StartWriteMounts(int mountsFD, List<ResolvedMount> resolved) =>
        P($"writemounts {FD(mountsFD)} {Encoding.UTF8.GetString(SpecJson.MarshalList(resolved))}");

    public uint Umask(uint mask)
    {
        P(mask == 0 ? "umask 0" : "umask 0" + Convert.ToString(mask, 8));
        return 0x12;
    }

    public void OpenProcSelfFD(string path)
    {
        P($"openprocselffd {Q(path)}");
        if (Failed("openprocselffd"))
        {
            throw new InvalidOperationException("error opening /proc/self/fd: injected openprocselffd failure");
        }
        _procSelf = 77;
        FDNames["77"] = "{PROCSELF}";
    }

    public int ProcSelfFD() => _procSelf;

    public bool SetgroupsAllowed()
    {
        P($"setgroupsallowed {B(setgroupsAllowed)}");
        return setgroupsAllowed;
    }

    public ResolvedThreadCaps ResolveThreadCaps(LinuxCapabilities caps)
    {
        P($"resolvethreadcaps {CapsText(caps)}");
        Fail("resolvethreadcaps");
        return new ResolvedThreadCaps();
    }

    public void ApplyCaps(ResolvedThreadCaps caps)
    {
        P("applycaps");
        Fail("applycaps");
    }

    public void UmountProcInProcess() => P("umountprocinprocess");

    public void UmountProc(int fd) => P($"umountproc {FD(fd)}");

    public int SetrlimitNofile(ulong cur, ulong max)
    {
        P($"setrlimit {Gvx.Abi.Linux.RLIMIT_NOFILE} {cur} {max}");
        if (Failed("setrlimit"))
        {
            return -(int)Gvx.Errors.Errno.EPERM;
        }
        return Failed("setrlimit-einval") ? -(int)Gvx.Errors.Errno.EINVAL : 0;
    }

    public int Chroot(string path)
    {
        P($"chroot {Q(path)}");
        return Failed("chroot") ? -(int)Gvx.Errors.Errno.EPERM : 0;
    }

    public int Chdir(string path)
    {
        P($"chdir {Q(path)}");
        return Failed("chdir") ? -(int)Gvx.Errors.Errno.ENOENT : 0;
    }

    public int SetgroupsNone()
    {
        P("setgroups []");
        if (Failed("setgroups"))
        {
            return -(int)Gvx.Errors.Errno.EPERM;
        }
        return Failed("setgroups-einval") ? -(int)Gvx.Errors.Errno.EINVAL : 0;
    }

    public (long Ruid, long Euid, long Rgid, long Egid, long[] Groups) Ids()
    {
        P("getgroups");
        if (Failed("getgroups"))
        {
            throw new RunscException("invalid argument");
        }
        return (1000, 0, 1001, 0, [4, 27]);
    }

    public void InstallFilter(Options opts)
    {
        P($"filter udsopen={B(opts.UDSOpenEnabled)} udscreate={B(opts.UDSCreateEnabled)} profile={B(opts.ProfileEnabled)} hostfs={opts.HostFS.String()} procselffd={FD(opts.ProcSelfFD)} extra={opts.ExtraRules?.Length ?? 0}");
        Fail("install");
    }

    public IConnectionImpl NewConnectionImpl(FsConfig c)
    {
        P($"connimpl hostuds={c.HostUDS.String()} hostfifo={c.HostFifo.String()} chardev={c.CharDevicePolicy.String()} inodes={c.InodeNumbers.String()} donate={B(c.DonateMountPointFD)} ruid={c.RUID} euid={c.EUID} rgid={c.RGID} egid={c.EGID} groups=[{string.Join(' ', c.Groups)}] cansetgroups={B(c.CanSetGroups)} rejectdir={B(c.RejectDirOrSymlinkRoot)}");
        return Gvx.Runsc.Gofer.Fs.Fs.NewConnectionImpl(c);
    }

    public UnetSocket? NewSocket(int ioFD)
    {
        P($"newsocket {ioFD}");
        return null;
    }

    public Connection? CreateConnection(LisafsServer server, UnetSocket? sock, string mountPath, ConnectionOpts o, IConnectionImpl impl)
    {
        P($"createconnection path={Q(mountPath)} readonly={B(o.Readonly)} walkstat={B(o.WalkStatSupported)} setattrdel={B(o.SetAttrOnDeleted)} allocdel={B(o.AllocateOnDeleted)} opendel={B(o.OpenOnDeleted)}");
        Fail("createconnection");
        return null;
    }

    public void StartConnection(LisafsServer server, Connection? conn) => P("startconnection");
}

public sealed class GoferCmdGoldenTests
{
    private const string ChildEnv = "GVX_GOFERCMD_CHILD";

    private static Dictionary<string, int> ParseFail(string s)
    {
        var d = new Dictionary<string, int>();
        if (s == "-")
        {
            return d;
        }
        foreach (string e in s.Split(','))
        {
            string[] kv = e.Split(':');
            d[kv[0]] = int.Parse(kv[1], CultureInfo.InvariantCulture);
        }
        return d;
    }

    private static string Field(string line, string key)
    {
        int i = line.IndexOf(" " + key + "=", StringComparison.Ordinal) + key.Length + 2;
        int j = line.IndexOf(' ', i);
        return j < 0 ? line[i..] : line[i..j];
    }

    private static Config NewConf(IEnumerable<string> flags)
    {
        var fs = new FlagSet("runsc", ErrorHandling.ContinueOnError);
        fs.SetOutput(TextWriter.Null);
        Config.RegisterFlags(fs);
        Assert.Null(fs.Parse([.. flags]));
        return Config.NewFromFlags(fs);
    }

    /// <summary>Replays every case of the golden and returns the lines the oracle printed for them.</summary>
    private static List<string> ReplayCases()
    {
        string[] lines = Golden.Lines("gofercmd", "gofercmd.txt");
        var o = new List<string>();
        for (int i = 0; i < lines.Length; i++)
        {
            if (!lines[i].StartsWith("exec ", StringComparison.Ordinal))
            {
                continue;
            }
            string header = lines[i];
            string[] argv = JsonSerializer.Deserialize<string[]>(lines[i + 1]["argv ".Length..])!;
            string specJson = lines[i + 2]["spec ".Length..];
            o.Add(header);
            o.Add(lines[i + 1]);
            o.Add(lines[i + 2]);

            // The descriptors the oracle's child gets as ExtraFiles 3 to 7.
            string specPath = Path.Combine(Path.GetTempPath(), $"gofercmd_spec_{Environment.ProcessId}_{i}");
            File.WriteAllText(specPath, specJson);
            int specFD = Gvx.Interop.Posix.Open(GoOs.CString(specPath), Gvx.Abi.Linux.O_RDONLY | Gvx.Abi.Linux.O_CLOEXEC, 0);
            File.Delete(specPath);
            Assert.Equal(0, Gvx.Interop.Posix.Pipe2(Gvx.Abi.Linux.O_CLOEXEC, out int usernsR, out int usernsW));
            int[] cs = SocketPair();
            if (header.Contains("chroot=\"byte\"", StringComparison.Ordinal))
            {
                Assert.Equal(1, Gvx.Interop.Posix.Write(cs[1], [0]));
            }
            Gvx.Interop.Posix.Close(cs[1]);
            int[] rs = SocketPair();
            Gvx.Interop.Posix.Close(rs[1]);
            int mountsFD = Gvx.Interop.Posix.Open(GoOs.CString("/dev/null"), Gvx.Abi.Linux.O_RDONLY | Gvx.Abi.Linux.O_CLOEXEC, 0);
            var fds = new Dictionary<string, string>
            {
                ["3"] = specFD.ToString(CultureInfo.InvariantCulture),
                ["4"] = usernsR.ToString(CultureInfo.InvariantCulture),
                ["5"] = cs[0].ToString(CultureInfo.InvariantCulture),
                ["6"] = rs[0].ToString(CultureInfo.InvariantCulture),
                ["7"] = mountsFD.ToString(CultureInfo.InvariantCulture),
            };
            string[] names = ["{SPEC}", "{USERNS}", "{CHROOT}", "{RPC}", "{MOUNTS}"];
            string[] args = [.. argv.Select(a =>
            {
                int eq = a.IndexOf('=', StringComparison.Ordinal);
                return eq > 0 && a[..eq].EndsWith("-fd", StringComparison.Ordinal) && fds.TryGetValue(a[(eq + 1)..], out string? n) ? a[..(eq + 1)] + n : a;
            })];
            var host = new FakeGoferHost(ParseFail(Field(header, "fail")), Field(header, "setgroups") == "true");
            for (int k = 0; k < names.Length; k++)
            {
                host.FDNames[fds[(k + 3).ToString(CultureInfo.InvariantCulture)]] = names[k];
            }
            int goferIdx = Array.IndexOf(args, "gofer");
            var stderr = new StringWriter();
            int code = GoProcess.RunScoped(args, TextWriter.Null, stderr, null, () =>
            {
                SandboxsetupPkg.OsArgs = args;
                Config conf = NewConf(args[1..goferIdx]);
                var gf = new FlagSet("gofer", ErrorHandling.ContinueOnError);
                gf.SetOutput(TextWriter.Null);
                gf.Usage = () => host.Lines.Add("usage");
                var g = new Gofer { Host = host };
                g.SetFlags(gf);
                Assert.Null(gf.Parse(args[(goferIdx + 1)..]));
                var st = g.Execute(gf, conf);
                host.Lines.Add($"status {(int)st}");
                return 0;
            });
            o.AddRange(host.Lines);
            o.Add($"exit {code}");
            o.Add("stderr " + GoText.Quote(stderr.ToString()));
            o.Add("end");
            // The child process exits after the replay; descriptors that the
            // command closed are not closed again here.
            Gvx.Interop.Posix.Close(usernsW);
        }
        return o;
    }

    private static int[] SocketPair()
    {
        int[] fds = new int[2];
        Assert.Equal(0, Gvx.Interop.Posix.Socketpair(1 /* AF_UNIX */, 1 /* SOCK_STREAM */ | Gvx.Abi.Linux.SOCK_CLOEXEC, 0, out fds[0], out fds[1]));
        return fds;
    }

    [Fact]
    public async Task PlansMatchGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && RuntimeInformation.ProcessArchitecture == Architecture.X64, "the gofer plan golden is linux/amd64");
        Assert.SkipWhen(Environment.GetEnvironmentVariable(ChildEnv) == "1", "this is the child process");
        string text = await RunChild();
        int start = text.IndexOf("GOFERCMD-BEGIN\n", StringComparison.Ordinal);
        int end = text.IndexOf("GOFERCMD-END\n", StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start, $"the child printed no plan:\n{text}");
        string[] got = text[(start + "GOFERCMD-BEGIN\n".Length)..end].TrimEnd('\n').Split('\n');
        Assert.Equal(Golden.Lines("gofercmd", "gofercmd.txt"), got);
    }

    /// <summary>Replays the cases in a child process: they consume and close descriptors.</summary>
    [Fact]
    public void Child()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable(ChildEnv) == "1", $"runs in its own process through {nameof(PlansMatchGo)}");
        List<string> o = ReplayCases();
        var sb = new StringBuilder("GOFERCMD-BEGIN\n");
        foreach (string l in o)
        {
            sb.Append(l).Append('\n');
        }
        sb.Append("GOFERCMD-END\n");
        Console.Out.Write(sb.ToString());
        Console.Out.Flush();
    }

    private static async Task<string> RunChild()
    {
        string dll = typeof(GoferCmdGoldenTests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var psi = new ProcessStartInfo(host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in (ReadOnlySpan<string>)[dll, "-method", typeof(GoferCmdGoldenTests).FullName + "." + nameof(Child)])
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment[ChildEnv] = "1";
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        using Process child = Process.Start(psi)!;
        Task<string> err = child.StandardError.ReadToEndAsync(timeout.Token);
        Task<string> output = child.StandardOutput.ReadToEndAsync(timeout.Token);
        try
        {
            await child.WaitForExitAsync(timeout.Token);
        }
        catch (OperationCanceledException)
        {
            child.Kill(entireProcessTree: true);
            throw;
        }
        return await output + await err;
    }
}

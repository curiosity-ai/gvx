// Tests the sandbox-side setup of the boot command (runsc/cmd/sentry/
// sentrycmd: chroot.go and the re-exec part of boot.go) against
// oracle/golden_sentrycmd.go. Go's host calls are rewritten to recorders;
// FakeBootHost records the same calls here, so both sides print the syscall
// plan: mounts with flags, directories, links, the pivot, the capability
// sets, and the re-exec argv. A last test runs the real chroot setup in a
// child process inside a new mount namespace.

using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Gvx.Runsc;
using Gvx.Runsc.Boot;
using Gvx.Runsc.Cmd;
using Gvx.Runsc.Cmd.Sandboxsetup;
using Gvx.Runsc.Cmd.Sentry.Sentrycmd;
using Gvx.Runsc.Donation;
using Gvx.Specs;
using Process = System.Diagnostics.Process;
using SandboxsetupPkg = Gvx.Runsc.Cmd.Sandboxsetup.Sandboxsetup;

namespace Gvx.Tests;

/// <summary>Records the host calls of the boot command in the oracle's format.</summary>
internal sealed class FakeBootHost(Dictionary<string, int> fail, string tpuHostRoot = "/") : IBootHost
{
    public readonly List<string> Lines = [];
    private readonly Dictionary<string, int> _calls = [];

    /// <summary>Descriptor numbers and the placeholders printed for them.</summary>
    public readonly Dictionary<string, string> FDNames = [];

    /// <summary>The capability numbers the fake reports as permitted.</summary>
    public readonly HashSet<int> Permitted = [];

    private string Q(string s) => GoText.Quote(tpuHostRoot != "/" ? s.Replace(tpuHostRoot, "$HOST", StringComparison.Ordinal) : s);

    private static string Hx(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    private static string Oct(uint v) => v == 0 ? "0" : "0" + Convert.ToString(v, 8);

    private void Fail(string op)
    {
        int n = _calls[op] = _calls.GetValueOrDefault(op) + 1;
        if (n <= 30 && (fail.GetValueOrDefault(op) & (1 << (n - 1))) != 0)
        {
            throw new RunscException("injected " + op + " failure");
        }
    }

    private void P(string s) => Lines.Add(s);

    public void SafeMount(string src, string dst, string fstype, ulong flags, string data, string procPath)
    {
        P($"safemount {Q(src)} {Q(dst)} {Q(fstype)} {Hx(flags)} {Q(data)} {Q(procPath)}");
        Fail("safemount");
    }

    public void SafeSetupAndMount(string src, string dst, string typ, uint flags, string procPath)
    {
        P($"setupandmount {Q(src)} {Q(dst)} {Q(typ)} {Hx(flags)} {Q(procPath)}");
        Fail("setupandmount");
    }

    public void Mkdir(string path, uint mode)
    {
        P($"mkdir {Q(path)} {Oct(mode)}");
        Fail("mkdir");
    }

    public void Symlink(string oldname, string newname)
    {
        P($"symlink {Q(oldname)} {Q(newname)}");
        Fail("symlink");
    }

    public void Chmod(string path, uint mode)
    {
        P($"chmod {Q(path)} {Oct(mode)}");
        Fail("chmod");
    }

    public void CopyFile(string dst, string src)
    {
        P($"copyfile {Q(dst)} {Q(src)}");
        Fail("copyfile");
    }

    public void PivotRoot(string root)
    {
        P($"pivotroot {Q(root)}");
        Fail("pivotroot");
    }

    public string TempDir() => "/tmp";

    public string TPUHostRoot => tpuHostRoot;

    public IReadOnlyList<RuntimeEntry> RuntimeDirs() => [];

    private string FD(long fd) => FDNames.GetValueOrDefault(fd.ToString(CultureInfo.InvariantCulture), "");

    private string ArgText(List<string> args)
    {
        var parts = new List<string>();
        foreach (string arg in args)
        {
            string a = arg;
            int eq = a.IndexOf('=', StringComparison.Ordinal);
            if (eq > 0 && FDNames.TryGetValue(a[(eq + 1)..], out string? name) && a[..eq].EndsWith("-fd", StringComparison.Ordinal))
            {
                a = a[..(eq + 1)] + name;
            }
            parts.Add(GoText.Quote(a));
        }
        return "[" + string.Join(' ', parts) + "]";
    }

    private static string CapsText(LinuxCapabilities c)
    {
        static string L(List<string>? v) => "[" + string.Join(',', (v ?? []).Order(StringComparer.Ordinal)) + "]";
        return $"b={L(c.Bounding)} e={L(c.Effective)} p={L(c.Permitted)} i={L(c.Inheritable)} a={L(c.Ambient)}";
    }

    public void SyncUsernsForRootless(int fd, uint uid, uint gid) => P($"syncuserns {FD(fd)} {uid} {gid}");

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
        return 0;
    }

    public void CallSelfAsNobody(List<string> args)
    {
        P($"callselfasnobody {ArgText(args)}");
        GoProcess.Exit(0);
    }

    public void SetCapsAndCallSelf(List<string> args, LinuxCapabilities caps)
    {
        P($"setcapsandcallself {ArgText(args)} {CapsText(caps)}");
        GoProcess.Exit(0);
    }

    public bool PermittedCap(int c) => Permitted.Contains(c);

    public void SetPdeathsig()
    {
        P($"prctl {Gvx.Abi.Linux.PR_SET_PDEATHSIG} {Gvx.Abi.Linux.SIGKILL}");
        Fail("prctl");
    }

    public int SetrlimitNofile(ulong cur, ulong max)
    {
        P($"setrlimit {Gvx.Abi.Linux.RLIMIT_NOFILE} {cur} {max}");
        try
        {
            Fail("setrlimit");
        }
        catch (RunscException)
        {
            return -(int)Gvx.Errors.Errno.EPERM;
        }
        return 0;
    }

    public uint Umask(uint mask)
    {
        P($"umask {Oct(mask)}");
        return 0x12;
    }

    public int Open(string path, int flags)
    {
        P($"open {Q(path)} {Hx((ulong)flags)}");
        Fail("open");
        FDNames["77"] = "{PROCSELF}";
        return 77;
    }

    public Loader NewLoader(LoaderArgs a)
    {
        string procSelf = FDNames.GetValueOrDefault(a.ProcSelfFD.ToString(CultureInfo.InvariantCulture), a.ProcSelfFD.ToString(CultureInfo.InvariantCulture));
        P($"loader id={GoText.Quote(a.ID)} controller={a.ControllerFD} procselffd={procSelf} stdio=[{string.Join(',', a.StdioFDs)}] cpus={a.NumCPU} product={GoText.Quote(a.ProductName)} thp={a.HostTHP.ShmemEnabled}/{a.HostTHP.Defrag} dmafd={a.CPUDMALatencyFD} nocontainer={(a.NoRootContainer ? "true" : "false")}");
        GoProcess.Exit(0);
        throw new InvalidOperationException("unreachable");
    }
}

public sealed class SentrycmdGoldenTests
{
    private const string ExecChildEnv = "GVX_SENTRYCMD_EXEC_CHILD";
    private const string ChrootChildEnv = "GVX_SENTRYCMD_CHROOT_CHILD";

    private static bool Linux => OperatingSystem.IsLinux();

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
        var fs = new FlagSet("boot", ErrorHandling.ContinueOnError);
        fs.SetOutput(TextWriter.Null);
        Config.RegisterFlags(fs);
        Assert.Null(fs.Parse([.. flags]));
        return Config.NewFromFlags(fs);
    }

    private static Spec ParseSpec(string json)
    {
        var spec = new Spec();
        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(json), spec));
        return spec;
    }

    private static void MakeTree(string root, string[] tree)
    {
        foreach (string e in tree)
        {
            string[] f = e.Split(' ', 3);
            string path = Path.Combine(root, f[1]);
            if (f[0] == "d")
            {
                Directory.CreateDirectory(path);
            }
            else
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, f[2]);
            }
        }
    }

    [Fact]
    public void ChrootPlansMatchGo()
    {
        Assert.SkipUnless(Linux, "chroot.go is linux-only");
        string[] lines = Golden.Lines("sentrycmd", "sentrycmd.txt");
        int cases = 0;
        string[]? tree = null;
        string? root = null;
        for (int i = 0; i < lines.Length;)
        {
            if (lines[i].StartsWith("tree ", StringComparison.Ordinal))
            {
                if (root is not null)
                {
                    Directory.Delete(root, true);
                }
                tree = JsonSerializer.Deserialize<string[]>(lines[i]["tree ".Length..])!;
                root = Directory.CreateTempSubdirectory("bootgap_tpu_").FullName;
                MakeTree(root, tree);
                i++;
                continue;
            }
            if (!lines[i].StartsWith("chroot ", StringComparison.Ordinal))
            {
                break;
            }
            int end = Array.IndexOf(lines, "end", i);
            string header = lines[i];
            string name = header.Split(' ')[1];
            string[] flags = JsonSerializer.Deserialize<string[]?>(Field(header, "flags")) ?? [];
            var fail = ParseFail(Field(header, "fail"));
            Spec spec = ParseSpec(lines[i + 1]["spec ".Length..]);
            bool tpu = name.StartsWith("tpu-", StringComparison.Ordinal);
            var host = new FakeBootHost(fail, tpu ? root! : "/");
            var conf = NewConf(flags);
            var got = new List<string> { header, lines[i + 1] };
            try
            {
                if (tpu && !name.EndsWith("-chroot", StringComparison.Ordinal))
                {
                    Chroot.TpuProxyUpdateChroot(host, root!, "/tmp", spec, conf);
                }
                else
                {
                    Chroot.SetUpChroot(host, spec, conf, null);
                }
                got.AddRange(host.Lines);
                got.Add("ok");
            }
            catch (RunscException e)
            {
                got.AddRange(host.Lines);
                string msg = tpu ? e.Message.Replace(root!, "$HOST", StringComparison.Ordinal) : e.Message;
                got.Add("err " + GoText.Quote(msg));
            }
            got.Add("end");
            Assert.Equal(lines[i..(end + 1)], got.ToArray());
            i = end + 1;
            cases++;
        }
        if (root is not null)
        {
            Directory.Delete(root, true);
        }
        Assert.Equal(32, cases);
    }

    /// <summary>Replays the exec cases of the golden; writes the lines the oracle prints.</summary>
    private static List<string> ReplayExecCases()
    {
        string[] lines = Golden.Lines("sentrycmd", "sentrycmd.txt");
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
            string[] permitted = JsonSerializer.Deserialize<string[]?>(Field(header, "permitted")) ?? [];
            o.Add(header);
            o.Add(lines[i + 1]);
            o.Add(lines[i + 2]);

            string specPath = Path.Combine(Path.GetTempPath(), $"bootgap_spec_{Environment.ProcessId}_{i}");
            File.WriteAllText(specPath, specJson);
            int specFD = Gvx.Interop.Posix.Open(GoOsCString(specPath), Gvx.Abi.Linux.O_RDONLY | Gvx.Abi.Linux.O_CLOEXEC, 0);
            File.Delete(specPath);
            int umounterFD = Gvx.Interop.Posix.Open(GoOsCString("/dev/null"), Gvx.Abi.Linux.O_RDONLY | Gvx.Abi.Linux.O_CLOEXEC, 0);
            Assert.Equal(0, Gvx.Interop.Posix.Pipe2(Gvx.Abi.Linux.O_CLOEXEC, out int usernsR, out int usernsW));
            var fds = new Dictionary<string, string>
            {
                ["3"] = specFD.ToString(CultureInfo.InvariantCulture),
                ["4"] = umounterFD.ToString(CultureInfo.InvariantCulture),
                ["5"] = usernsR.ToString(CultureInfo.InvariantCulture),
            };
            string[] args = [.. argv.Select(a =>
            {
                int eq = a.IndexOf('=', StringComparison.Ordinal);
                return eq > 0 && a[..eq].EndsWith("-fd", StringComparison.Ordinal) && fds.TryGetValue(a[(eq + 1)..], out string? n) ? a[..(eq + 1)] + n : a;
            })];
            var host = new FakeBootHost(ParseFail(Field(header, "fail")));
            host.FDNames[fds["3"]] = "{SPEC}";
            host.FDNames[fds["4"]] = "{UMOUNTER}";
            host.FDNames[fds["5"]] = "{USERNS}";
            foreach (string c in permitted)
            {
                host.Permitted.Add(SandboxsetupPkg.CapFromName[c]);
            }
            int bootIdx = Array.IndexOf(args, "boot");
            var stderr = new StringWriter();
            int code = GoProcess.RunScoped(args, TextWriter.Null, stderr, null, () =>
            {
                SandboxsetupPkg.OsArgs = args;
                Config conf = NewConf(args[1..bootIdx]);
                var bf = new FlagSet("boot", ErrorHandling.ContinueOnError);
                bf.SetOutput(TextWriter.Null);
                var b = new Gvx.Runsc.Cmd.Sentry.Sentrycmd.Boot { Host = host };
                b.SetFlags(bf);
                Assert.Null(bf.Parse(args[(bootIdx + 1)..]));
                var st = b.Execute(bf, conf, new WaitStatusRef());
                host.Lines.Add($"status {(int)st}");
                return 0;
            });
            o.AddRange(host.Lines);
            o.Add($"exit {code}");
            o.Add("stderr " + GoText.Quote(stderr.ToString()));
            o.Add("end");
            // Boot takes ownership of the spec and umounter descriptors: it
            // closes them, or wraps them in files whose finalizers close them.
            // Run those finalizers, then close only what is still open. This
            // runs alone in a child process, so no other test reuses a number.
            GC.Collect();
            GC.WaitForPendingFinalizers();
            foreach (int fd in (ReadOnlySpan<int>)[specFD, umounterFD, usernsR, usernsW])
            {
                if (Gvx.Interop.Posix.Fcntl(fd, 1 /* F_GETFD */, 0) >= 0)
                {
                    Gvx.Interop.Posix.Close(fd);
                }
            }
        }
        return o;
    }

    private static byte[] GoOsCString(string s) => GoOs.CString(s);

    private static async Task<string> RunChild(string method, string env, IEnumerable<string>? prefix = null)
    {
        string dll = typeof(SentrycmdGoldenTests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var pre = prefix?.ToList() ?? [];
        var psi = new ProcessStartInfo(pre.Count > 0 ? pre[0] : host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in pre.Skip(1))
        {
            psi.ArgumentList.Add(a);
        }
        if (pre.Count > 0)
        {
            psi.ArgumentList.Add(host);
        }
        foreach (string a in (ReadOnlySpan<string>)[dll, "-method", typeof(SentrycmdGoldenTests).FullName + "." + method])
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment[env] = "1";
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

    [Fact]
    public async Task ExecPlansMatchGo()
    {
        Assert.SkipUnless(Linux && RuntimeInformation.ProcessArchitecture == Architecture.X64, "the boot plan golden is linux/amd64");
        Assert.SkipWhen(Environment.GetEnvironmentVariable(ExecChildEnv) == "1", "this is the child process");
        string text = await RunChild(nameof(ExecChild), ExecChildEnv);
        int start = text.IndexOf("BOOTGAP-BEGIN\n", StringComparison.Ordinal);
        int end = text.IndexOf("BOOTGAP-END\n", StringComparison.Ordinal);
        Assert.True(start >= 0 && end > start, $"the child printed no plan:\n{text}");
        string[] got = text[(start + "BOOTGAP-BEGIN\n".Length)..end].TrimEnd('\n').Split('\n');
        string[] lines = Golden.Lines("sentrycmd", "sentrycmd.txt");
        int first = Array.FindIndex(lines, l => l.StartsWith("exec ", StringComparison.Ordinal));
        Assert.Equal(lines[first..], got);
    }

    /// <summary>Runs the exec cases in a child: Execute initializes CPUID and process-wide registries.</summary>
    [Fact]
    public void ExecChild()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable(ExecChildEnv) == "1", $"runs in its own process through {nameof(ExecPlansMatchGo)}");
        List<string> o = ReplayExecCases();
        var sb = new StringBuilder("BOOTGAP-BEGIN\n");
        foreach (string l in o)
        {
            sb.Append(l).Append('\n');
        }
        sb.Append("BOOTGAP-END\n");
        Console.Out.Write(sb.ToString());
        Console.Out.Flush();
    }

    [Fact]
    public void ElfInterpreterReadsOnlyHeaders()
    {
        Assert.SkipUnless(Linux, "reads a Linux ELF executable");
        // The test host runs a dynamically linked executable; compare with a
        // parse of the whole file.
        const string exe = "/proc/self/exe";
        byte[] b = File.ReadAllBytes(exe);
        string? want = null;
        ulong phoff = System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(32));
        int phentsize = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(54));
        int phnum = System.Buffers.Binary.BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(56));
        for (int i = 0; i < phnum; i++)
        {
            int off = (int)phoff + i * phentsize;
            if (System.Buffers.Binary.BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(off)) == 3)
            {
                int o = (int)System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(off + 8));
                int n = (int)System.Buffers.Binary.BinaryPrimitives.ReadUInt64LittleEndian(b.AsSpan(off + 32));
                want = Encoding.UTF8.GetString(b, o, n).TrimEnd('\0');
                break;
            }
        }
        Assert.NotNull(want);
        Assert.Equal(want, Chroot.ElfInterpreter(exe));
        Assert.Null(Chroot.ElfInterpreter("/proc/self/status"));
    }

    [Fact]
    public async Task RealChrootInMountNamespace()
    {
        Assert.SkipUnless(Linux && File.Exists("/usr/bin/unshare"), "needs Linux and unshare(1)");
        Assert.SkipWhen(Environment.GetEnvironmentVariable(ChrootChildEnv) == "1", "this is the child process");
        // Mount namespaces need CAP_SYS_ADMIN.
        var caps = new Capabilities();
        caps.Load();
        Assert.SkipUnless(caps.Get(CapType.Effective, 21 /* CAP_SYS_ADMIN */), "needs CAP_SYS_ADMIN");
        string text = await RunChild(nameof(RealChrootChild), ChrootChildEnv, ["/usr/bin/unshare", "-m", "--propagation", "private"]);
        Assert.SkipWhen(text.Contains("unshare failed", StringComparison.Ordinal) || text.Contains("unshare: ", StringComparison.Ordinal), $"no mount namespace:\n{text}");
        Assert.True(text.Contains("CHROOT-OK", StringComparison.Ordinal), $"the chroot child failed:\n{text}");
        Assert.True(text.Contains("REEXEC-OK", StringComparison.Ordinal), $"the re-exec in the chroot failed:\n{text}");
    }

    /// <summary>
    /// In a private mount namespace: sets up the real chroot, checks it, and
    /// starts this test binary again inside it, as boot re-executes.
    /// </summary>
    [Fact]
    public void RealChrootChild()
    {
        Assert.SkipUnless(Environment.GetEnvironmentVariable(ChrootChildEnv) == "1", $"runs in its own process through {nameof(RealChrootInMountNamespace)}");
        if (Environment.GetEnvironmentVariable("GVX_SENTRYCMD_REEXEC") == "1")
        {
            // The re-executed process: the runtime started inside the chroot.
            Console.Out.WriteLine(File.Exists("/etc/localtime") || Directory.Exists("/proc") ? "REEXEC-OK" : "REEXEC-BAD");
            Console.Out.Flush();
            Environment.Exit(0);
        }
        var o = new StringBuilder();
        try
        {
            Config conf = NewConf(["--directfs=false"]);
            Chroot.SetUpChroot(HostBootHost.Instance, new Spec { Process = new Gvx.Specs.Process { Args = ["/init"] } }, conf, null);
            string[] top = [.. Directory.EnumerateFileSystemEntries("/").Select(Path.GetFileName).OfType<string>().Order(StringComparer.Ordinal)];
            o.Append("root: ").AppendJoin(',', top).Append('\n');
            Assert.Contains("etc", top);
            Assert.Contains("proc", top);
            // /proc/self leads to a procfs, and the copied files read back.
            Assert.True(Directory.Exists("/proc/self/fd"));
            Assert.True(File.ReadAllText("/proc/sys/kernel/cap_last_cap").Trim().Length > 0);
            Assert.True(File.ReadAllText("/proc/sys/vm/mmap_min_addr").Trim().Length > 0);
            // The root is read-only.
            int fd = Gvx.Interop.Posix.Open(GoOs.CString("/bootgap_probe"), Gvx.Abi.Linux.O_CREAT | Gvx.Abi.Linux.O_WRONLY | Gvx.Abi.Linux.O_CLOEXEC, 0x1a4);
            Assert.Equal(-(int)Gvx.Errors.Errno.EROFS, fd);
            o.Append("CHROOT-OK\n");

            // Start the runtime again inside the chroot, as the re-exec does.
            string dll = typeof(SentrycmdGoldenTests).Assembly.Location;
            string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h : Environment.ProcessPath!;
            var psi = new ProcessStartInfo(host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            if (Path.GetFileNameWithoutExtension(host) == "dotnet")
            {
                psi.ArgumentList.Add(dll);
            }
            psi.ArgumentList.Add("-method");
            psi.ArgumentList.Add(typeof(SentrycmdGoldenTests).FullName + "." + nameof(RealChrootChild));
            psi.Environment["GVX_SENTRYCMD_REEXEC"] = "1";
            using Process child = Process.Start(psi)!;
            string text = child.StandardOutput.ReadToEnd() + child.StandardError.ReadToEnd();
            child.WaitForExit();
            o.Append(text).Append('\n');
        }
        catch (Exception e)
        {
            o.Append("FAILED: ").Append(e).Append('\n');
        }
        // The test host cannot report results from inside the chroot.
        Console.Out.Write(o.ToString());
        Console.Out.Flush();
        Environment.Exit(0);
    }
}

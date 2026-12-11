// Tests runsc/sandbox/sandbox.go createSandboxProcess against oracle/sandboxprocshadow.
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Cgroup;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Sandbox;
using Gvx.Specs;
using SB = Gvx.Runsc.Sandbox.Sandbox;

namespace Gvx.Tests;

/// <summary>
/// Differential test for runsc/sandbox createSandboxProcess
/// (oracle/sandboxprocshadow). Sandbox.New runs with a start hook that
/// records the command, file layout, and process attributes, then fails.
/// </summary>
public sealed partial class RunscSandboxProcessGoldenTests
{
    [GeneratedRegex("[0-9]{8}-[0-9]{6}\\.[0-9]{6}")]
    private static partial Regex Timestamp();

    [GeneratedRegex("^/dev/pts/[0-9]+$")]
    private static partial Regex Pts();

    private static string B(bool b) => b ? "true" : "false";

    private static string Ids(List<IdMap>? m) =>
        "[" + string.Join(' ', (m ?? []).Select(x => $"{{{x.ContainerID} {x.HostID} {x.Size}}}")) + "]";

    private static string Cred(Credential? c) =>
        c is null ? "<nil>" : $"&{{{c.Uid} {c.Gid} [{string.Join(' ', c.Groups)}] {B(c.NoSetGroups)}}}";

    private sealed record Case(string Name, Action<Config> Conf, string Spec, Action<Args> Args, bool Cgroup);

    [Fact]
    public void CreateSandboxProcessMatchesGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        Assert.SkipUnless(Gvx.Interop.Posix.Geteuid() == 0, "the golden data was recorded as root: the sandbox user and ID maps follow the caller");
        string? oldTmp = Environment.GetEnvironmentVariable("TMPDIR");
        Assert.SkipUnless(oldTmp is null or "/tmp", "TMPDIR is part of the sandbox environment");
        Assert.SkipWhen(Environment.GetEnvironmentVariable("GVISOR_ENFORCE_RELEASE") is not null, "GVISOR_ENFORCE_RELEASE is set");
        string tmp = GoOs.EvalSymlinks(Directory.CreateTempSubdirectory("gvx-sbproc-").FullName);
        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        try
        {
            Environment.SetEnvironmentVariable("TMPDIR", "/tmp");
            // Marking descriptors close-on-exec would break the test host's
            // own child processes; it does not change the recorded command.
            SB.CloExecDone = true;
            string Rel(string s)
            {
                s = s.Replace(tmp, "$T", StringComparison.Ordinal);
                s = Timestamp().Replace(s, "TS");
                return Pts().Replace(s, "/dev/pts/N");
            }

            string bin = Path.Combine(tmp, "bin");
            Directory.CreateDirectory(bin);
            foreach (string n in new[] { "gvisor_sentry", "gvisor-sentry-prewarmer", "gvisor-proc-umounter" })
            {
                string p = Path.Combine(bin, n);
                File.WriteAllText(p, "#!/bin/false\n");
                File.SetUnixFileMode(p, (UnixFileMode)0x1ED);
            }
            Gvx.Runsc.Gvisorbinaries.Gvisorbinaries.ResetDir(bin);
            string cgDir = Path.Combine(tmp, "cg", "sb");
            Directory.CreateDirectory(cgDir);
            File.WriteAllText(Path.Combine(cgDir, "cpuset.cpus.effective"), "0-5\n");
            File.WriteAllText(Path.Combine(cgDir, "cpu.max"), "250000 100000\n");
            File.WriteAllText(Path.Combine(cgDir, "memory.max"), "1073741824\n");
            var cj = new CgroupJSON();
            Assert.Null(cj.UnmarshalJSON(Encoding.UTF8.GetBytes(
                "{\"cgroupv2\":{\"mountpoint\":\"" + Path.Combine(tmp, "cg") + "\",\"path\":\"/sb\",\"controllers\":[\"cpu\",\"cpuset\",\"memory\"],\"own\":null}}")));

            string sockPath = Path.Combine(tmp, "console.sock");
            listener.Bind(new UnixDomainSocketEndPoint(sockPath));
            listener.Listen(8);
            var acceptor = new Thread(() => Drain(listener)) { IsBackground = true };
            acceptor.Start();
            using var passFile = new FileStream(Path.Combine(tmp, "pass"), FileMode.Create, FileAccess.ReadWrite);

            const string Proc = "\"process\":{\"terminal\":true,\"user\":{\"uid\":0,\"gid\":0},\"cwd\":\"/\"}";
            const string NetNS = "\"linux\":{\"namespaces\":[{\"type\":\"network\",\"path\":\"/proc/self/ns/net\"}]}";
            Case[] cases =
            [
                new("none", c => c.Network = NetworkType.None, "{" + Proc + ",\"linux\":{}}", a => a.ConsoleSocket = sockPath, false),
                new(
                    "directfs-host",
                    c =>
                    {
                        c.Network = NetworkType.Host;
                        c.DirectFS = true;
                        c.LogFilename = Path.Combine(tmp, "logs/runsc.log");
                        c.DebugLog = Path.Combine(tmp, "debug") + "/";
                        c.PanicLog = Path.Combine(tmp, "panic.log");
                        c.ProfilingMetricsLog = "-";
                        c.CPUNumFromQuota = true;
                    },
                    "{" + Proc + "," + NetNS + ",\"annotations\":{\"io.kubernetes.cri.sandbox-name\":\"p\",\"io.kubernetes.cri.sandbox-namespace\":\"n\"}}",
                    a =>
                    {
                        a.ConsoleSocket = sockPath;
                        a.Attached = true;
                        a.NoRootContainer = true;
                        a.UserLog = Path.Combine(tmp, "user.log");
                        a.NvidiaDriverVersion = "550.1";
                        a.PassFiles = new() { [7] = passFile };
                        Assert.Null(a.GoferMountConfs.Set("lisafs:self,erofs:none"));
                    },
                    true),
                new(
                    "sandbox-netns",
                    c =>
                    {
                        c.Network = NetworkType.Sandbox;
                        c.Rootless = true;
                    },
                    "{" + Proc + "," + NetNS + "}",
                    a => a.ConsoleSocket = sockPath,
                    false),
            ];
            var golden = Golden.Lines("runschostcontainer", "sandboxproc.txt").Select(l => JsonDocument.Parse(l).RootElement).ToList();
            Assert.Equal(cases.Length + 1, golden.Count);
            for (int i = 0; i < cases.Length; i++)
            {
                Case c = cases[i];
                Assert.Equal(c.Name, RunscHostGoldenTests.Arr(golden[i], "args")[0]);
                var conf = new Config { RootDir = tmp, Platform = "systrap" };
                c.Conf(conf);
                var spec = new Spec();
                Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(c.Spec), spec));
                using FileStream specFile = Gvx.Runsc.Specutils.Specutils.CopySpec(spec);
                var a = new Args { ID = "sb-" + c.Name, Spec = spec, BundleDir = "/bundle", SpecFile = specFile };
                c.Args(a);
                if (c.Cgroup)
                {
                    a.Cgroup = cj.Cgroup;
                }
                string? rec = null;
                SB.TestStartInNS = (cmd, nss) =>
                {
                    rec = Record(cmd, nss, Rel);
                    throw new RunscException("stub start");
                };
                string err;
                try
                {
                    SB.New(conf, a);
                    err = "<nil>";
                }
                catch (RunscException e)
                {
                    err = e.Message;
                }
                finally
                {
                    SB.TestStartInNS = null;
                }
                Assert.Equal(RunscHostGoldenTests.Str(golden[i], "err"), Rel(err));
                Assert.Equal(RunscHostGoldenTests.Str(golden[i], "out"), rec ?? "");
            }

            // A missing prewarmer stops creation before the command exists.
            File.Delete(Path.Combine(bin, "gvisor-sentry-prewarmer"));
            var ex = Assert.Throws<RunscException>(() => SB.New(new Config { RootDir = tmp, Platform = "systrap" }, new Args { ID = "sb-missing", Spec = new Spec() }));
            Assert.Equal(RunscHostGoldenTests.Str(golden[^1], "err"), Rel(ex.Message));
        }
        finally
        {
            Environment.SetEnvironmentVariable("TMPDIR", oldTmp);
            Gvx.Runsc.Gvisorbinaries.Gvisorbinaries.ResetDir();
            listener.Close();
            Directory.Delete(tmp, recursive: true);
        }
    }

    private static void Drain(Socket listener)
    {
        var buf = new byte[256];
        while (true)
        {
            Socket c;
            try
            {
                c = listener.Accept();
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                return;
            }
            using (c)
            {
                try
                {
                    while (c.Receive(buf) > 0)
                    {
                    }
                }
                catch (SocketException)
                {
                }
            }
        }
    }

    private static string Record(ExecCmd cmd, IReadOnlyList<LinuxNamespace> nss, Func<string, string> rel)
    {
        int boot = cmd.Args.IndexOf("boot");
        if (boot < 0)
        {
            boot = cmd.Args.Count;
        }
        var flags = cmd.Args.Skip(1).Take(boot - 1).Select(rel).ToList();
        flags.Sort(StringComparer.Ordinal);
        var args = new List<string> { cmd.Args[0] };
        args.AddRange(cmd.Args.Skip(boot));
        for (int i = 0; i < args.Count; i++)
        {
            if (i > 0 && args[i - 1] is "--total-host-memory" or "--total-memory")
            {
                args[i] = "N";
            }
            args[i] = rel(args[i]);
        }
        var env = new List<string>();
        foreach (string e0 in cmd.Env ?? [])
        {
            string e = e0;
            if (e.StartsWith("RUNSC_START_TIME", StringComparison.Ordinal) || e.StartsWith("GVISOR_START_TIME", StringComparison.Ordinal))
            {
                e = e[..(e.IndexOf('=', StringComparison.Ordinal) + 1)] + "T";
            }
            env.Add(rel(e));
        }
        SysProcAttr s = cmd.SysProcAttr!;
        string sys = $"setsid={B(s.Setsid)} setctty={B(s.Setctty)} ctty={s.Ctty} pdeathsig={s.Pdeathsig} cgroupfd={B(s.UseCgroupFD)} " +
            $"cloneflags=0x{s.Cloneflags.ToString("x", CultureInfo.InvariantCulture)} cred={Cred(s.Credential)} uidmap={Ids(s.UidMappings)} " +
            $"gidmap={Ids(s.GidMappings)} setgroups={B(s.GidMappingsEnableSetgroups)} ambient=[{string.Join(' ', s.AmbientCaps)}]";
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms, new JsonWriterOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
        {
            void Strs(string name, IEnumerable<string>? v)
            {
                w.WritePropertyName(name);
                if (v is null)
                {
                    w.WriteNullValue();
                    return;
                }
                w.WriteStartArray();
                foreach (string x in v)
                {
                    w.WriteStringValue(x);
                }
                w.WriteEndArray();
            }
            w.WriteStartObject();
            w.WriteString("path", rel(cmd.Path));
            Strs("flags", flags.Count == 0 ? null : flags);
            Strs("args", args);
            Strs("env", env.Count == 0 ? null : env);
            Strs("files", cmd.ExtraFiles.Count == 0 ? null : cmd.ExtraFiles.Select(f => rel(f.Name)));
            w.WriteString("sys", sys);
            Strs("nss", nss.Count == 0 ? null : nss.Select(n => n.Type + ":" + n.Path));
            w.WriteString("stdio", $"{B(cmd.Stdin != null)} {B(cmd.Stdout != null)} {B(cmd.Stderr != null)}");
            w.WriteEndObject();
        }
        // Go's encoding/json escapes HTML characters in lower-case hex.
        return Encoding.UTF8.GetString(ms.ToArray())
            .Replace("&", "\\u0026", StringComparison.Ordinal)
            .Replace("<", "\\u003c", StringComparison.Ordinal)
            .Replace(">", "\\u003e", StringComparison.Ordinal);
    }
}

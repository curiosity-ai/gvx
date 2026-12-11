// Tests runsc/container New, Start, and the other lifecycle calls
// (ContainerCreate.cs, ContainerSetup.cs) against oracle/containerlifeshadow.
// Both sides record the gofer command, the sandbox arguments, and the urpc
// requests to the sandbox, with the gofer replaced by a sleeping stand-in.

using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Interop;
using Gvx.Runsc;
using Gvx.Runsc.Boot.Sentryapi;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Specutils;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Specs;
using ContainerArgs = Gvx.Runsc.Container.Args;
using LinuxAbi = Gvx.Abi.Linux;
using RunscContainer = Gvx.Runsc.Container.Container;
using SandboxArgs = Gvx.Runsc.Sandbox.Args;
using SB = Gvx.Runsc.Sandbox.Sandbox;
using SU = Gvx.Runsc.Specutils.Specutils;

namespace Gvx.Tests;

/// <summary>Differential tests of the runsc/container lifecycle (oracle/containerlifeshadow).</summary>
[Collection("RunscSandboxRpc")]
public sealed partial class RunscContainerLifeGoldenTests
{
    [GeneratedRegex("\"(createdAt|goferPid|goferPidIdentity)\":(\"[^\"]*\"|[0-9]+)")]
    private static partial Regex StateVolatile();

    private static string s_tmp = "";

    private static string Rel(string s) => s.Replace(s_tmp, "$T", StringComparison.Ordinal);

    private static string B(bool b) => b ? "true" : "false";

    private static string Q(string s)
    {
        var sb = new StringBuilder();
        GoText.AppendJsonString(sb, s);
        return sb.ToString();
    }

    private static string Strs(IEnumerable<string>? l) => RunscHostGoldenTests.JsonStrings(l);

    private static string Describe(FileStream? f) => f is null ? "<nil>" : RunscSandboxRpcGoldenTests.Describe(GoFile.FdOf(f), s_tmp);

    private static string? DescribeAll(IEnumerable<FileStream?> fs)
    {
        var l = fs.Select(Describe).ToList();
        return l.Count == 0 ? null : Strs(l);
    }

    private static readonly List<string> s_gofer = [];
    private static readonly List<string> s_sandbox = [];
    private static readonly List<ExecCmd> s_children = [];
    private static bool s_failNew;
    private static string s_sock = "";

    private static int FlagFD(List<string> args, string flag)
    {
        foreach (string a in args)
        {
            if (a.StartsWith("--" + flag + "=", StringComparison.Ordinal))
            {
                return int.Parse(a[(flag.Length + 3)..], CultureInfo.InvariantCulture);
            }
        }
        return -1;
    }

    private static string Ids(IReadOnlyList<IdMap>? m) =>
        "[" + string.Join(' ', (m ?? []).Select(x => $"{{{x.ContainerID} {x.HostID} {x.Size}}}")) + "]";

    // oracle: ctrStartGofer.
    private static long StartGofer(ExecCmd cmd, IReadOnlyList<LinuxNamespace> nss)
    {
        int goferIdx = cmd.Args.IndexOf("gofer");
        if (goferIdx < 0)
        {
            goferIdx = cmd.Args.Count;
        }
        List<string> flags = [.. cmd.Args.Skip(1).Take(goferIdx - 1).Select(Rel)];
        flags.Sort(StringComparer.Ordinal);
        List<string> args = [.. cmd.Args.Skip(goferIdx).Select(Rel)];
        var env = new List<string>();
        foreach (string e in cmd.Env ?? [])
        {
            if (e.StartsWith("GOMAXPROCS=", StringComparison.Ordinal))
            {
                env.Add("GOMAXPROCS=N");
            }
            else if (e.StartsWith("GODEBUG=", StringComparison.Ordinal))
            {
                env.Add(e);
            }
        }
        SysProcAttr s = cmd.SysProcAttr!;
        string cred = s.Credential is null ? "<nil>" : $"&{{{s.Credential.Uid} {s.Credential.Gid} [{string.Join(' ', s.Credential.Groups)}] {B(s.Credential.NoSetGroups)}}}";
        string sys = $"setsid={B(s.Setsid)} pdeathsig={s.Pdeathsig} cgroupfd={B(s.UseCgroupFD)} cred={cred} uidmap={Ids(s.UidMappings)} gidmap={Ids(s.GidMappings)} setgroups={B(s.GidMappingsEnableSetgroups)}";
        List<string> nsStrs = [.. nss.Select(n => n.Type + ":" + n.Path)];
        // json.Marshal of a map sorts the keys.
        string rec = "{\"args\":" + Strs(args) + ",\"argv0\":" + Q(cmd.Args[0]) + ",\"env\":" + Strs(env.Count == 0 ? null : env) +
            ",\"files\":" + (DescribeAll(cmd.ExtraFiles) ?? "null") + ",\"flags\":" + Strs(flags.Count == 0 ? null : flags) +
            ",\"nss\":" + Strs(nsStrs.Count == 0 ? null : nsStrs) + ",\"path\":" + Q(cmd.Path) + ",\"sys\":" + Q(sys) + "}";
        s_gofer.Add(rec);

        // The gofer sends the resolved mounts: the spec's, unchanged.
        FileStream specFile = cmd.ExtraFiles[FlagFD(cmd.Args, "spec-fd") - 3];
        byte[] data = new byte[1 << 20];
        int n = RandomAccess.Read(specFile.SafeFileHandle, data, 0);
        var spec = new Spec();
        Assert.Null(SpecJson.Unmarshal(data.AsSpan(0, n), spec));
        var resolved = new StringBuilder("[");
        for (int i = 0; i < (spec.Mounts?.Count ?? 0); i++)
        {
            resolved.Append(i == 0 ? "" : ",").Append("{\"spec\":").Append(Encoding.UTF8.GetString(SpecJson.Marshal(spec.Mounts![i]))).Append('}');
        }
        resolved.Append(']');
        FileStream mounts = cmd.ExtraFiles[FlagFD(cmd.Args, "mounts-fd") - 3];
        Assert.True(Posix.Write(GoFile.FdOf(mounts), Encoding.UTF8.GetBytes(resolved.ToString())) > 0);
        FileStream sync = cmd.ExtraFiles[FlagFD(cmd.Args, "sync-chroot-fd") - 3];
        var sleep = ExecCmd.Command("sleep", "600");
        sleep.ExtraFiles.Add(sync);
        sleep.SysProcAttr = new SysProcAttr { Setsid = true };
        sleep.Start();
        s_children.Add(sleep);
        return sleep.Pid;
    }

    // oracle: ctrSandboxNew.
    private static SB SandboxNew(Config conf, SandboxArgs a)
    {
        string specData = "";
        if (a.SpecFile is not null)
        {
            byte[] data = new byte[1 << 20];
            int n = RandomAccess.Read(a.SpecFile.SafeFileHandle, data, 0);
            specData = Encoding.UTF8.GetString(data, 0, n);
        }
        string hints = "null";
        if (a.MountHints is not null)
        {
            var buf = new Gvx.Urpc.GoJsonBuffer();
            Gvx.Urpc.Urpc.WriteValue(buf, a.MountHints, SentryapiJson.Default.PodMountHints);
            hints = Encoding.UTF8.GetString(buf.WrittenSpan);
        }
        string limits = a.CPULimits is null ? "null" : Encoding.UTF8.GetString(SpecJson.Marshal(a.CPULimits));
        string fsRestore = a.FSRestoreImagePaths.Count == 0 ? "null" : Strs(a.FSRestoreImagePaths);
        string rec = "{\"attached\":" + B(a.Attached) + ",\"bundle\":" + Q(a.BundleDir) + ",\"cgroup\":" + B(a.Cgroup is not null) +
            ",\"confs\":" + Q(a.GoferMountConfs.String()) + ",\"console\":" + Q(a.ConsoleSocket) + ",\"cpuLimits\":" + Q(limits) +
            ",\"devio\":" + Q(Describe(a.DevIOFile)) + ",\"exec\":" + Q(Describe(a.ExecFile)) +
            ",\"filestores\":" + (DescribeAll(a.GoferFilestoreFiles) ?? "null") + ",\"fsRestore\":" + fsRestore +
            ",\"fsRestoreDirect\":" + B(a.FSRestoreDirect) + ",\"hints\":" + Q(hints) + ",\"id\":" + Q(a.ID) +
            ",\"io\":" + (DescribeAll(a.IOFiles) ?? "null") + ",\"mounts\":" + Q(Describe(a.MountsFile)) +
            ",\"noRoot\":" + B(a.NoRootContainer) + ",\"nvidia\":" + Q(a.NvidiaDriverVersion) + ",\"passFiles\":" + a.PassFiles.Count +
            ",\"spec\":" + Q(Rel(specData)) + ",\"userLog\":" + Q(Rel(a.UserLog)) + "}";
        s_sandbox.Add(rec);
        if (s_failNew)
        {
            throw new RunscException("stub sandbox");
        }
        return new SB { ID = a.ID, ControlSocketPath = s_sock, UID = Posix.Getuid(), GID = Posix.Getgid(), MountHints = a.MountHints, NoRootContainer = a.NoRootContainer };
    }

    private static Spec MustSpec(string js)
    {
        var spec = new Spec();
        Assert.Null(SpecJson.Unmarshal(Encoding.UTF8.GetBytes(js.Replace("$T", s_tmp, StringComparison.Ordinal)), spec));
        return spec;
    }

    private static Config Conf() => new()
    {
        RootDir = Path.Combine(s_tmp, "root"),
        Platform = "systrap",
        HostSettings = HostSettingsPolicy.Ignore,
        Network = NetworkType.None,
        IgnoreCgroups = true,
        GoferNetworkNamespace = GoferNetworkNamespace.Host,
    };

    private static string List(string dir)
    {
        var o = new List<string>();
        void Walk(string d, string rel)
        {
            foreach (string full in Directory.EnumerateFileSystemEntries(d).Order(StringComparer.Ordinal))
            {
                string name = Path.GetFileName(full);
                string r = rel.Length == 0 ? name : rel + "/" + name;
                if (Directory.Exists(full) && !File.GetAttributes(full).HasFlag(FileAttributes.ReparsePoint))
                {
                    o.Add(r + "/");
                    Walk(full, r);
                }
                else
                {
                    o.Add(r);
                }
            }
        }
        if (Directory.Exists(dir))
        {
            Walk(dir, "");
        }
        return string.Join(' ', o);
    }

    private static string State(RunscContainer? c) =>
        c is null ? "" : StateVolatile().Replace(Rel(Encoding.UTF8.GetString(c.MarshalJSON())), "\"$1\":\"X\"");

    private static string? Defaults(string method) => method switch
    {
        Sentryapi.ContMgrExecuteAsync => "{\"success\":true,\"err\":\"\",\"result\":7}",
        Sentryapi.ContMgrStartSubcontainer => "{\"success\":true,\"err\":\"\",\"result\":{\"KernelStarted\":false}}",
        _ => null,
    };

    [Fact]
    public void LifecycleMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture == System.Runtime.InteropServices.Architecture.X64, "linux/amd64 open flags");
        Assert.SkipUnless(Posix.Geteuid() == 0, "the golden data was recorded as root");
        s_tmp = GoOs.EvalSymlinks(Directory.CreateTempSubdirectory("gvx-ctrlife-").FullName);
        string? oldUser = Environment.GetEnvironmentVariable("USER");
        Environment.SetEnvironmentVariable("USER", "tester");
        RunscContainer.TestStartGofer = StartGofer;
        RunscContainer.TestSandboxNew = SandboxNew;
        SB.CloExecDone = true;
        try
        {
            foreach (string d in (string[])["rootfs", "data", "rootfs2", "rootfs3"])
            {
                Directory.CreateDirectory(Path.Combine(s_tmp, d));
            }
            File.WriteAllText(Path.Combine(s_tmp, "img.erofs"), "erofs");
            s_sock = Path.Combine(s_tmp, "ctl.sock");
            const string rootSpec = "{\"ociVersion\":\"1.0.0\",\"process\":{\"user\":{\"uid\":0,\"gid\":0},\"args\":[\"sh\"],\"cwd\":\"/\"},\"root\":{\"path\":\"$T/rootfs\"},\"mounts\":[{\"destination\":\"/data\",\"type\":\"bind\",\"source\":\"$T/data\",\"options\":[\"rbind\",\"ro\"]},{\"destination\":\"/tmp\",\"type\":\"tmpfs\",\"source\":\"tmpfs\"},{\"destination\":\"/img\",\"type\":\"erofs\",\"source\":\"$T/img.erofs\"}],\"annotations\":{\"io.kubernetes.cri.container-type\":\"sandbox\"},\"linux\":{}}";
            const string subSpec = "{\"ociVersion\":\"1.0.0\",\"process\":{\"terminal\":true,\"user\":{\"uid\":0,\"gid\":0},\"args\":[\"sleep\",\"1\"],\"cwd\":\"/\"},\"root\":{\"path\":\"$T/rootfs2\"},\"mounts\":[{\"destination\":\"/data\",\"type\":\"bind\",\"source\":\"$T/data\"}],\"annotations\":{\"io.kubernetes.cri.container-type\":\"container\",\"io.kubernetes.cri.sandbox-id\":\"sb1\"},\"linux\":{}}";
            RunscContainer root = null!;
            RunscContainer sub = null!;
            (string Name, Func<string> Run)[] steps =
            [
                ("root.New", () =>
                {
                    root = RunscContainer.New(Conf(), new ContainerArgs { ID = "sb1", Spec = MustSpec(rootSpec), BundleDir = "/bundle", UserLog = Path.Combine(s_tmp, "user.log"), PIDFile = Path.Combine(s_tmp, "pid") });
                    return State(root) + " pid=" + File.ReadAllText(Path.Combine(s_tmp, "pid"));
                }),
                ("root.New.exists", () => { RunscContainer.New(Conf(), new ContainerArgs { ID = "sb1", Spec = MustSpec(rootSpec) }); return ""; }),
                ("root.Start", () =>
                {
                    root.Start(Conf());
                    return State(root);
                }),
                ("root.Start.again", () => { root.Start(Conf()); return ""; }),
                ("sub.New", () =>
                {
                    sub = RunscContainer.New(Conf(), new ContainerArgs { ID = "c2", Spec = MustSpec(subSpec), BundleDir = "/bundle2" });
                    return State(sub);
                }),
                ("sub.Start", () =>
                {
                    Config conf = Conf();
                    conf.TestOnlyAllowRunAsCurrentUserWithoutChroot = true;
                    sub.Start(conf);
                    return State(sub);
                }),
                ("sub.Execute", () => sub.Execute(Conf(), new ExecArgs { Argv = ["ls"] }).ToString(CultureInfo.InvariantCulture)),
                ("sub.PortForward", () => { sub.PortForward(new PortForwardOpts { Port = 80 }); return ""; }),
                ("sub.Update", () => { sub.Update(Conf(), new LinuxResources()); return ""; }),
                ("root.Update", () => { root.Update(Conf(), new LinuxResources()); return ""; }),
                ("sub.Checkpoint", () => { sub.Checkpoint(Conf(), Path.Combine(s_tmp, "nock"), new Gvx.Runsc.Sandbox.CheckpointOpts()); return ""; }),
                ("sub.TarRootfsUpperLayer", () => { sub.TarRootfsUpperLayer(GoFile.Stdio(1)); return ""; }),
                ("sub.Destroy", () =>
                {
                    sub.Destroy();
                    return List(Path.Combine(s_tmp, "root"));
                }),
                ("root.Destroy", () =>
                {
                    root.Destroy();
                    return List(Path.Combine(s_tmp, "root"));
                }),
                ("self.New", () =>
                {
                    Config conf = Conf();
                    Assert.Null(Overlay2Set(conf, "all:self"));
                    s_failNew = true;
                    try
                    {
                        RunscContainer.New(conf, new ContainerArgs { ID = "sb3", Spec = MustSpec("{\"process\":{\"args\":[\"sh\"],\"cwd\":\"/\"},\"root\":{\"path\":\"$T/rootfs3\"},\"mounts\":[{\"destination\":\"/data\",\"type\":\"bind\",\"source\":\"$T/data\"}],\"linux\":{}}"), Attached = true });
                    }
                    catch (RunscException e)
                    {
                        throw new WithOut(List(Path.Combine(s_tmp, "rootfs3")) + "|" + List(Path.Combine(s_tmp, "data")) + "|" + List(Path.Combine(s_tmp, "root")), e.Message);
                    }
                    finally
                    {
                        s_failNew = false;
                    }
                    return "";
                }),
                ("erofs.New", () =>
                {
                    s_failNew = true;
                    try
                    {
                        RunscContainer.New(Conf(), new ContainerArgs { ID = "sb4", Spec = MustSpec("{\"process\":{\"args\":[\"sh\"],\"cwd\":\"/\"},\"root\":{\"path\":\"$T/rootfs3\"},\"annotations\":{\"dev.gvisor.spec.rootfs.source\":\"$T/img.erofs\",\"dev.gvisor.spec.rootfs.type\":\"erofs\",\"dev.gvisor.spec.rootfs.overlay\":\"memory\"},\"linux\":{}}") });
                    }
                    finally
                    {
                        s_failNew = false;
                    }
                    return "";
                }),
                ("noroot.New", () =>
                {
                    RunscContainer c = RunscContainer.New(Conf(), new ContainerArgs { ID = "sb6", Spec = MustSpec("{\"linux\":{}}"), NoRootContainer = true });
                    c.Destroy();
                    return List(Path.Combine(s_tmp, "root"));
                }),
                ("bad.ID", () => { RunscContainer.New(Conf(), new ContainerArgs { ID = "a/b", Spec = MustSpec("{}") }); return ""; }),
                ("bad.PassFiles", () => { RunscContainer.New(Conf(), new ContainerArgs { ID = "c9", Spec = MustSpec(subSpec), PassFiles = new() { [3] = GoFile.Stdio(0) } }); return ""; }),
                ("bad.NoRootConsole", () => { RunscContainer.New(Conf(), new ContainerArgs { ID = "c9", Spec = MustSpec("{}"), NoRootContainer = true, ConsoleSocket = "/x" }); return ""; }),
                ("bad.SubFSRestore", () => { RunscContainer.New(Conf(), new ContainerArgs { ID = "c9", Spec = MustSpec(subSpec), FSRestoreImagePaths = ["/x"] }); return ""; }),
                ("bad.SubNoSandbox", () => { RunscContainer.New(Conf(), new ContainerArgs { ID = "c9", Spec = MustSpec(subSpec) }); return ""; }),
            ];
            List<JsonElement> golden = [.. Golden.Lines("runschostcontainer", "containerlife.txt").Select(l => JsonDocument.Parse(l).RootElement)];
            Assert.Equal(golden.Count, steps.Length);
            for (int i = 0; i < steps.Length; i++)
            {
                (string name, Func<string> run) = steps[i];
                JsonElement g = golden[i];
                Assert.Equal(RunscHostGoldenTests.Str(g, "step"), name);
                s_gofer.Clear();
                s_sandbox.Clear();
                var srv = new RunscSandboxRpcGoldenTests.RecordingServer(s_sock, s_tmp, default, Defaults);
                string output;
                string err;
                try
                {
                    output = run();
                    err = "<nil>";
                }
                catch (WithOut w)
                {
                    output = w.Output;
                    err = w.Message;
                }
                catch (Exception e) when (e is RunscException or IOException or InvalidOperationException)
                {
                    output = "";
                    err = e.Message;
                }
                List<string> conns = srv.Done();
                Assert.Equal([name, .. Strings(g, "gofer")], [name, .. s_gofer]);
                Assert.Equal([name, .. Strings(g, "sandbox")], [name, .. s_sandbox]);
                Assert.Equal([name, .. Strings(g, "conns")], [name, .. conns.Select(Rel)]);
                Assert.Equal(name + ": " + RunscHostGoldenTests.Str(g, "out"), name + ": " + Rel(output));
                Assert.Equal(name + ": " + RunscHostGoldenTests.Str(g, "err"), name + ": " + Rel(err));
            }
        }
        finally
        {
            RunscContainer.TestStartGofer = null;
            RunscContainer.TestSandboxNew = null;
            Environment.SetEnvironmentVariable("USER", oldUser);
            foreach (ExecCmd c in s_children)
            {
                Posix.Kill(c.Pid, 9);
                Posix.Wait4(c.Pid, out _, 0);
            }
            s_children.Clear();
            Directory.Delete(s_tmp, recursive: true);
        }
    }

    private static string? Overlay2Set(Config conf, string v) => ConfigText.Set(v, ref conf.Overlay2);

    private static string[] Strings(JsonElement g, string name) =>
        g.TryGetProperty(name, out JsonElement e) && e.ValueKind == JsonValueKind.Array ? [.. e.EnumerateArray().Select(x => x.GetString()!)] : [];

    private sealed class WithOut(string output, string err) : Exception(err)
    {
        public string Output { get; } = output;
    }
}

// Replays tests/golden/sandboxexec (oracle/golden_sandboxexec.go): the
// sandboxexec/sandbox specs, the runsc command lines and results of its
// flows against the same fake runsc script, and FilesystemStorage.

using System.Text;
using System.Text.RegularExpressions;
using Gvx.Runsc;
using Gvx.Sandboxexec.Sandbox;
using Gvx.Specs;
using SandboxMount = Gvx.Sandboxexec.Sandbox.Mount;
using SandboxPkg = Gvx.Sandboxexec.Sandbox.Sandbox;

namespace Gvx.Tests;

[Collection(RunscCmdCollection.Name)]
public sealed partial class SandboxexecGoldenTests
{
    [GeneratedRegex("[0-9a-f]{32}")]
    private static partial Regex HexID();

    [GeneratedRegex(@"rootfs-[0-9]+\.tar")]
    private static partial Regex TarName();

    [GeneratedRegex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")]
    private static partial Regex TimeRe();

    private static string Q(string s) => GoText.Quote(s);

    [Fact]
    public void MatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the golden runs on Linux");
        string[] want = Golden.Lines("sandboxexec", "sandbox.txt");
        Assert.SkipUnless(want[0] == $"euid {Gvx.Interop.Posix.Geteuid()}", "the golden was made with another effective uid");
        string rt = Directory.CreateTempSubdirectory("sbxexec_").FullName;
        var saved = new Dictionary<string, string?>();
        void SetEnv(string k, string? v)
        {
            if (!saved.ContainsKey(k))
            {
                saved[k] = Environment.GetEnvironmentVariable(k);
            }
            Environment.SetEnvironmentVariable(k, v);
        }
        var w = new List<string> { want[0] };
        try
        {
            string Norm(string s)
            {
                s = s.Replace(rt, "$RT", StringComparison.Ordinal);
                s = HexID().Replace(s, "ID");
                s = TarName().Replace(s, "rootfs-N.tar");
                return TimeRe().Replace(s, "TIME");
            }
            static string Err(Exception? e) => e is null ? "<nil>" : e.Message;

            uint mode = 0x1E8; // 0750
            (string Name, Option[] Opts)[] specCases =
            [
                ("defaults", [SandboxPkg.WithoutHostBinaryMounts()]),
                ("full", [
                    SandboxPkg.WithoutHostBinaryMounts(), SandboxPkg.WithNetwork(NetworkMode.Sandbox), SandboxPkg.WithHostname("h"),
                    SandboxPkg.WithEnv("A=1", "B=2=3"), SandboxPkg.WithWorkingDir("work/../dir//x"), SandboxPkg.WithRootfs("/srv//root/", true),
                    SandboxPkg.WithUser(5, 6), SandboxPkg.WithCapabilities(new LinuxCapabilities { Bounding = ["CAP_KILL"] }),
                    SandboxPkg.WithMount(
                        new SandboxMount { Source = "/a//b/", Destination = "/x/../y", Type = MountType.Bind, ReadOnly = true, Recursive = true, Private = true, NoSuid = true, NoDev = true },
                        new SandboxMount { Destination = "/t", Type = MountType.Tmpfs, Mode = mode },
                        new SandboxMount { Destination = "/p", Type = MountType.Proc },
                        new SandboxMount { Destination = "/s", Type = MountType.Sysfs },
                        new SandboxMount { Destination = "/d", Type = MountType.Devtmpfs },
                        new SandboxMount { Destination = "/d/pts", Type = MountType.Devpts },
                        new SandboxMount { Destination = "/c", Type = MountType.Cgroup }),
                ]),
                ("skips", [SandboxPkg.WithoutHostBinaryMounts(), SandboxPkg.WithoutLinuxSystemMounts(), SandboxPkg.WithoutBaseEnv(), SandboxPkg.WithEnv("X=y")]),
                ("skip-env-empty", [SandboxPkg.WithoutHostBinaryMounts(), SandboxPkg.WithoutBaseEnv()]),
                ("namespaces", [SandboxPkg.WithoutHostBinaryMounts(), SandboxPkg.WithNamespaces(new LinuxNamespace { Type = "user" }, new LinuxNamespace { Type = "network", Path = "/n" })]),
                ("no-namespaces", [SandboxPkg.WithoutHostBinaryMounts(), SandboxPkg.WithNamespaces()]),
                ("idmaps", [SandboxPkg.WithoutHostBinaryMounts(), SandboxPkg.WithIDMappings([new LinuxIDMapping { ContainerID = 0, HostID = 1000, Size = 1 }], null)]),
                ("bad-network", [SandboxPkg.WithNetwork("bridge")]),
                ("bad-env", [SandboxPkg.WithEnv("A=1", "B")]),
                ("empty-cwd", [SandboxPkg.WithWorkingDir("")]),
                ("empty-rootfs", [SandboxPkg.WithRootfs("", false)]),
                ("bad-mount", [SandboxPkg.WithoutHostBinaryMounts(), SandboxPkg.WithMount(new SandboxMount { Destination = "/z", Type = (MountType)42 })]),
            ];
            foreach ((string name, Option[] opts) in specCases)
            {
                w.Add("spec " + name);
                try
                {
                    Spec spec = SandboxPkg.DebugSpec(opts);
                    string json = Encoding.UTF8.GetString(SpecJson.MarshalIndent(spec, "", "  "));
                    w.AddRange(json.Split('\n').Select(l => " " + l));
                }
                catch (SandboxException e)
                {
                    w.Add("err " + e.Message);
                }
            }

            string fake = Path.Combine(rt, "fakerunsc.sh");
            File.WriteAllBytes(fake, Golden.Bytes("sandboxexec", "fakerunsc.sh"));
            if (OperatingSystem.IsLinux())
            {
                File.SetUnixFileMode(fake, (UnixFileMode)0x1ED);
            }
            string logPath = Path.Combine(rt, "runsc.log");
            string tmpDir = Path.Combine(rt, "tmp");
            Directory.CreateDirectory(tmpDir);
            SetEnv("TMPDIR", tmpDir);
            SetEnv("FAKE_RUNSC_LOG", logPath);
            SetEnv(SandboxPkg.RunscPathEnvVar, fake);
            CancellationToken ctx = CancellationToken.None;
            void Flush()
            {
                if (!File.Exists(logPath))
                {
                    return;
                }
                string b = File.ReadAllText(logPath);
                File.Delete(logPath);
                foreach (string l in b.TrimEnd('\n').Split('\n'))
                {
                    if (l.Length != 0)
                    {
                        w.Add(Norm(l));
                    }
                }
            }
            void Res(string s) => w.Add("res " + Norm(s));
            void FileLines(string name, string p)
            {
                w.Add("file " + name);
                foreach (string l in File.ReadAllText(p).TrimEnd('\n').Split('\n'))
                {
                    w.Add(" " + Norm(l));
                }
            }
            static string Exists(string p) => File.Exists(p) || Directory.Exists(p) ? "present" : "missing";
            void ExecRes(Func<ExecResult> f)
            {
                try
                {
                    ExecResult r = f();
                    Res($"exec {r.ExitCode} {Q(r.Stdout)} {Q(r.Stderr)}");
                }
                catch (RunscException e)
                {
                    Res("exec err " + e.Message);
                }
            }

            w.Add("flow basic");
            SandboxPkg sb = SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb1"), SandboxPkg.WithoutHostBinaryMounts(), SandboxPkg.WithEnv("K=v"));
            Res("bundle " + sb.Bundle());
            Flush();
            FileLines("config.json", Path.Combine(sb.Bundle(), "config.json"));
            Res($"rootfs {Exists(Path.Combine(sb.Bundle(), "rootfs"))} state {Exists(Path.Combine(rt, "state"))}");
            ExecRes(() => sb.Exec(ctx, ["echo", "hello", "world"]));
            ExecRes(() => sb.Exec(ctx, ["err", "oops"]));
            ExecRes(() => sb.Exec(ctx, ["exit", "7"]));
            ExecRes(() => sb.Exec(ctx, ["kill"]));
            ExecRes(() => sb.Exec(ctx, ["cat"], SandboxPkg.WithExecStdio(new MemoryStream(Encoding.UTF8.GetBytes("from stdin\n")), null, null)));
            var outStream = new MemoryStream();
            ExecRes(() => sb.Exec(ctx, ["echo", "redirected"], SandboxPkg.WithExecStdio(null, outStream, null)));
            Res($"redirected {Q(Encoding.UTF8.GetString(outStream.ToArray()))}");
            ExecRes(() => sb.Exec(ctx, ["true"], SandboxPkg.WithExecUser(3, 4), SandboxPkg.WithExecPath("/bin/true"), SandboxPkg.WithExecNewPIDNamespace()));
            ExecRes(() => sb.Exec(ctx, ["echo", "relayed"], SandboxPkg.WithExecSignalRelay()));
            Flush();
            Res("close " + (sb.Close(ctx) ?? "<nil>"));
            Flush();
            Res($"bundle {Exists(sb.Bundle())} state {Exists(Path.Combine(rt, "state"))} rt {Exists(rt)}");

            w.Add("flow statedir");
            string stateDir = Path.Combine(rt, "st");
            sb = SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb2"), SandboxPkg.WithoutHostBinaryMounts(),
                SandboxPkg.WithStateDir(stateDir), SandboxPkg.WithNetwork(NetworkMode.Host), SandboxPkg.WithDebug(Path.Combine(rt, "dbg.log")));
            Flush();
            SetEnv("FAKE_DELETE_FAIL", "1");
            string? cerr = sb.Close(ctx);
            Environment.SetEnvironmentVariable("FAKE_DELETE_FAIL", null);
            Res("close " + (cerr ?? "<nil>"));
            Flush();
            Res("state " + Exists(stateDir));

            w.Add("flow run-fails");
            SetEnv("FAKE_RUN_FAIL", "boom");
            Exception? err = Record.Exception(() => SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb3"), SandboxPkg.WithoutHostBinaryMounts()));
            Environment.SetEnvironmentVariable("FAKE_RUN_FAIL", null);
            Res("new " + Err(err));
            Flush();
            Res($"bundle {Exists(Path.Combine(rt, "sb3"))} state {Exists(Path.Combine(rt, "state"))}");

            w.Add("flow no-runsc");
            Environment.SetEnvironmentVariable(SandboxPkg.RunscPathEnvVar, null);
            SetEnv("PATH", Path.Combine(rt, "nobin"));
            err = Record.Exception(() => SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb4"), SandboxPkg.WithoutHostBinaryMounts()));
            Environment.SetEnvironmentVariable("PATH", saved["PATH"]);
            Environment.SetEnvironmentVariable(SandboxPkg.RunscPathEnvVar, fake);
            Res("new " + Err(err));
            Flush();

            w.Add("flow bad-option");
            err = Record.Exception(() => SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithEnv("NOEQUALS")));
            Res("new " + Err(err));
            Flush();

            w.Add("flow snapshot");
            string store = Path.Combine(rt, "store");
            Directory.CreateDirectory(store);
            FilesystemStorage fs = FilesystemStorage.New(store);
            sb = SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb5"), SandboxPkg.WithoutHostBinaryMounts());
            Flush();
            Snapshot snap = sb.TakeSnapshot(ctx, SnapshotType.RootfsTarSnapshot, fs);
            Res("snapshot " + snap.ID);
            Flush();
            FileLines("metadata.json", Path.Combine(store, snap.ID, "metadata.json"));
            FileLines("rootfs.tar", Path.Combine(store, snap.ID, "rootfs.tar"));
            sb.Close(ctx);
            Flush();
            sb = SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb6"), SandboxPkg.WithoutHostBinaryMounts(), SandboxPkg.WithSnapshot(snap));
            Flush();
            FileLines("config.json", Path.Combine(sb.Bundle(), "config.json"));
            Res("tmp entries " + Directory.GetFileSystemEntries(tmpDir).Length);
            sb.Close(ctx);
            Flush();

            foreach ((SnapshotType kind, string kname) in (ReadOnlySpan<(SnapshotType, string)>)[(SnapshotType.CheckpointRestore, "CheckpointRestore"), (SnapshotType.FilesystemSnapshot, "FilesystemSnapshot")])
            {
                w.Add("flow restore-" + kname);
                string id = "snap-" + kname;
                using (Stream mw = fs.PutWriter(ctx, id, Storage.MetadataAsset))
                {
                    mw.Write(Encoding.UTF8.GetBytes("{\"type\":\"" + kname + "\",\"created_at\":\"x\"}"));
                }
                _ = kind;
                sb = SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb7"), SandboxPkg.WithoutHostBinaryMounts(),
                    SandboxPkg.WithSnapshot(new Snapshot(id, fs)));
                Flush();
                sb.Close(ctx);
                Flush();
            }

            w.Add("flow restore-errors");
            err = Record.Exception(() => SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb8"), SandboxPkg.WithoutHostBinaryMounts(),
                SandboxPkg.WithSnapshot(new Snapshot("nosuch", null))));
            Res("new " + Err(err));
            err = Record.Exception(() => SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb8"), SandboxPkg.WithoutHostBinaryMounts(),
                SandboxPkg.WithSnapshot(new Snapshot("nosuch", fs))));
            Res("new " + Err(err));
            using (Stream mw = fs.PutWriter(ctx, "snap-bad", Storage.MetadataAsset))
            {
                mw.Write("{\"type\":"u8);
            }
            err = Record.Exception(() => SandboxPkg.New(ctx, SandboxPkg.WithRuntimeDir(rt), SandboxPkg.WithID("sb8"), SandboxPkg.WithoutHostBinaryMounts(),
                SandboxPkg.WithSnapshot(new Snapshot("snap-bad", fs))));
            Res("new " + Err(err));
            Flush();

            w.Add("flow storage");
            Res("new-missing " + Err(Record.Exception(() => FilesystemStorage.New(Path.Combine(rt, "missing")))));
            File.WriteAllBytes(Path.Combine(rt, "afile"), []);
            Res("new-file " + Err(Record.Exception(() => FilesystemStorage.New(Path.Combine(rt, "afile")))));
            foreach ((string a, string b) in (ReadOnlySpan<(string, string)>)[("..", "a"), ("ok", "."), ("/", "a"), ("x/../y", "a/b")])
            {
                try
                {
                    fs.PutWriter(ctx, a, b).Dispose();
                    Res($"put {Q(a)} {Q(b)} ok");
                }
                catch (Exception e) when (e is IOException or RunscException)
                {
                    Res($"put {Q(a)} {Q(b)} {e.Message}");
                }
            }
            Res("get " + Err(Record.Exception(() => fs.GetReader(ctx, "y", "nosuch"))));
            List<string> ids = fs.List(ctx);
            Res($"list [{string.Join(' ', ids.Select(Norm).Order(StringComparer.Ordinal))}] <nil>");
            Res("lookup-missing " + Err(Record.Exception(() => fs.Lookup(ctx, "nosuch"))));
            Snapshot s = fs.Lookup(ctx, "y");
            Res($"lookup {s.ID} <nil>");
            File.WriteAllBytes(Path.Combine(store, "plain"), []);
            Res("lookup-file " + Err(Record.Exception(() => fs.Lookup(ctx, "plain"))));
            Res("lookup-dots " + Err(Record.Exception(() => fs.Lookup(ctx, ".."))));
            Res("delete " + Err(Record.Exception(() => fs.Delete(ctx, "y"))));
            Res("delete-missing " + Err(Record.Exception(() => fs.Delete(ctx, "y"))));
            Res("delete-dots " + Err(Record.Exception(() => fs.Delete(ctx, "."))));
            Flush();
        }
        finally
        {
            foreach ((string k, string? v) in saved)
            {
                Environment.SetEnvironmentVariable(k, v);
            }
            Directory.Delete(rt, recursive: true);
        }
        Assert.Equal(string.Join("\n", want), string.Join("\n", w));
    }
}

using System.Text;
using System.Text.Json;
using Gvx.Runsc;
using Gvx.Runsc.Donation;
using Gvx.Runsc.Gvisorbinaries;
using Gvx.Runsc.Hostsettings;
using Gvx.Runsc.Profile;
using Gvx.Runsc.Specutils;
using GB = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;
using SidecarBinary = Gvx.Runsc.Gvisorbinaries.Binary;
using GoDuration = Gvx.Time.Duration;
using HS = Gvx.Runsc.Hostsettings.Hostsettings;
using RunscProfile = Gvx.Runsc.Profile.Profile;

namespace Gvx.Tests;

/// <summary>
/// Differential tests for runsc/profile, runsc/gvisorbinaries, and
/// runsc/hostsettings (oracle/golden_runschost.go).
/// </summary>
[Collection("RunscHost")]
public sealed class RunscHostGoldenTests
{
    private static IEnumerable<JsonElement> Cases(string file, string op)
    {
        foreach (string line in Golden.Lines("runschost", file))
        {
            JsonElement e = JsonDocument.Parse(line).RootElement;
            if (e.GetProperty("op").GetString() == op)
            {
                yield return e;
            }
        }
    }

    internal static string Str(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";

    internal static string[] Arr(JsonElement e, string name) =>
        e.TryGetProperty(name, out JsonElement v) && v.ValueKind == JsonValueKind.Array ? [.. v.EnumerateArray().Select(x => x.GetString()!)] : [];

    internal static string JsonStrings(IEnumerable<string>? l) =>
        l is null ? "null" : "[" + string.Join(',', l.Select(s => { var sb = new StringBuilder(); GoText.AppendJsonString(sb, s); return sb.ToString(); })) + "]";

    private static string ErrOf(Action a)
    {
        try
        {
            a();
            return "";
        }
        catch (Exception e) when (e is IOException or RunscException)
        {
            return e.Message;
        }
    }

    private static string TempDir(string prefix)
    {
        string d = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(d);
        return GoOs.EvalSymlinks(d);
    }

    [Fact]
    public void GvisorbinariesMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host paths");
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        string tmp = TempDir("gvx-gvbin-");
        try
        {
            foreach (string d in (string[])["a/gvisor-bin", "b/real/gvisor-bin", "c", "bin/checkpointgofer"])
            {
                Directory.CreateDirectory(Path.Combine(tmp, d));
            }
            foreach ((string f, string c) in (ReadOnlySpan<(string, string)>)[("a/runsc", ""), ("b/real/runsc", ""), ("c/runsc", ""), ("bin/gvisor_sentry", "x"), ("bin/runsc-netgofer", "x")])
            {
                File.WriteAllText(Path.Combine(tmp, f), c);
                File.SetUnixFileMode(Path.Combine(tmp, f), UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead);
            }
            File.CreateSymbolicLink(Path.Combine(tmp, "b/runsc"), "real/runsc");
            File.CreateSymbolicLink(Path.Combine(tmp, "loop"), "loop");
            File.SetUnixFileMode(Path.Combine(tmp, "bin/gvisor_sentry"), (UnixFileMode)0x1ed);
            string Rel(string s) => s.Replace(tmp, "$T", StringComparison.Ordinal);

            GB.ResetDir(Path.Combine(tmp, "bin"));
            var paths = Cases("gvisorbinaries.txt", "Path").ToList();
            var missing = Cases("gvisorbinaries.txt", "ForkExec.missing").ToList();
            int mi = 0;
            int i = 0;
            foreach (SidecarBinary b in GB.All.Append(GB.GvisorSentryPluginStack))
            {
                JsonElement c = paths[i++];
                Assert.Equal(Arr(c, "args")[0], b.Name);
                string? p = b.TryPath(out Exception? err);
                Assert.Equal(Str(c, "out"), Rel(p ?? ""));
                Assert.Equal(Str(c, "err"), Rel(err?.Message ?? ""));
                if (p is null)
                {
                    Assert.Equal(Str(missing[mi++], "err"), Rel(ErrOf(() => b.ForkExec(new Options()))));
                }
            }
            Assert.Equal(missing.Count, mi);
            GB.ResetDir();

            foreach (JsonElement c in Cases("gvisorbinaries.txt", "DirForExecutable"))
            {
                string[] a = Arr(c, "args");
                string got = "";
                string err = ErrOf(() => got = GB.DirForExecutable(Path.Combine(tmp, a[1]), a[0] == "env" ? "/env/dir" : ""));
                Assert.Equal(Str(c, "out"), Rel(got));
                Assert.Equal(Str(c, "err"), Rel(err));
            }

            SidecarReleasePolicy saved = GB.ReleaseEnforcementPolicy;
            try
            {
                foreach (JsonElement c in Cases("gvisorbinaries.txt", "WithEnforceRelease"))
                {
                    string[] a = Arr(c, "args");
                    GB.ReleaseEnforcementPolicy = new SidecarReleasePolicy(a[1]);
                    Assert.Equal(Str(c, "out"), JsonStrings(GB.WithEnforceRelease([.. a[2..]], a[0])));
                }
            }
            finally
            {
                GB.ReleaseEnforcementPolicy = saved;
            }
            foreach (JsonElement c in Cases("gvisorbinaries.txt", "VerifyMatchingRelease"))
            {
                string[] a = Arr(c, "args");
                SidecarBinary? b = a[1].Length == 0 ? null : GB.Netgofer;
                string res;
                try
                {
                    GB.VerifyMatchingRelease(b, a[0]);
                    res = "ok";
                }
                catch (InvalidOperationException e)
                {
                    res = e.Message;
                }
                Assert.Equal(Str(c, "out"), res);
            }
            Assert.Equal(Str(Cases("gvisorbinaries.txt", "Options.String").Single(), "out"), new Options { Argv = ["a", "b c"] }.ToString());
        }
        finally
        {
            GB.ResetDir();
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void ProfileMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host paths");
        foreach (JsonElement c in Cases("profile.txt", "MakeOpts"))
        {
            var fds = new FDArgs();
            var fs = new FlagSet("p", ErrorHandling.ContinueOnError);
            fs.SetOutput(TextWriter.Null);
            fds.SetFromFlags(fs);
            Exception? perr = fs.Parse(Arr(c, "args"));
            Opts o = RunscProfile.MakeOpts(fds, 7 * GoDuration.SecondNs);
            var kinds = o.FDs.Select(kv => $"{(long)kv.Key}:{kv.Value}").Order(StringComparer.Ordinal).ToList();
            string got = $"{fds.BlockFD.Value} {fds.CPUFD.Value} {fds.HeapFD.Value} {fds.MutexFD.Value} {fds.TraceFD.Value} [{string.Join(' ', kinds)}] {new GoDuration(o.GCInterval)} {(o.Enabled() ? "true" : "false")}";
            Assert.Equal(Str(c, "out"), got);
            Assert.Equal(Str(c, "err"), perr?.Message ?? "");
        }
        {
            var fds = new FDArgs();
            var fs = new FlagSet("p", ErrorHandling.ContinueOnError);
            fds.SetFromFlags(fs);
            var usage = new List<string>();
            fs.VisitAll(f => usage.Add(f.Name + "=" + f.DefValue + " " + f.Usage));
            Assert.Equal(Str(Cases("profile.txt", "SetFromFlags").Single(), "out"), string.Join('\n', usage));
        }
        string tmp = TempDir("gvx-profile-");
        try
        {
            string Rel(string s) => s.Replace(tmp, "$T", StringComparison.Ordinal);
            string Pfx(string p) => p.Length == 0 ? "" : tmp + p;
            foreach (JsonElement c in Cases("profile.txt", "DonateProfileFDs"))
            {
                string[] a = Arr(c, "args");
                var conf = new Config { ProfileBlock = Pfx(a[0]), ProfileCPU = Pfx(a[1]), ProfileHeap = Pfx(a[2]), ProfileMutex = Pfx(a[3]), TraceFile = Pfx(a[4]) };
                var agency = new Agency();
                var cmd = new ExecCmd();
                cmd.Args.Add("x");
                string err = ErrOf(() => RunscProfile.DonateProfileFDs(conf, agency, a[5] == "true", new LogFileOpts { CID = a[6] }));
                agency.Transfer(cmd, 3);
                string got = JsonStrings(cmd.Args.Skip(1)) + " " + JsonStrings(cmd.ExtraFiles.Count == 0 ? null : cmd.ExtraFiles.Select(f => Rel(f.Name)));
                agency.Close();
                Assert.Equal(Str(c, "out"), got);
                Assert.Equal(Str(c, "err"), Rel(err));
            }
            File.WriteAllText(Path.Combine(tmp, "file"), "");
            var ag = new Agency();
            string e2 = ErrOf(() => RunscProfile.DonateProfileFDs(new Config { ProfileCPU = GoPath.Join(tmp, "file/sub/") }, ag, false, new LogFileOpts()));
            ag.Close();
            Assert.Equal(Str(Cases("profile.txt", "DonateProfileFDs.error").Single(), "err"), Rel(e2));
        }
        finally
        {
            Directory.Delete(tmp, recursive: true);
        }
        Assert.Equal("/a/runsc-profile.x", RunscProfile.UpdatePath("/a/", "x", false));
    }

    private static readonly string[] s_hsPaths =
    [
        "/sys/kernel/mm/transparent_hugepage/shmem_enabled",
        "/sys/kernel/mm/transparent_hugepage/defrag",
        "/proc/sys/vm/max_map_count",
        "/proc/sys/user/max_user_namespaces",
        "/proc/sys/kernel/unprivileged_userns_clone",
        "/proc/sys/kernel/unprivileged_userns_apparmor_policy",
    ];

    private static string HsFresh(string[] sc)
    {
        string root = TempDir("gvx-hostsettings-");
        for (int i = 0; i < s_hsPaths.Length; i++)
        {
            if (sc[i] == "-")
            {
                continue;
            }
            string full = root + s_hsPaths[i];
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, sc[i]);
        }
        return root;
    }

    private static string HsState(string root) =>
        JsonStrings(s_hsPaths.Select(p => File.Exists(root + p) ? File.ReadAllText(root + p) : "-"));

    [Fact]
    public void HostsettingsMatchesGo()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host paths");
        string saved = HS.Root;
        try
        {
            foreach (JsonElement c in Cases("hostsettings.txt", "check"))
            {
                string[] sc = Arr(c, "setup");
                bool rootless = Arr(c, "args")[0] == "true";
                string root = HsFresh(sc);
                try
                {
                    HS.Root = root;
                    var conf = new Config { Rootless = rootless };
                    (List<Delta> deltas, List<Exception> errs) = HS.Check(conf);
                    string Rel(string s) => s.Replace(root, "$T", StringComparison.Ordinal);
                    Assert.Equal(Str(c, "out"), JsonStrings(deltas.Count == 0 ? null : deltas.Select(d => $"{d.Name}|{d.FromValue}|{d.ToValue}|{(d.Mandatory ? "true" : "false")}|{(d.Perf ? "true" : "false")}|{d.Purpose}|{d.LogPrefix()}")));
                    Assert.Equal(Str(c, "err"), string.Join('\n', errs.Select(e => Rel(e.Message))));
                    var applies = Cases("hostsettings.txt", "Apply").Where(a => Arr(a, "setup").SequenceEqual(sc) && Arr(a, "args")[0] == Arr(c, "args")[0]).ToList();
                    Assert.Equal(applies.Count, deltas.Count);
                    for (int i = 0; i < deltas.Count; i++)
                    {
                        Assert.Equal(Arr(applies[i], "args")[1], deltas[i].Name);
                        string err = ErrOf(() => deltas[i].Apply());
                        Assert.Equal(Str(applies[i], "out"), HsState(root));
                        Assert.Equal(Str(applies[i], "err"), Rel(err));
                    }
                }
                finally
                {
                    Directory.Delete(root, recursive: true);
                }
            }
            foreach (JsonElement c in Cases("hostsettings.txt", "Handle"))
            {
                string[] sc = Arr(c, "setup");
                string[] a = Arr(c, "args");
                string root = HsFresh(sc);
                try
                {
                    HS.Root = root;
                    string err = ErrOf(() => HS.Handle(new Config { Rootless = a[0] == "true", HostSettings = (HostSettingsPolicy)long.Parse(a[1], System.Globalization.CultureInfo.InvariantCulture) }));
                    Assert.Equal(Str(c, "out"), HsState(root));
                    Assert.Equal(Str(c, "err"), err.Replace(root, "$T", StringComparison.Ordinal));
                }
                finally
                {
                    Directory.Delete(root, recursive: true);
                }
            }
        }
        finally
        {
            HS.Root = saved;
        }
    }
}

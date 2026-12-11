// Replays the host goldens of pkg/hostlockdown that only a Windows or macOS
// host can produce: oracle/lockdownhost/hostemit_win.go and hostemit_mac.go
// run the real Go package there, through the "hostlockdown" step of
// oracle/hostgolden, into $GVX_HOST_GOLDEN/hostlockdown.txt. The tests skip
// on other hosts and when that directory is not set. The Windows path
// rules (GoPathWindows) also replay on every host from tests/golden.

using System.Text.Json;
using Gvx.Hostlockdown;
using HL = Gvx.Hostlockdown.Hostlockdown;

namespace Gvx.Tests;

[Collection("hostlockdown")]
public sealed class HostlockdownHostGoldenTests
{
    private static List<JsonElement>? Load(string file)
    {
        // oracle/hostgolden's "hostlockdown" step runs the emitter of the host
        // it runs on, so only that host's file exists.
        string os = file switch
        {
            "windows.jsonl" => "windows",
            "darwin.jsonl" => "darwin",
            _ => throw new ArgumentException(file),
        };
        string? dir = Environment.GetEnvironmentVariable(HostGolden.Variable);
        if (string.IsNullOrEmpty(dir) || HostGolden.GoOS != os)
        {
            return null;
        }
        return HostGolden.Lines("hostlockdown").Where(l => l.Length > 0).Select(l => JsonDocument.Parse(l).RootElement).ToList();
    }

    private static List<JsonElement> Require(string file)
    {
        List<JsonElement>? records = Load(file);
        Assert.SkipWhen(records is null, $"needs GVX_HOST_GOLDEN from an oracle/hostgolden run on the OS of {file}");
        return records!;
    }

    private static IEnumerable<JsonElement> Ops(List<JsonElement> records, string op) =>
        records.Where(r => r.GetProperty("op").GetString() == op);

    private static string Str(JsonElement e, string name) => e.GetProperty(name).GetString() ?? "";

    private static string[]? Strs(JsonElement e, string name)
    {
        JsonElement v = e.GetProperty(name);
        return v.ValueKind == JsonValueKind.Null ? null : v.EnumerateArray().Select(x => x.GetString()!).ToArray();
    }

    private static string ErrorOf(Action a)
    {
        try
        {
            a();
            return "";
        }
        catch (LockdownException e)
        {
            return e.Message;
        }
    }

    /// <summary>
    /// Compares an error whose tail is OS text: hostlockdown's own text up to
    /// the wrapped OS error must match, and both must fail or succeed.
    /// </summary>
    private static void AssertErr(string want, string got, string label)
    {
        int cut = want.IndexOf("\": ", StringComparison.Ordinal);
        bool osTail = cut >= 0 && (want.Contains("resolve mount symlinks", StringComparison.Ordinal) || want.Contains("stat file mount", StringComparison.Ordinal));
        if (osTail)
        {
            Assert.True(got.StartsWith(want[..(cut + 3)], StringComparison.Ordinal), $"{label}: got {got}, want {want}");
            return;
        }
        Assert.True(want == got, $"{label}: got {got}, want {want}");
    }

    [Fact]
    public void WindowsPathRules()
    {
        List<JsonElement> records = Require("windows.jsonl");
        foreach (JsonElement r in Ops(records, "clean"))
        {
            Assert.Equal(Str(r, "out"), GoPathWindows.Clean(Str(r, "in")));
        }
        foreach (JsonElement r in Ops(records, "dir"))
        {
            Assert.Equal(Str(r, "out"), GoPathWindows.Dir(Str(r, "in")));
        }
        foreach (JsonElement r in Ops(records, "volume"))
        {
            Assert.Equal(Str(r, "out"), GoPathWindows.VolumeName(Str(r, "in")));
        }
        foreach (JsonElement r in Ops(records, "join"))
        {
            Assert.Equal(Str(r, "out"), GoPathWindows.Join(Strs(r, "in")!));
        }
        foreach (JsonElement r in Ops(records, "rel"))
        {
            string? got = GoPathWindows.Rel(Str(r, "base"), Str(r, "targ"), out string? err);
            Assert.Equal(Str(r, "err"), err ?? "");
            Assert.Equal(Str(r, "out"), got ?? "");
        }
    }

    [Fact]
    public void WindowsMountPaths()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows path rules of the host");
        List<JsonElement> records = Require("windows.jsonl");
        foreach (JsonElement r in Ops(records, "within"))
        {
            Assert.Equal(r.GetProperty("out").GetBoolean(), HL.Within(Str(r, "root"), Str(r, "path")));
        }
        foreach (JsonElement r in Ops(records, "outside"))
        {
            Assert.Equal(r.GetProperty("out").GetBoolean(), HL.OutsideAll(Str(r, "path"), Strs(r, "roots")));
        }
        foreach (JsonElement r in Ops(records, "unlisted"))
        {
            var env = new Dictionary<string, string> { ["USERPROFILE"] = Str(r, "USERPROFILE"), ["SystemRoot"] = Str(r, "SystemRoot") };
            List<string> got = HL.UnlistedProbeTargets(Strs(r, "mounts") ?? [], k => env.GetValueOrDefault(k));
            Assert.Equal(Strs(r, "out") ?? [], got);
        }
    }

    [Fact]
    public void WindowsResolveAndValidateMounts()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Windows file system");
        List<JsonElement> records = Require("windows.jsonl");
        string tmp = HostFixtureWindows();
        try
        {
            ReplayResolveAndMounts(records, tmp);
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
    }

    private static string HostFixtureWindows()
    {
        string raw = Directory.CreateTempSubdirectory("lockdown_host_").FullName;
        Assert.True(HostFilepath.TryEvalSymlinks(raw, out string tmp, out _));
        Directory.CreateDirectory(Path.Combine(tmp, "dir", "sub"));
        File.WriteAllText(Path.Combine(tmp, "dir", "File.txt"), "x");
        return tmp;
    }

    private static void ReplayResolveAndMounts(List<JsonElement> records, string tmp)
    {
        string Expand(string s) => s.Replace("$TMP", tmp, StringComparison.Ordinal);
        string Sub(string s) => s.Replace(tmp, "$TMP", StringComparison.Ordinal);
        foreach (JsonElement r in Ops(records, "resolve"))
        {
            string abs = "", real = "";
            string err = ErrorOf(() => (abs, real) = HL.ResolveMountPath(Expand(Str(r, "path"))));
            AssertErr(Str(r, "err"), Sub(err), Str(r, "path"));
            Assert.Equal(Str(r, "abs"), Sub(abs));
            Assert.Equal(Str(r, "real"), Sub(real));
        }
        foreach (JsonElement r in Ops(records, "mounts"))
        {
            var mounts = new List<HostMount>();
            foreach (JsonElement m in r.GetProperty("mounts").EnumerateArray())
            {
                mounts.Add(new HostMount { Path = Expand(Str(m, "Path")), ReadOnly = m.GetProperty("ReadOnly").GetBoolean(), File = m.GetProperty("File").GetBoolean() });
            }
            AssertErr(Str(r, "err"), Sub(ErrorOf(() => HL.ValidateMounts(mounts))), r.GetProperty("mounts").GetRawText());
        }
    }

    [Fact]
    public void DarwinResolveAndValidateMounts()
    {
        Assert.SkipUnless(OperatingSystem.IsMacOS(), "macOS file system");
        List<JsonElement> records = Require("darwin.jsonl");
        string raw = Directory.CreateTempSubdirectory("lockdown_host_").FullName;
        Assert.True(HostFilepath.TryEvalSymlinks(raw, out string tmp, out _));
        try
        {
            Directory.CreateDirectory(Path.Combine(tmp, "dir", "sub"));
            File.WriteAllText(Path.Combine(tmp, "dir", "file"), "x");
            File.CreateSymbolicLink(Path.Combine(tmp, "dir", "filelink"), "file");
            File.CreateSymbolicLink(Path.Combine(tmp, "dir", "sublink"), "sub");
            File.CreateSymbolicLink(Path.Combine(tmp, "rootlink"), "/");
            File.CreateSymbolicLink(Path.Combine(tmp, "dangling"), "missing");
            File.CreateSymbolicLink(Path.Combine(tmp, "loop1"), "loop2");
            File.CreateSymbolicLink(Path.Combine(tmp, "loop2"), "loop1");
            using (var p = System.Diagnostics.Process.Start("/usr/bin/mkfifo", [Path.Combine(tmp, "dir", "fifo")]))
            {
                p.WaitForExit();
            }
            ReplayResolveAndMounts(records, tmp);
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("macos")]
    private static string SandboxInitError(string profile, string[] kv)
    {
        try
        {
            HL.SandboxInit(profile, kv);
            return "";
        }
        catch (LockdownException e)
        {
            return e.Message;
        }
    }

    [Fact]
    public void DarwinSandboxInitReportsCompilerText()
    {
        Assert.SkipUnless(OperatingSystem.IsMacOS(), "macOS Seatbelt");
        List<JsonElement> records = Require("darwin.jsonl");
        foreach (JsonElement r in Ops(records, "sandboxinit"))
        {
            string want = Str(r, "err");
            // A profile that compiles would lock the test process.
            Assert.NotEqual("", want);
            if (OperatingSystem.IsMacOS())
            {
                Assert.Equal(want, SandboxInitError(Str(r, "profile"), Strs(r, "params") ?? []));
            }
        }
    }
}

// Replays tests/golden/installsidecars, produced by
// oracle/golden_installsidecars.go: "runsc install" downloads the sidecar
// tarball with curl from file:// URLs, checks its SHA-512, and unpacks it.
// The port runs the same command lines in-process through Maincli, with
// the sidecar directory pointed at the case, and compares the output and
// the files left behind.

using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Runsc;
using Gvx.Runsc.Cli;
using GvisorbinariesPkg = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;

namespace Gvx.Tests;

[Collection("RunscHost")]
public sealed partial class InstallSidecarsGoldenTests
{
    [GeneratedRegex(@"(?m)^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} ")]
    private static partial Regex LogTime();

    [GeneratedRegex(@"\.runsc-sidecars\.[0-9]+")]
    private static partial Regex TmpName();

    // curl's own error text, which changes between curl releases (Go:
    // isCurlMsg). runsc passes it through; the golden keeps only the code.
    [GeneratedRegex(@"curl: \(([0-9]+)\) [^\n]*")]
    private static partial Regex CurlMsg();

    public static TheoryData<string> CaseNames()
    {
        var data = new TheoryData<string>();
        foreach (string line in Golden.Lines("installsidecars", "cases.jsonl"))
        {
            using JsonDocument doc = JsonDocument.Parse(line);
            data.Add(doc.RootElement.GetProperty("name").GetString()!);
        }
        return data;
    }

    // Go: isTree.
    private static List<string> Tree(string dir)
    {
        var tree = new List<string>();
        void Walk(string d)
        {
            foreach (string p in Directory.GetFileSystemEntries(d).Order(StringComparer.Ordinal))
            {
                string rel = Path.GetRelativePath(dir, p);
                if (Directory.Exists(p))
                {
                    tree.Add(rel + "/");
                    Walk(p);
                    continue;
                }
                if (rel == "daemon.json")
                {
                    tree.Add(rel);
                    continue;
                }
                byte[] b = File.ReadAllBytes(p);
                int perm = OperatingSystem.IsWindows() ? 0 : (int)File.GetUnixFileMode(p) & 0x1FF;
                tree.Add($"{rel} {b.Length} {Convert.ToString(perm, 8)} {Convert.ToHexStringLower(SHA512.HashData(b).AsSpan(0, 6))}");
            }
        }
        Walk(dir);
        return tree;
    }

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void MatchesGo(string name)
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the golden runs on Linux");
        Assert.SkipWhen(ExecOnPath("curl") is null, "needs curl");
        using JsonDocument doc = JsonDocument.Parse(Golden.Lines("installsidecars", "cases.jsonl").Single(l => l.Contains($"\"name\":\"{name}\"", StringComparison.Ordinal)));
        JsonElement c = doc.RootElement;
        string caseDir = Directory.CreateTempSubdirectory("installsidecars_case_").FullName;
        IEmitter oldTarget = Log.Current.Emitter;
        LogLevel oldLevel = Log.Level;
        try
        {
            Directory.CreateDirectory(Path.Combine(caseDir, "root"));
            Directory.CreateDirectory(Path.Combine(caseDir, "dl"));
            if (c.TryGetProperty("tarball", out JsonElement tb))
            {
                byte[] b = Golden.Bytes("installsidecars", tb.GetString()!);
                File.WriteAllBytes(Path.Combine(caseDir, "dl", "gvisor.tar.bz2"), b);
                if (c.TryGetProperty("sum", out JsonElement sum))
                {
                    File.WriteAllText(Path.Combine(caseDir, "dl", "gvisor.tar.bz2.sha512"), sum.GetString()!.Replace("$SHA", Convert.ToHexStringLower(SHA512.HashData(b)), StringComparison.Ordinal));
                }
            }
            if (c.TryGetProperty("present", out JsonElement present))
            {
                Directory.CreateDirectory(Path.Combine(caseDir, "sidecars"));
                foreach (JsonElement n in present.EnumerateArray())
                {
                    string p = Path.Combine(caseDir, "sidecars", n.GetString()!);
                    File.WriteAllText(p, $"old {n.GetString()}\n");
                    if (OperatingSystem.IsLinux())
                    {
                        File.SetUnixFileMode(p, (UnixFileMode)0x1ED /* 0755 */);
                    }
                }
            }
            string exe = Environment.ProcessPath!;
            string[] osArgs = [Path.Combine(Path.GetDirectoryName(exe)!, "runsc"), .. c.GetProperty("args").EnumerateArray().Select(a => a.GetString()!.Replace("$CASE", caseDir, StringComparison.Ordinal))];
            var stdout = new StringWriter { NewLine = "\n" };
            var stderr = new StringWriter { NewLine = "\n" };
            GvisorbinariesPkg.ResetDir(Path.Combine(caseDir, "sidecars"));
            int exit;
            try
            {
                exit = GoProcess.RunScoped(osArgs, stdout, stderr, Stream.Null, () =>
                {
                    Maincli.Main(osArgs);
                    return -1;
                });
            }
            finally
            {
                GvisorbinariesPkg.ResetDir();
            }
            string Norm(string s)
            {
                s = s.Replace(caseDir, "$CASE", StringComparison.Ordinal);
                s = TmpName().Replace(s, ".runsc-sidecars.X");
                s = CurlMsg().Replace(s, "curl: ($1) $$CURLMSG");
                return LogTime().Replace(s, "$$TIME ");
            }
            Assert.Equal(c.GetProperty("stdout").GetString(), Norm(stdout.ToString()));
            Assert.Equal(c.GetProperty("stderr").GetString(), Norm(stderr.ToString()));
            Assert.Equal(c.GetProperty("exit").GetInt32(), exit);
            Assert.Equal(c.GetProperty("tree").EnumerateArray().Select(x => x.GetString()!), Tree(caseDir));
        }
        finally
        {
            Log.SetTarget(oldTarget);
            Log.SetLevel(oldLevel);
            Directory.Delete(caseDir, recursive: true);
        }
    }

    private static string? ExecOnPath(string file) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(':').Select(d => Path.Combine(d, file)).FirstOrDefault(File.Exists);
}

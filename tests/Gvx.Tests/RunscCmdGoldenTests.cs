// Replays tests/golden/runsccmd, produced by oracle/golden_runsccmd.go: the
// Go runsc and gvisor_sentry binaries run once per case; the port runs the
// same command lines in-process through Maincli and Sentrycli.

using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Runsc;
using Gvx.Runsc.Cli;
using GvisorbinariesPkg = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;

namespace Gvx.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class RunscCmdCollection
{
    public const string Name = "runsccmd";
}

[Collection(RunscCmdCollection.Name)]
public sealed partial class RunscCmdGoldenTests
{
    private sealed record Case(
        string Name,
        string Bin,
        string[] Args,
        Dictionary<string, string>? Files,
        string[]? Capture,
        int Exit,
        string Stdout,
        string Stderr,
        Dictionary<string, string>? Captured);

    [GeneratedRegex(@"(?m)^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} ")]
    private static partial Regex LogTime();

    private static IEnumerable<Case> Cases()
    {
        foreach (string line in Golden.Lines("runsccmd", "cases.jsonl"))
        {
            using JsonDocument doc = JsonDocument.Parse(line);
            JsonElement e = doc.RootElement;
            static Dictionary<string, string>? Map(JsonElement e, string name) =>
                e.TryGetProperty(name, out JsonElement m) ? m.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!) : null;
            static string[]? Arr(JsonElement e, string name) =>
                e.TryGetProperty(name, out JsonElement a) && a.ValueKind == JsonValueKind.Array ? [.. a.EnumerateArray().Select(x => x.GetString()!)] : null;
            yield return new Case(
                e.GetProperty("name").GetString()!,
                e.GetProperty("bin").GetString()!,
                Arr(e, "args") ?? [],
                Map(e, "files"),
                Arr(e, "capture"),
                e.GetProperty("exit").GetInt32(),
                e.GetProperty("stdout").GetString()!,
                e.GetProperty("stderr").GetString()!,
                Map(e, "captured"));
        }
    }

    public static TheoryData<string> CaseNames()
    {
        var data = new TheoryData<string>();
        foreach (Case c in Cases())
        {
            data.Add(c.Name);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void MatchesGo(string name)
    {
        Case c = Cases().Single(x => x.Name == name);
        string statefiles = Golden.PathOf("statefile");
        string caseDir = Directory.CreateTempSubdirectory("runsccmd_case_").FullName;
        IEmitter oldTarget = Log.Current.Emitter;
        LogLevel oldLevel = Log.Level;
        try
        {
            string Expand(string s) => s.Replace("$CASE", caseDir, StringComparison.Ordinal).Replace("$STATEFILES", statefiles, StringComparison.Ordinal);
            foreach ((string file, string content) in (c.Files ?? []).OrderBy(kv => kv.Key, StringComparer.Ordinal))
            {
                string p = Path.Combine(caseDir, file);
                Directory.CreateDirectory(Path.GetDirectoryName(p)!);
                File.WriteAllText(p, Expand(content));
            }
            Directory.CreateDirectory(Path.Combine(caseDir, "root"));
            string exe = Environment.ProcessPath!;
            string bin = Path.GetDirectoryName(exe)!;
            string[] osArgs = [Path.Combine(bin, c.Bin), .. c.Args.Select(Expand)];
            var stdout = new StringWriter { NewLine = "\n" };
            var stderr = new StringWriter { NewLine = "\n" };
            int exit = GoProcess.RunScoped(osArgs, stdout, stderr, Stream.Null, () =>
            {
                if (c.Bin == "runsc")
                {
                    Maincli.Main(osArgs);
                }
                else
                {
                    Sentrycli.Main(GvisorbinariesPkg.GvisorSentry, osArgs);
                }
                return -1;
            });
            string Norm(string s)
            {
                s = s.Replace(exe, "$EXE", StringComparison.Ordinal).Replace(bin, "$BIN", StringComparison.Ordinal);
                s = s.Replace(caseDir, "$CASE", StringComparison.Ordinal).Replace(statefiles, "$STATEFILES", StringComparison.Ordinal);
                return LogTime().Replace(s, "$$TIME ");
            }
            Assert.Equal(c.Stdout, Norm(stdout.ToString()));
            Assert.Equal(c.Stderr, Norm(stderr.ToString()));
            Assert.Equal(c.Exit, exit);
            foreach (string file in c.Capture ?? [])
            {
                string p = Path.Combine(caseDir, file);
                string? want = c.Captured?.GetValueOrDefault(file);
                Assert.Equal(want, File.Exists(p) ? Norm(File.ReadAllText(p)) : null);
            }
        }
        finally
        {
            Log.SetTarget(oldTarget);
            Log.SetLevel(oldLevel);
            Directory.Delete(caseDir, recursive: true);
        }
    }
}

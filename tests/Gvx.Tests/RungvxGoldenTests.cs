// Replays tests/golden/rungvx, which oracle/rungvxgolden writes from the
// real pkg/rungvx: whole CLI invocations (help and usage text, flag parsing,
// usage errors, completion scripts, license output, and the image commands
// over layer caches filled from the same archives), the --format template
// engine over fixed values, and the pure helpers.

using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Gvx.Rungvx;
using Gvx.Rungvx.Template;
using Gvx.Specs;
using Gvx.Time;
using Xunit;

namespace Gvx.Tests;

[GoName("rungvxgolden.tInner")]
public sealed class RgInner : GoStruct
{
    [Json("Name")]
    public string Name = "";

    [Json("Count")]
    [GoType("int")]
    public long Count;

    [Json("Tags")]
    public List<string>? Tags;
}

[GoName("rungvxgolden.tRow")]
public sealed class RgRow : GoStruct
{
    [Json("Name")]
    public string Name = "";

    [Json("Size")]
    public long Size;

    [Json("Count")]
    [GoType("int")]
    public long Count;

    [Json("U")]
    public ulong U;

    [Json("Flag")]
    public bool Flag;

    [Json("Tags")]
    public List<string>? Tags;

    [Json("Labels")]
    public Dictionary<string, string>? Labels;

    [Json("Inner")]
    public RgInner Inner = new();

    [Json("Ptr")]
    public RgInner? Ptr;

    [Json("NilPtr")]
    public RgInner? NilPtr;

    [Json("List")]
    public List<RgInner>? List;

    [Json("When")]
    public GoTime When;

    [Json("Empty")]
    public List<string>? Empty;

    [Json("Nested")]
    public Dictionary<string, RgInner>? Nested;

    [Json("Text")]
    public string Text = "";
}

[Collection(RungvxGoldenTests.Name)]
public sealed class RungvxGoldenTests
{
    public const string Name = "rungvx-clock";

    // The bubble clock of testing/synctest.
    private static readonly GoTime s_bubbleNow = GoTime.FromUnixUtc(946684800, 0);

    private sealed record CliEnv(string Cache, string Cache2, string Tmp, string GoldenDir)
    {
        public string Expand(string s) => s.Replace("$CACHE2", Cache2).Replace("$CACHE", Cache).Replace("$TMP", Tmp).Replace("$GOLDEN", GoldenDir);

        public string Normalize(string s) => s.Replace(Cache2, "$CACHE2").Replace(Cache, "$CACHE").Replace(Tmp, "$TMP").Replace(GoldenDir, "$GOLDEN");
    }

    private static List<string> ReplayCli(string file)
    {
        string root = Directory.CreateTempSubdirectory("rg-cli-").FullName;
        var env = new CliEnv(Path.Combine(root, "cache"), Path.Combine(root, "cache2"), Path.Combine(root, "tmp"), Path.GetFullPath(Golden.PathOf("rungvx")));
        Directory.CreateDirectory(env.Tmp);
        File.WriteAllText(Path.Combine(env.Tmp, "p.json"), "{}");
        var failures = new List<string>();
        Func<GoTime> saved = Rungvx.Rungvx.NowFunc;
        Rungvx.Rungvx.NowFunc = () => s_bubbleNow;
        try
        {
            foreach (string line in Golden.Lines("rungvx", file))
            {
                JsonNode want = JsonNode.Parse(line)!;
                string name = (string)want["name"]!;
                string[] args = [.. want["args"]?.AsArray().Select(a => env.Expand((string)a!)) ?? []];
                string stdinSpec = (string?)want["stdin"] ?? "";
                byte[] stdin = stdinSpec.StartsWith('@') ? File.ReadAllBytes(env.Expand(stdinSpec[1..])) : Encoding.UTF8.GetBytes(env.Expand(stdinSpec));
                HashSet<string> before = ListTmp(env.Tmp);
                var stdout = new MemoryStream();
                var stderr = new MemoryStream();
                int code = Rungvx.Rungvx.ExecuteCli(CancellationToken.None, args, new MemoryStream(stdin), stdout, stderr);
                string gotOut = env.Normalize(Encoding.UTF8.GetString(stdout.ToArray()));
                string gotErr = env.Normalize(Encoding.UTF8.GetString(stderr.ToArray()));
                var files = new List<string>();
                foreach (string f in ListTmp(env.Tmp).Order(StringComparer.Ordinal))
                {
                    if (!before.Contains(f))
                    {
                        byte[] data = File.ReadAllBytes(Path.Combine(env.Tmp, f));
                        files.Add($"{f} {Convert.ToHexStringLower(SHA256.HashData(data))} {data.Length}");
                    }
                }
                string wantFiles = string.Join(";", want["files"]?.AsArray().Select(x => (string)x!) ?? []);
                if (code != (int)want["code"]! || gotOut != (string)want["stdout"]! || gotErr != (string)want["stderr"]! || wantFiles != string.Join(";", files))
                {
                    failures.Add($"{file} {name}: code {code} want {want["code"]}\n--- stdout\n{gotOut}\n--- want\n{want["stdout"]}\n--- stderr\n{gotErr}\n--- want\n{want["stderr"]}\n--- files {string.Join(";", files)} want {wantFiles}");
                }
            }
        }
        finally
        {
            Rungvx.Rungvx.NowFunc = saved;
            Directory.Delete(root, true);
        }
        return failures;
    }

    private static HashSet<string> ListTmp(string dir) =>
        Directory.Exists(dir) ? [.. Directory.GetFiles(dir).Select(f => Path.GetFileName(f))] : [];

    [Fact]
    public void CliMatchesGo()
    {
        Assert.SkipUnless(InChild, $"runs in its own process through {nameof(CliInChildProcess)}");
        List<string> failures = ReplayCli("cli.txt");
        Assert.True(failures.Count == 0, $"{failures.Count} cases differ:\n" + string.Join("\n\n", failures.Take(15)));
    }

    // Some run cases fail inside Sandbox.New, after it registers the
    // process-wide syscall tables, as Go does. Kernel fixtures of other tests
    // register their own tables in this process, so the CLI cases run in a
    // child process of the test binary that this variable marks.
    private const string ChildEnv = "GVX_RUNGVX_CLI_CHILD";

    private static bool InChild => Environment.GetEnvironmentVariable(ChildEnv) == "1";

    [Fact]
    public async Task CliInChildProcess()
    {
        Assert.SkipWhen(InChild, "this is the child process");
        string dll = typeof(RungvxGoldenTests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var psi = new System.Diagnostics.ProcessStartInfo(host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in (ReadOnlySpan<string>)[dll, "-method", typeof(RungvxGoldenTests).FullName + "." + nameof(CliMatchesGo)])
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment[ChildEnv] = "1";
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(5));
        using System.Diagnostics.Process child = System.Diagnostics.Process.Start(psi)!;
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
        string text = await output + await err;
        Assert.True(child.ExitCode == 0 && text.Contains("Total: 1, Errors: 0, Failed: 0, Skipped: 0", StringComparison.Ordinal), $"the CLI cases in the child exited {child.ExitCode}:\n{text}");
    }

    [Fact]
    public void ImageCommandsMatchGo()
    {
        List<string> failures = ReplayCli("images.txt");
        Assert.True(failures.Count == 0, $"{failures.Count} cases differ:\n" + string.Join("\n\n", failures.Take(15)));
    }

    private static RgRow TemplateData() => new()
    {
        Name = "web<1>&co",
        Size = 1234567,
        Count = 3,
        U = ulong.MaxValue,
        Flag = true,
        Tags = ["b", "a", "c"],
        Labels = new() { ["zeta"] = "z", ["alpha"] = "a", ["mid"] = "m=1" },
        Inner = new RgInner { Name = "inner", Count = 2, Tags = ["x"] },
        Ptr = new RgInner { Name = "ptr", Count = -7 },
        List = [new RgInner { Name = "l0", Count = 0 }, new RgInner { Name = "l1", Count = 1, Tags = ["t"] }],
        When = GoTime.FromUnixUtc(1709211845, 123456789),
        Nested = new() { ["k1"] = new RgInner { Name = "n1" }, ["k0"] = new RgInner { Name = "n0", Count = 9 } },
        Text = "héllo wörld \"quoted\" 'single' =tab\there",
    };

    [Fact]
    public void TemplatesMatchGo()
    {
        RgRow data = TemplateData();
        var failures = new List<string>();
        foreach (string line in Golden.Lines("rungvx", "templates.txt"))
        {
            JsonNode want = JsonNode.Parse(line)!;
            if (want["out"] is JsonNode o)
            {
                want["out"] = NormalizeAddresses((string)o!);
            }
            string spec = (string)want["spec"]!;
            var got = new JsonObject { ["spec"] = spec };
            bool ok = Rungvx.Rungvx.CompileFormatTemplate(spec, out FormatTemplate? tmpl, out bool isTable, out string? err);
            got["table"] = isTable;
            if (!ok)
            {
                got["parse_error"] = err;
            }
            else if (tmpl is null)
            {
                got["nil"] = true;
            }
            else
            {
                var sb = new StringBuilder();
                try
                {
                    tmpl.Execute(sb, TV.Of(data));
                }
                catch (TemplateExecException e)
                {
                    got["exec_error"] = e.Message;
                }
                got["out"] = NormalizeAddresses(sb.ToString());
            }
            if (!JsonNode.DeepEquals(want, got))
            {
                failures.Add($"{spec}\n  got  {got.ToJsonString()}\n  want {want.ToJsonString()}");
            }
        }
        Assert.True(failures.Count == 0, $"{failures.Count} templates differ:\n" + string.Join("\n", failures));
    }

    // Go prints heap addresses of pointers inside values; both sides replace them.
    internal static string NormalizeAddresses(string s) =>
        System.Text.RegularExpressions.Regex.Replace(s, "0x[0-9a-f]{8,}", "0xADDR");

    [Fact]
    public void UnitsMatchGo()
    {
        var failures = new List<string>();
        foreach (string line in Golden.Lines("rungvx", "units.txt"))
        {
            JsonNode want = JsonNode.Parse(line)!;
            string kind = (string)want["kind"]!;
            JsonNode inp = want["in"]!;
            JsonNode? got = kind switch
            {
                "expandShortClusters" => Arr(Rungvx.Rungvx.ExpandShortClusters([.. inp.AsArray().Select(x => (string)x!)])),
                "parseEnvFile" => EnvFile((string)inp!),
                "humanSize" => Rungvx.Rungvx.HumanSize((long)inp),
                "humanDuration" => Rungvx.Rungvx.HumanDuration((long)inp),
                "humanBytes" => Rungvx.Rungvx.HumanBytes((ulong)inp),
                "formatUptime" => Rungvx.Rungvx.FormatUptime((long)inp),
                "parseDetachKeys" => DetachKeys((string)inp!),
                "copyWithDetach" => CopyDetach((string)inp[0]!, (string)inp[1]!),
                "componentIndex" => ComponentIndex((string)inp!),
                "formatBuildTags" => Rungvx.Rungvx.FormatBuildTags((string)inp!),
                "splitPlatform" => SplitPlatform((string)inp!),
                "networkFor" => NetworkFor((string)inp!),
                "parseProcStatusUmask" => ProcUmask((string)inp!),
                "formatVersion" => FormatVersion((string)inp!),
                _ => throw new InvalidOperationException(kind),
            };
            if (!JsonNode.DeepEquals(want["out"], got))
            {
                failures.Add($"{kind} {inp.ToJsonString()}\n  got  {got?.ToJsonString()}\n  want {want["out"]?.ToJsonString()}");
            }
        }
        Assert.True(failures.Count == 0, $"{failures.Count} cases differ:\n" + string.Join("\n", failures));
    }

    private static JsonArray? Arr(IEnumerable<string>? items) => items is null ? null : [.. items.Select(s => (JsonNode?)s)];

    private static JsonNode EnvFile(string input)
    {
        var env = new Dictionary<string, string> { ["HOSTVAR"] = "from-host", ["EMPTY"] = "" };
        try
        {
            List<string> outv = Rungvx.Rungvx.ParseEnvFile(Encoding.UTF8.GetBytes(input), k => env.TryGetValue(k, out string? v) ? v : null);
            return new JsonObject { ["env"] = outv.Count == 0 ? null : Arr(outv), ["err"] = "" };
        }
        catch (RungvxException e)
        {
            return new JsonObject { ["env"] = null, ["err"] = e.Message };
        }
    }

    private static JsonNode DetachKeys(string spec)
    {
        try
        {
            return new JsonObject { ["seq"] = Convert.ToBase64String(Rungvx.Rungvx.ParseDetachKeys(spec)), ["err"] = "" };
        }
        catch (RungvxException e)
        {
            return new JsonObject { ["seq"] = null, ["err"] = e.Message };
        }
    }

    private static JsonNode CopyDetach(string input, string seq)
    {
        var outv = new MemoryStream();
        bool detached = Rungvx.Rungvx.CopyWithDetach(outv, new MemoryStream(Encoding.UTF8.GetBytes(input)), Encoding.UTF8.GetBytes(seq));
        return new JsonObject { ["out"] = Encoding.UTF8.GetString(outv.ToArray()), ["detached"] = detached };
    }

    private static JsonNode ComponentIndex(string text)
    {
        (List<string> lines, bool ok) = Rungvx.Rungvx.ComponentIndex(text);
        return new JsonObject { ["lines"] = lines.Count == 0 ? null : Arr(lines), ["ok"] = ok };
    }

    private static JsonNode SplitPlatform(string v)
    {
        try
        {
            (string b, string arch) = Rungvx.Rungvx.SplitPlatform(v);
            return new JsonObject { ["backend"] = b, ["arch"] = arch, ["err"] = "" };
        }
        catch (RungvxException e)
        {
            return new JsonObject { ["backend"] = "", ["arch"] = "", ["err"] = e.Message };
        }
    }

    private static JsonNode NetworkFor(string v)
    {
        try
        {
            return new JsonObject { ["net"] = Rungvx.Rungvx.NetworkFor(v), ["err"] = "" };
        }
        catch (RungvxException e)
        {
            return new JsonObject { ["net"] = "", ["err"] = e.Message };
        }
    }

    private static JsonNode ProcUmask(string s)
    {
        bool ok = Rungvx.Rungvx.ParseProcStatusUmask(s, out uint mask);
        return new JsonObject { ["mask"] = mask, ["ok"] = ok };
    }

    private sealed class FakePlugin(string name, string summary) : ICLIPlugin
    {
        public string Name() => name;

        public string BuildSummary() => summary;

        public void RegisterFlags(Gvx.Runsc.FlagSet fs)
        {
        }

        public void ApplyConfig(Gvx.Sdk.Config cfg)
        {
        }
    }

    private static string FormatVersion(string name)
    {
        static KeyValuePair<string, string> S(string k, string v) => new(k, v);
        (BuildInfo? info, BuildInfoOptions opts) = name switch
        {
            "nil" => ((BuildInfo?)null, new BuildInfoOptions()),
            "plain" => (new BuildInfo { GoVersion = "go1.27.4", MainVersion = "v1.2.3" }, new BuildInfoOptions()),
            "vcs" => (new BuildInfo
            {
                GoVersion = "go1.27.4",
                MainVersion = "(devel)",
                Settings =
                [
                    S("vcs.revision", "abc123"), S("vcs.time", "2026-01-02T03:04:05Z"), S("vcs.modified", "true"),
                    S("GOOS", "windows"), S("GOARCH", "amd64"), S("GOAMD64", "v3"), S("CGO_ENABLED", "1"),
                    S("-tags", "ext_gpu,b,a,b"), S("-compiler", "gc"), S("-buildmode", "pie"), S("-trimpath", "true"),
                ],
            }, new BuildInfoOptions { Verbose = true, Plugins = [new FakePlugin("gpu", " modes=venus "), new FakePlugin("", "x"), new FakePlugin("aaa", ""), new FakePlugin("gpu", "dup")] }),
            "arm" => (new BuildInfo
            {
                GoVersion = "go1.27.4",
                Settings = [S("GOOS", "darwin"), S("GOARCH", "arm64"), S("GOARM64", "v8.0"), S("vcs.revision", "r")],
            }, new BuildInfoOptions { Verbose = true }),
            _ => throw new InvalidOperationException(name),
        };
        string outv = Rungvx.Rungvx.FormatVersion(info, opts);
        if (info is null)
        {
            outv = outv.Replace(System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription, "$GOVERSION");
        }
        return outv;
    }
}

[CollectionDefinition(RungvxGoldenTests.Name, DisableParallelization = true)]
public sealed class RungvxClockCollection;

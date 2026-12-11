// Replays tests/golden/sandboxe2e, produced by oracle/golden_sandboxe2e.go:
// the Go runsc runs container workloads (static guest probes) and the step
// records their output and exit status. This test runs the C# runsc
// (tools/Gvx.Runsc.Cli and tools/Gvx.Sentry.Cli) in a child process on the
// same bundles and compares.
//
// The test needs a kit that scripts/sandbox-e2e.sh builds: the probes, the C
// sidecars, and the published C# runsc. It skips unless GVX_SANDBOX_E2E names
// the kit, and on hosts where sandboxes cannot run (not Linux, not root).

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Gvx.Interop;

namespace Gvx.Tests;

[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class SandboxE2ECollection
{
    public const string Name = "sandboxe2e";
}

[Collection(SandboxE2ECollection.Name)]
[Trait("Category", "Sandbox")]
public sealed class SandboxE2ETests
{
    /// <summary>The variable that names the kit directory.</summary>
    public const string Variable = "GVX_SANDBOX_E2E";

    internal sealed record Rule(string? Regexp, string? Repl, string? DropPrefix, bool Compat);

    // Runtime "go" runs the step with the kit's Go runsc (a cross restore).
    private sealed record Step(string[] Args, int Exit, string Stdout, string Stderr, string? Runtime);

    private sealed record Case(
        string Name,
        string Platform,
        string Network,
        string[] Flags,
        string Spec,
        bool Netns,
        bool HostNetns,
        bool HostRoot,
        bool ProxyNetns,
        string[] Requires,
        Rule[] Rules,
        string? Spec2,
        Step[] Steps,
        int Exit,
        string Stdout,
        string Stderr);

    // GVX_SANDBOX_E2E_GOLDEN names a directory with sandboxe2e/cases.jsonl
    // and bwrape2e/cases.jsonl recorded by the Go runsc on another
    // architecture (oracle sandboxe2e-recorder, docs/port/arm64-vm.md). The
    // committed goldens are linux/amd64.
    private static string[] CaseLines(string step) =>
        Environment.GetEnvironmentVariable("GVX_SANDBOX_E2E_GOLDEN") is { Length: > 0 } dir
            ? File.ReadAllLines(Path.Combine(dir, step, "cases.jsonl"))
            : Golden.Lines(step, "cases.jsonl");

    private static IEnumerable<Case> Cases()
    {
        // bwrape2e holds the cases of runsc's bubblewrap personality
        // (oracle/golden_bwrape2e.go).
        foreach (string line in CaseLines("sandboxe2e").Concat(CaseLines("bwrape2e")))
        {
            using JsonDocument doc = JsonDocument.Parse(line);
            JsonElement e = doc.RootElement;
            static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) ? v.GetString() : null;
            string[] flags = e.TryGetProperty("flags", out JsonElement f) ? [.. f.EnumerateArray().Select(x => x.GetString()!)] : [];
            string[] requires = e.TryGetProperty("requires", out JsonElement q) ? [.. q.EnumerateArray().Select(x => x.GetString()!)] : [];
            Rule[] rules = e.TryGetProperty("rules", out JsonElement r)
                ? [.. r.EnumerateArray().Select(x => new Rule(Str(x, "regexp"), Str(x, "repl"), Str(x, "dropPrefix"), x.TryGetProperty("compat", out JsonElement c) && c.GetBoolean()))]
                : [];
            yield return new Case(
                Str(e, "name")!,
                Str(e, "platform")!,
                Str(e, "network")!,
                flags,
                Str(e, "spec")!,
                e.TryGetProperty("netns", out JsonElement n) && n.GetBoolean(),
                e.TryGetProperty("hostNetns", out JsonElement hn) && hn.GetBoolean(),
                e.TryGetProperty("hostRoot", out JsonElement h) && h.GetBoolean(),
                e.TryGetProperty("proxyNetns", out JsonElement pn) && pn.GetBoolean(),
                requires,
                rules,
                Str(e, "spec2"),
                e.TryGetProperty("steps", out JsonElement st)
                    ? [.. st.EnumerateArray().Select(x => new Step([.. x.GetProperty("args").EnumerateArray().Select(a => a.GetString()!)], x.GetProperty("exit").GetInt32(), Str(x, "stdout")!, Str(x, "stderr")!, Str(x, "runtime")))]
                    : [],
                e.GetProperty("exit").GetInt32(),
                Str(e, "stdout")!,
                Str(e, "stderr")!);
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

    /// <summary>Applies the case's normalization rules in order, as oracle/golden_sandboxe2e.go does.</summary>
    internal static string ApplyRules(string s, Rule[] rules)
    {
        foreach (Rule r in rules)
        {
            if (!string.IsNullOrEmpty(r.Regexp))
            {
                string repl = r.Repl ?? "";
                s = new Regex(r.Regexp, RegexOptions.CultureInvariant).Replace(s, _ => repl);
            }
            else if (!string.IsNullOrEmpty(r.DropPrefix))
            {
                s = string.Concat(SplitAfterNewline(s).Where(l => !l.StartsWith(r.DropPrefix, StringComparison.Ordinal)));
            }
            else if (r.Compat)
            {
                const string prefix = "COMPATPROBE_JSON=";
                s = string.Concat(SplitAfterNewline(s).Select(l => l.StartsWith(prefix, StringComparison.Ordinal) ? CompatSummary(l[prefix.Length..].TrimEnd('\n')) : l));
            }
        }
        return s;
    }

    private static IEnumerable<string> SplitAfterNewline(string s)
    {
        int start = 0;
        while (start < s.Length)
        {
            int i = s.IndexOf('\n', start);
            int end = i < 0 ? s.Length : i + 1;
            yield return s[start..end];
            start = end;
        }
    }

    private static string CompatSummary(string json)
    {
        using JsonDocument doc = JsonDocument.Parse(json);
        JsonElement root = doc.RootElement;
        static string B(bool b) => b ? "true" : "false";
        var sb = new StringBuilder();
        foreach (JsonElement p in root.GetProperty("probes").EnumerateArray())
        {
            sb.Append($"COMPAT probe {p.GetProperty("name").GetString()} passed={B(p.GetProperty("passed").GetBoolean())} digest={p.GetProperty("digest").GetString()}\n");
        }
        foreach (JsonElement m in root.GetProperty("benchmarks").EnumerateArray())
        {
            sb.Append($"COMPAT benchmark {m.GetProperty("name").GetString()}\n");
        }
        sb.Append($"COMPAT all_passed={B(root.GetProperty("all_passed").GetBoolean())}\n");
        return sb.ToString();
    }

    [Fact]
    public void RulesMatchGo()
    {
        Rule[] rules = [new(null, null, "INFO code-", false), new("0x[0-9a-f]{8,}", "0xADDR", null, false)];
        Assert.Equal("a 0xADDR 0x1234567\nb\n", ApplyRules("a 0xdeadbeef00 0x1234567\nINFO code-x\nb\n", rules));
        string compat = "COMPATPROBE_JSON={\"probes\":[{\"name\":\"p\",\"passed\":true,\"digest\":\"d$1\"}],\"benchmarks\":[{\"name\":\"b\"}],\"all_passed\":false}\nok\n";
        Assert.Equal("COMPAT probe p passed=true digest=d$1\nCOMPAT benchmark b\nCOMPAT all_passed=false\nok\n", ApplyRules(compat, [new(null, null, null, true)]));
    }

    /// <summary>
    /// Cases the C# runsc cannot pass yet, with the blocker. Drop an entry
    /// when its blocker lands.
    /// </summary>
    internal static readonly Dictionary<string, string> Pending = new(StringComparer.Ordinal)
    {
    };

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void MatchesGo(string name)
    {
        string? kit = Environment.GetEnvironmentVariable(Variable);
        Assert.SkipWhen(string.IsNullOrEmpty(kit), $"{Variable} is unset. Run scripts/sandbox-e2e.sh to build the kit and run these tests.");
        Assert.SkipUnless(OperatingSystem.IsLinux() && Posix.Geteuid() == 0, "running sandboxes needs root on Linux");
        // GVX_SANDBOX_E2E_RUNTIME=go runs the kit's Go runsc instead, to check the harness itself.
        string runtime = Environment.GetEnvironmentVariable("GVX_SANDBOX_E2E_RUNTIME") is { Length: > 0 } rt ? rt : "cs";
        string runsc = Path.Combine(kit, runtime, "runsc");
        Assert.True(File.Exists(runsc), $"{runsc} is missing; rerun scripts/sandbox-e2e.sh");
        // GVX_SANDBOX_E2E_CASES, a comma-separated list, runs only those cases.
        string[] only = (Environment.GetEnvironmentVariable("GVX_SANDBOX_E2E_CASES") ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries);
        Assert.SkipWhen(only.Length > 0 && !only.Contains(name), "not in GVX_SANDBOX_E2E_CASES");
        Case c = Cases().Single(x => x.Name == name);
        // Host-rootfs cases run the host's own programs.
        string[] missing = [.. c.Requires.Where(p => !OnPath(p))];
        Assert.SkipWhen(missing.Length > 0, $"the host lacks {string.Join(", ", missing)}");
        // The C# runsc cannot run these cases yet; the Go runsc can.
        string? pending = runtime == "cs" ? Pending.GetValueOrDefault(name) : null;
        Assert.SkipWhen(pending is not null, pending ?? "");

        string caseDir = Directory.CreateTempSubdirectory("sandboxe2e_case_").FullName;
        Process? proxyNetns = null;
        // Without directfs the sandbox runs as nobody and must reach the bundle.
        if (OperatingSystem.IsLinux())
        {
            File.SetUnixFileMode(caseDir, (UnixFileMode)0x1ED /* 0755 */);
        }
        try
        {
            string bundle = Path.Combine(caseDir, "bundle");
            string root = Path.Combine(caseDir, "root");
            Directory.CreateDirectory(bundle);
            Directory.CreateDirectory(root);
            if (!c.HostRoot)
            {
                Run("cp", ["-a", "--link", Path.Combine(kit, "rootfs"), Path.Combine(bundle, "rootfs")], TimeSpan.FromMinutes(1));
            }
            string spec = c.Spec.Replace("$BUNDLE", bundle, StringComparison.Ordinal);
            string netns = "";
            if (c.Netns || c.HostNetns)
            {
                netns = Path.Combine(caseDir, "netns");
                File.WriteAllBytes(netns, []);
                (int rc, string o, string e) = Run("unshare", ["--net=" + netns, Path.Combine(kit, "rootfs", "sandboxprobe"), "lo-up"], TimeSpan.FromMinutes(1));
                Assert.True(rc == 0, $"making a network namespace: {o}{e}");
                spec = spec.Replace("$NETNS", netns, StringComparison.Ordinal);
            }
            if (c.ProxyNetns)
            {
                // The netgofer cases: `sandboxprobe proxy-netns` makes the
                // namespace and serves echo on 127.0.0.2 until stdin closes.
                netns = Path.Combine(caseDir, "netns");
                File.WriteAllBytes(netns, []);
                var psi = new ProcessStartInfo("unshare")
                {
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    UseShellExecute = false,
                };
                psi.ArgumentList.Add("--net=" + netns);
                psi.ArgumentList.Add(Path.Combine(kit, "rootfs", "sandboxprobe"));
                psi.ArgumentList.Add("proxy-netns");
                proxyNetns = Process.Start(psi)!;
                string? ready = proxyNetns.StandardOutput.ReadLine();
                Assert.True(ready == "ready", $"proxy-netns: {ready}");
                spec = spec.Replace("$NETNS", netns, StringComparison.Ordinal);
            }
            File.WriteAllText(Path.Combine(bundle, "config.json"), spec);
            if (c.Steps.Length > 0)
            {
                RunSteps(c, kit, runsc, runtime, caseDir, bundle, root);
                return;
            }

            List<string> args = ["--root=" + root, "--platform=" + c.Platform, "--network=" + c.Network, .. c.Flags];
            string? logDir = null;
            if (Environment.GetEnvironmentVariable("GVX_SANDBOX_E2E_DEBUG") is { Length: > 0 })
            {
                logDir = Path.Combine(kit, "logs", c.Name);
                Directory.CreateDirectory(logDir);
                args.AddRange(["--debug", "--debug-log=" + logDir + "/"]);
            }
            args.AddRange(["run", "--bundle=" + bundle, "e2e-" + c.Name]);
            // runsc gofer pivots the root of its mount namespace: run runsc in
            // a fresh private mount namespace, never in this process's.
            // --network=host shares runsc's network namespace, so those cases
            // also enter the one with loopback up.
            List<string> unshare = ["-m", "--propagation", "private", "--", runsc, .. args];
            (int exit, string stdout, string stderr) = c.HostNetns
                ? Run("nsenter", ["--net=" + netns, "unshare", .. unshare], TimeSpan.FromMinutes(5), bundle)
                : Run("unshare", unshare, TimeSpan.FromMinutes(5), bundle);

            string Norm(string s)
            {
                s = s.Replace(bundle, "$BUNDLE", StringComparison.Ordinal).Replace(root, "$ROOT", StringComparison.Ordinal);
                s = s.Replace(kit, "$KIT", StringComparison.Ordinal).Replace(caseDir, "$CASE", StringComparison.Ordinal);
                return ApplyRules(s, c.Rules);
            }
            string context = $"case {c.Name}: {runtime} runsc exit {exit}, stderr:\n{stderr}" + (logDir is null ? "" : $"\nlogs in {logDir}");
            Assert.True(c.Stderr == Norm(stderr), context);
            Assert.Equal(c.Stdout, Norm(stdout));
            Assert.True(c.Exit == exit, context);
        }
        finally
        {
            if (proxyNetns is not null)
            {
                proxyNetns.StandardInput.Close();
                proxyNetns.WaitForExit();
                proxyNetns.Dispose();
            }
            RemoveAll(caseDir);
        }
    }

    /// <summary>
    /// Runs the runsc commands of a multi-step case (twin of e2eRunSteps):
    /// each in a fresh private mount namespace, with stdout and stderr in
    /// files that are read once the last step has run, because a container
    /// writes to the files of the create that started it.
    /// </summary>
    private static void RunSteps(Case c, string kit, string runsc, string runtime, string caseDir, string bundle, string root)
    {
        string bundle2 = Path.Combine(caseDir, "bundle2");
        Directory.CreateDirectory(bundle2);
        Run("cp", ["-a", "--link", Path.Combine(kit, "rootfs"), Path.Combine(bundle2, "rootfs")], TimeSpan.FromMinutes(1));
        File.WriteAllText(Path.Combine(bundle2, "config.json"), (c.Spec2 ?? "").Replace("$BUNDLE", bundle, StringComparison.Ordinal));
        string name = "e2e-" + c.Name;
        var got = new (int Exit, string Out, string Err)[c.Steps.Length];
        for (int i = 0; i < c.Steps.Length; i++)
        {
            string outFile = Path.Combine(caseDir, $"step{i}.out"), errFile = Path.Combine(caseDir, $"step{i}.err");
            if (c.Steps[i].Args[0] == "__sleep")
            {
                // A pause between commands, in seconds.
                File.WriteAllText(outFile, "");
                File.WriteAllText(errFile, "");
                Thread.Sleep(TimeSpan.FromSeconds(int.Parse(c.Steps[i].Args[1], System.Globalization.CultureInfo.InvariantCulture)));
                got[i] = (0, "", "");
                continue;
            }
            if (c.Steps[i].Args[0] == "__wait")
            {
                // Waits until the stdout of an earlier step holds a text:
                // __wait STEP TEXT SECONDS.
                File.WriteAllText(outFile, "");
                File.WriteAllText(errFile, "");
                string watched = Path.Combine(caseDir, $"step{c.Steps[i].Args[1]}.out");
                int seconds = int.Parse(c.Steps[i].Args[3], System.Globalization.CultureInfo.InvariantCulture);
                for (DateTime deadline = DateTime.UtcNow.AddSeconds(seconds); DateTime.UtcNow < deadline; Thread.Sleep(100))
                {
                    if (File.Exists(watched) && File.ReadAllText(watched).Contains(c.Steps[i].Args[2], StringComparison.Ordinal))
                    {
                        break;
                    }
                }
                got[i] = (0, "", "");
                continue;
            }
            List<string> args = ["--root=" + root, "--platform=" + c.Platform, "--network=" + c.Network, .. c.Flags];
            if (Environment.GetEnvironmentVariable("GVX_SANDBOX_E2E_DEBUG") is { Length: > 0 })
            {
                string logDir = Path.Combine(kit, "logs", c.Name, $"step{i}");
                Directory.CreateDirectory(logDir);
                args.AddRange(["--debug", "--debug-log=" + logDir + "/"]);
            }
            args.AddRange(c.Steps[i].Args.Select(a => a.Replace("$NAME", name, StringComparison.Ordinal)
                .Replace("$BUNDLE2", bundle2, StringComparison.Ordinal).Replace("$BUNDLE", bundle, StringComparison.Ordinal)));
            // sh redirects all three streams before it execs unshare, so
            // a sandbox that keeps them holds files, not this test's pipes.
            (int exit, string o, string e) = Run("sh", ["-c", "o=$1; e=$2; shift 2; exec \"$@\" <\"/dev/null\" >\"$o\" 2>\"$e\"", "sh", outFile, errFile,
                "unshare", "-m", "--propagation", "private", "--", c.Steps[i].Runtime == "go" ? Path.Combine(kit, "go", "runsc") : runsc, .. args], TimeSpan.FromMinutes(5), bundle);
            Assert.True(o.Length == 0 && e.Length == 0, $"sh: {o}{e}");
            got[i] = (exit, "", "");
        }
        for (int i = 0; i < c.Steps.Length; i++)
        {
            string Norm(string s)
            {
                s = s.Replace(bundle2, "$BUNDLE2", StringComparison.Ordinal).Replace(bundle, "$BUNDLE", StringComparison.Ordinal).Replace(root, "$ROOT", StringComparison.Ordinal);
                s = s.Replace(kit, "$KIT", StringComparison.Ordinal).Replace(caseDir, "$CASE", StringComparison.Ordinal);
                return ApplyRules(s, c.Rules);
            }
            string stdout = Norm(File.ReadAllText(Path.Combine(caseDir, $"step{i}.out")));
            string stderr = Norm(File.ReadAllText(Path.Combine(caseDir, $"step{i}.err")));
            Step want = c.Steps[i];
            string context = $"case {c.Name} step {i} ({string.Join(' ', want.Args)}): {runtime} runsc exit {got[i].Exit}, stderr:\n{stderr}";
            Assert.True(want.Stderr == stderr, context);
            Assert.True(want.Stdout == stdout, $"{context}\nstdout want:\n{want.Stdout}\ngot:\n{stdout}");
            Assert.True(want.Exit == got[i].Exit, context);
        }
    }

    private static bool OnPath(string program) =>
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".Split(':').Any(d => File.Exists(Path.Combine(d, program)));

    internal static (int Exit, string Stdout, string Stderr) Run(string file, IEnumerable<string> args, TimeSpan timeout, string? dir = null)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            WorkingDirectory = dir ?? "",
        };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment.Clear();
        psi.Environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin";
        psi.Environment["TZ"] = "UTC";
        using Process p = Process.Start(psi)!;
        p.StandardInput.Close();
        Task<string> stdout = p.StandardOutput.ReadToEndAsync();
        Task<string> stderr = p.StandardError.ReadToEndAsync();
        if (!p.WaitForExit(timeout))
        {
            p.Kill(entireProcessTree: true);
            p.WaitForExit();
            Assert.Fail($"{file} timed out after {timeout}; stderr:\n{stderr.Result}");
        }
        p.WaitForExit();
        return (p.ExitCode, stdout.Result, stderr.Result);
    }

    /// <summary>Detaches mounts under dir (runsc binds network namespace files there), then removes it.</summary>
    internal static void RemoveAll(string dir)
    {
        var points = new List<string>();
        foreach (string line in File.ReadAllLines("/proc/self/mountinfo"))
        {
            string[] f = line.Split(' ');
            if (f.Length > 4 && f[4].StartsWith(dir + "/", StringComparison.Ordinal))
            {
                points.Add(f[4]);
            }
        }
        foreach (string mp in points.OrderByDescending(x => x, StringComparer.Ordinal))
        {
            byte[] path = Encoding.UTF8.GetBytes(mp + "\0");
            _ = Posix.Umount2(path, 2 /* MNT_DETACH */);
        }
        try
        {
            Directory.Delete(dir, recursive: true);
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }
}

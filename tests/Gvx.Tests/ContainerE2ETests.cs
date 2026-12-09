// Replays tests/golden/containere2e, produced by
// oracle/golden_containere2e.go: the Go runsc runs workloads in real images
// (busybox, alpine, debian, python, node, golang, eclipse-temurin, redis,
// postgres, nginx) and the step records their output and exit status. This
// test runs the C# runsc on the same bundles and compares.
//
// It needs the kit of scripts/sandbox-e2e.sh and the images that
// `go run . container-images DIR` (oracle/containerimages.go) unpacks. It
// skips unless GVX_CONTAINER_E2E names the kit and GVX_CONTAINER_IMAGES names
// the image directory; scripts/container-e2e.sh sets both.

using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using Gvx.Interop;

namespace Gvx.Tests;

[Collection(SandboxE2ECollection.Name)]
[Trait("Category", "Container")]
public sealed class ContainerE2ETests
{
    /// <summary>The variable that names the kit directory.</summary>
    public const string KitVariable = "GVX_CONTAINER_E2E";

    /// <summary>The variable that names the prepared image directory.</summary>
    public const string ImagesVariable = "GVX_CONTAINER_IMAGES";

    private sealed record Step(string[] Args, int Exit, string Stdout, string Stderr);

    private sealed record Case(
        string Name,
        string Image,
        string Platform,
        string Network,
        string[] Flags,
        string Spec,
        bool Copy,
        bool Probe,
        SandboxE2ETests.Rule[] Rules,
        Step[] Steps,
        int Exit,
        string Stdout,
        string Stderr);

    private static IEnumerable<Case> Cases()
    {
        foreach (string line in Golden.Lines("containere2e", "cases.jsonl"))
        {
            using JsonDocument doc = JsonDocument.Parse(line);
            JsonElement e = doc.RootElement;
            static string? Str(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) ? v.GetString() : null;
            static bool Bool(JsonElement e, string name) => e.TryGetProperty(name, out JsonElement v) && v.GetBoolean();
            string[] flags = e.TryGetProperty("flags", out JsonElement f) ? [.. f.EnumerateArray().Select(x => x.GetString()!)] : [];
            SandboxE2ETests.Rule[] rules = e.TryGetProperty("rules", out JsonElement r)
                ? [.. r.EnumerateArray().Select(x => new SandboxE2ETests.Rule(Str(x, "regexp"), Str(x, "repl"), Str(x, "dropPrefix"), Bool(x, "compat")))]
                : [];
            Step[] steps = e.TryGetProperty("steps", out JsonElement st)
                ? [.. st.EnumerateArray().Select(x => new Step([.. x.GetProperty("args").EnumerateArray().Select(a => a.GetString()!)], x.GetProperty("exit").GetInt32(), Str(x, "stdout")!, Str(x, "stderr")!))]
                : [];
            yield return new Case(Str(e, "name")!, Str(e, "image")!, Str(e, "platform")!, Str(e, "network")!, flags, Str(e, "spec")!,
                Bool(e, "copy"), Bool(e, "probe"), rules, steps, e.GetProperty("exit").GetInt32(), Str(e, "stdout")!, Str(e, "stderr")!);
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

    /// <summary>
    /// Cases the C# runsc cannot pass yet, with the blocker. The checkpoint
    /// cases wait for whole-container checkpoint in the sandbox harness: they
    /// stay pending while SandboxE2ETests keeps checkpoint-restore pending.
    /// </summary>
    private static string? PendingReason(string name)
    {
        if (name.EndsWith("-ckp", StringComparison.Ordinal) && SandboxE2ETests.Pending.TryGetValue("checkpoint-restore", out string? why))
        {
            return "whole-container checkpoint does not pass in sandbox-e2e yet (SandboxE2ETests.Pending[\"checkpoint-restore\"]: " + why + ")";
        }
        return null;
    }

    [Fact]
    public void CasesCoverEveryImage()
    {
        string[] images = [.. Cases().Select(c => c.Image).Distinct().Order(StringComparer.Ordinal)];
        Assert.Equal(["alpine", "busybox", "debian", "golang", "nginx", "node", "postgres", "python", "redis", "temurin"], images);
    }

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void MatchesGo(string name)
    {
        string? kit = Environment.GetEnvironmentVariable(KitVariable);
        string? images = Environment.GetEnvironmentVariable(ImagesVariable);
        Assert.SkipWhen(string.IsNullOrEmpty(kit) || string.IsNullOrEmpty(images),
            $"{KitVariable} or {ImagesVariable} is unset. Run scripts/container-e2e.sh to prepare the images and run these tests.");
        Assert.SkipUnless(OperatingSystem.IsLinux() && Posix.Geteuid() == 0, "running sandboxes needs root on Linux");
        // GVX_CONTAINER_E2E_RUNTIME=go runs the kit's Go runsc instead, to check the harness itself.
        string runtime = Environment.GetEnvironmentVariable("GVX_CONTAINER_E2E_RUNTIME") is { Length: > 0 } rt ? rt : "cs";
        string runsc = Path.Combine(kit, runtime, "runsc");
        Assert.True(File.Exists(runsc), $"{runsc} is missing; rerun scripts/container-e2e.sh");
        Case c = Cases().Single(x => x.Name == name);
        string src = Path.Combine(images, "rootfs", c.Image);
        Assert.True(File.Exists(src + ".done"), $"image {c.Image} is not prepared in {images}; run scripts/container-e2e.sh images");
        string? pending = runtime == "cs" ? PendingReason(name) : null;
        Assert.SkipWhen(pending is not null, pending ?? "");

        string caseDir = Directory.CreateTempSubdirectory("containere2e_case_").FullName;
        var watch = Stopwatch.StartNew();
        bool passed = false;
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
            string rootfs = Path.Combine(bundle, "rootfs");
            // Hard links to the prepared tree; the sandbox writes to its
            // overlay. Cases without the overlay get a full copy.
            (int cpExit, string cpOut, string cpErr) = SandboxE2ETests.Run("cp", c.Copy ? ["-a", src, rootfs] : ["-a", "--link", src, rootfs], TimeSpan.FromMinutes(5));
            Assert.True(cpExit == 0, $"cp: {cpOut}{cpErr}");
            if (c.Probe)
            {
                Directory.CreateDirectory(Path.Combine(rootfs, ".e2e"));
                File.CreateHardLink(Path.Combine(rootfs, ".e2e", "sandboxprobe"), Path.Combine(kit, "rootfs", "sandboxprobe"));
            }
            string netns = Path.Combine(caseDir, "netns");
            File.WriteAllBytes(netns, []);
            (int rc, string o, string e) = SandboxE2ETests.Run("unshare", ["--net=" + netns, Path.Combine(kit, "rootfs", "sandboxprobe"), "lo-up"], TimeSpan.FromMinutes(1));
            Assert.True(rc == 0, $"making a network namespace: {o}{e}");
            File.WriteAllText(Path.Combine(bundle, "config.json"), c.Spec.Replace("$NETNS", netns, StringComparison.Ordinal).Replace("$BUNDLE", bundle, StringComparison.Ordinal));
            string Norm(string s)
            {
                s = s.Replace(bundle, "$BUNDLE", StringComparison.Ordinal).Replace(root, "$ROOT", StringComparison.Ordinal);
                s = s.Replace(kit, "$KIT", StringComparison.Ordinal).Replace(caseDir, "$CASE", StringComparison.Ordinal);
                return SandboxE2ETests.ApplyRules(s, c.Rules);
            }
            List<string> global = ["--root=" + root, "--platform=" + c.Platform, "--network=" + c.Network, .. c.Flags];
            string? logDir = null;
            if (Environment.GetEnvironmentVariable("GVX_CONTAINER_E2E_DEBUG") is { Length: > 0 })
            {
                logDir = Path.Combine(kit, "logs", "container-" + c.Name);
                Directory.CreateDirectory(logDir);
                global.AddRange(["--debug", "--debug-log=" + logDir + "/"]);
            }
            if (c.Steps.Length > 0)
            {
                RunSteps(c, runsc, runtime, global, caseDir, bundle, Norm);
                passed = true;
                return;
            }
            // runsc gofer pivots the root of its mount namespace: run runsc in
            // a fresh private mount namespace, never in this process's.
            (int exit, string stdout, string stderr) = SandboxE2ETests.Run("unshare",
                ["-m", "--propagation", "private", "--", runsc, .. global, "run", "--bundle=" + bundle, "ct-" + c.Name], TimeSpan.FromMinutes(15), bundle);
            string context = $"case {c.Name}: {runtime} runsc exit {exit}, stderr:\n{stderr}" + (logDir is null ? "" : $"\nlogs in {logDir}");
            Assert.True(c.Stderr == Norm(stderr), context);
            Assert.Equal(c.Stdout, Norm(stdout));
            Assert.True(c.Exit == exit, context);
            passed = true;
        }
        finally
        {
            SandboxE2ETests.RemoveAll(caseDir);
            Record(kit, c.Name, runtime, passed, watch.ElapsedMilliseconds);
        }
    }

    /// <summary>
    /// Runs the runsc commands of a checkpoint case (twin of e2eRunSteps), each
    /// in a fresh private mount namespace with stdout and stderr in files.
    /// </summary>
    private static void RunSteps(Case c, string runsc, string runtime, List<string> global, string caseDir, string bundle, Func<string, string> norm)
    {
        string name = "e2e-" + c.Name;
        var exits = new int[c.Steps.Length];
        for (int i = 0; i < c.Steps.Length; i++)
        {
            string outFile = Path.Combine(caseDir, $"step{i}.out"), errFile = Path.Combine(caseDir, $"step{i}.err");
            if (c.Steps[i].Args[0] == "__wait")
            {
                // Waits until the stdout of an earlier step holds a text:
                // __wait STEP TEXT SECONDS.
                File.WriteAllText(outFile, "");
                File.WriteAllText(errFile, "");
                string earlier = Path.Combine(caseDir, $"step{c.Steps[i].Args[1]}.out");
                var deadline = Stopwatch.StartNew();
                while (deadline.Elapsed < TimeSpan.FromSeconds(int.Parse(c.Steps[i].Args[3], CultureInfo.InvariantCulture))
                    && !File.ReadAllText(earlier).Contains(c.Steps[i].Args[2], StringComparison.Ordinal))
                {
                    Thread.Sleep(100);
                }
                continue;
            }
            if (c.Steps[i].Args[0] == "__sleep")
            {
                File.WriteAllText(outFile, "");
                File.WriteAllText(errFile, "");
                Thread.Sleep(TimeSpan.FromSeconds(int.Parse(c.Steps[i].Args[1], CultureInfo.InvariantCulture)));
                continue;
            }
            List<string> args = [.. global, .. c.Steps[i].Args.Select(a => a.Replace("$NAME", name, StringComparison.Ordinal).Replace("$BUNDLE", bundle, StringComparison.Ordinal))];
            (int exit, string o, string e) = SandboxE2ETests.Run("sh", ["-c", "o=$1; e=$2; shift 2; exec \"$@\" <\"/dev/null\" >\"$o\" 2>\"$e\"", "sh", outFile, errFile,
                "unshare", "-m", "--propagation", "private", "--", runsc, .. args], TimeSpan.FromMinutes(15), bundle);
            Assert.True(o.Length == 0 && e.Length == 0, $"sh: {o}{e}");
            exits[i] = exit;
        }
        for (int i = 0; i < c.Steps.Length; i++)
        {
            string stdout = norm(File.ReadAllText(Path.Combine(caseDir, $"step{i}.out")));
            string stderr = norm(File.ReadAllText(Path.Combine(caseDir, $"step{i}.err")));
            Step want = c.Steps[i];
            string context = $"case {c.Name} step {i} ({string.Join(' ', want.Args)}): {runtime} runsc exit {exits[i]}, stderr:\n{stderr}";
            Assert.True(want.Stderr == stderr, context);
            Assert.True(want.Stdout == stdout, $"{context}\nstdout want:\n{want.Stdout}\ngot:\n{stdout}");
            Assert.True(want.Exit == exits[i], context);
        }
    }

    /// <summary>Appends the case's verdict and wall time to KIT/results/container-test.tsv.</summary>
    private static void Record(string kit, string name, string runtime, bool passed, long ms)
    {
        try
        {
            string dir = Path.Combine(kit, "results");
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "container-test.tsv"),
                string.Create(CultureInfo.InvariantCulture, $"{DateTime.UtcNow:yyyy-MM-ddTHH:mm:ssZ}\t{name}\t{runtime}\t{(passed ? "pass" : "FAIL")}\t{ms}\n"));
        }
        catch (IOException)
        {
        }
    }
}

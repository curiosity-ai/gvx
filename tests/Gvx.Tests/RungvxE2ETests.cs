// Replays tests/golden/rungvxe2e, produced by oracle/golden_rungvxe2e.go: the
// Go rungvx (cmd/rungvx) runs a fixed command sequence against a kit (help,
// an image archive loaded into a layer cache, sandboxes from a static binary
// and from the image, and exec, cp, inspect, and stop against a background
// sandbox). This test runs the C# rungvx (tools/Gvx.Rungvx.Cli) through the
// same sequence on the same kit and compares each step.
//
// The test needs a kit that scripts/rungvx-e2e.sh builds. It skips unless
// GVX_RUNGVX_E2E names the kit, and on hosts where sandboxes cannot run.
// Every rungvx process runs in a fresh private mount namespace (unshare -m).

using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Gvx.Interop;

namespace Gvx.Tests;

[Collection(SandboxE2ECollection.Name)]
[Trait("Category", "Sandbox")]
public sealed class RungvxE2ETests
{
    /// <summary>The variable that names the kit directory.</summary>
    public const string Variable = "GVX_RUNGVX_E2E";

    private sealed record Step(string[] Args, int Exit, string Stdout, string Stderr);

    private static List<Step> Steps()
    {
        var steps = new List<Step>();
        foreach (string line in Golden.Lines("rungvxe2e", "steps.jsonl"))
        {
            using JsonDocument doc = JsonDocument.Parse(line);
            JsonElement e = doc.RootElement;
            steps.Add(new Step(
                [.. e.GetProperty("args").EnumerateArray().Select(static a => a.GetString()!)],
                e.GetProperty("exit").GetInt32(),
                e.GetProperty("stdout").GetString()!,
                e.GetProperty("stderr").GetString()!));
        }
        return steps;
    }

    [Fact]
    public void GoldenHasSteps() => Assert.NotEmpty(Steps());

    [Fact]
    public void MatchesGo()
    {
        string? kit = Environment.GetEnvironmentVariable(Variable);
        Assert.SkipWhen(string.IsNullOrEmpty(kit), $"{Variable} is unset. Run scripts/rungvx-e2e.sh to build the kit and run these tests.");
        Assert.SkipUnless(OperatingSystem.IsLinux() && Posix.Geteuid() == 0, "booting sandboxes needs root on Linux");
        // GVX_RUNGVX_E2E_RUNTIME=go runs the kit's Go rungvx instead, to check the harness itself.
        string runtime = Environment.GetEnvironmentVariable("GVX_RUNGVX_E2E_RUNTIME") is { Length: > 0 } rt ? rt : "cs";
        string rungvx = Path.Combine(kit, runtime, "rungvx");
        Assert.True(File.Exists(rungvx), $"{rungvx} is missing; rerun scripts/rungvx-e2e.sh");
        List<string> failures = Replay(kit, rungvx);
        Assert.True(failures.Count == 0, $"{failures.Count} steps differ ({runtime} rungvx):\n" + string.Join("\n", failures));
    }

    // Runs the golden sequence with rungvx and returns the steps that differ.
    private static List<string> Replay(string kit, string rungvx)
    {
        string Expand(string s) => s.Replace("$KIT", kit, StringComparison.Ordinal);
        string Norm(string s) => s.Replace(kit, "$KIT", StringComparison.Ordinal);
        var failures = new List<string>();
        Process? bg = null;
        Process? registry = null;
        Task<string>? bgOut = null, bgErr = null;
        try
        {
            foreach (Step want in Steps())
            {
                int exit = 0;
                string stdout = "", stderr = "";
                switch (want.Args[0])
                {
                    case "@registry":
                    {
                        // The kit's Go registry (oracle/rungvxregistry) serves the push steps.
                        registry = Process.Start(new ProcessStartInfo(Path.Combine(kit, "registry"), want.Args[1]) { UseShellExecute = false })!;
                        string[] hp = want.Args[1].Split(':');
                        long deadline = Environment.TickCount64 + 30_000;
                        while (true)
                        {
                            try
                            {
                                using var c = new System.Net.Sockets.TcpClient(hp[0], int.Parse(hp[1], System.Globalization.CultureInfo.InvariantCulture));
                                break;
                            }
                            catch (System.Net.Sockets.SocketException) when (Environment.TickCount64 < deadline)
                            {
                                Thread.Sleep(20);
                            }
                        }
                        break;
                    }
                    case "@reset":
                    {
                        string d = Path.Combine(kit, want.Args[1]);
                        if (Directory.Exists(d))
                        {
                            Directory.Delete(d, true);
                        }
                        Directory.CreateDirectory(d);
                        break;
                    }
                    case "@sleep":
                        Thread.Sleep(int.Parse(want.Args[1], System.Globalization.CultureInfo.InvariantCulture));
                        break;
                    case "@cat":
                        try
                        {
                            stdout = File.ReadAllText(Expand(want.Args[1]));
                        }
                        catch (IOException e)
                        {
                            (exit, stderr) = (1, Norm(e.Message));
                        }
                        break;
                    case "@bg":
                    {
                        bg = Start(rungvx, want.Args[1..].Select(Expand), kit);
                        bgOut = bg.StandardOutput.ReadToEndAsync();
                        bgErr = bg.StandardError.ReadToEndAsync();
                        int ci = Array.IndexOf(want.Args, "--control-socket");
                        string sock = Expand(want.Args[ci + 1]);
                        var sw = Stopwatch.StartNew();
                        while (!File.Exists(sock))
                        {
                            Assert.True(sw.Elapsed < TimeSpan.FromMinutes(1) && !bg.HasExited, $"control socket {sock} did not appear; stderr:\n{(bg.HasExited ? bgErr.Result : "")}");
                            Thread.Sleep(20);
                        }
                        break;
                    }
                    case "@wait":
                        Assert.NotNull(bg);
                        if (!bg.WaitForExit(TimeSpan.FromMinutes(2)))
                        {
                            bg.Kill(entireProcessTree: true);
                            Assert.Fail("the background run timed out");
                        }
                        bg.WaitForExit();
                        (exit, stdout, stderr) = (bg.ExitCode, Norm(bgOut!.Result), Norm(bgErr!.Result));
                        bg.Dispose();
                        bg = null;
                        break;
                    default:
                    {
                        using Process p = Start(rungvx, want.Args.Select(Expand), kit);
                        Task<string> o = p.StandardOutput.ReadToEndAsync();
                        Task<string> e = p.StandardError.ReadToEndAsync();
                        if (!p.WaitForExit(TimeSpan.FromMinutes(2)))
                        {
                            p.Kill(entireProcessTree: true);
                            p.WaitForExit();
                            Assert.Fail($"{string.Join(' ', want.Args)} timed out; stderr:\n{e.Result}");
                        }
                        p.WaitForExit();
                        (exit, stdout, stderr) = (p.ExitCode, Norm(o.Result), Norm(e.Result));
                        break;
                    }
                }
                if (exit != want.Exit || stdout != want.Stdout || stderr != want.Stderr)
                {
                    failures.Add($"rungvx {string.Join(' ', want.Args)}\n  exit {exit}, want {want.Exit}\n  stdout:\n{stdout}\n  want stdout:\n{want.Stdout}\n  stderr:\n{stderr}\n  want stderr:\n{want.Stderr}");
                }
            }
        }
        finally
        {
            if (bg is { HasExited: false })
            {
                bg.Kill(entireProcessTree: true);
                bg.WaitForExit();
            }
            if (registry is { HasExited: false })
            {
                registry.Kill();
                registry.WaitForExit();
            }
            registry?.Dispose();
        }
        return failures;
    }

    // rungvx with args in a private mount namespace, an empty stdin pipe, and
    // the environment of the Go step.
    private static Process Start(string rungvx, IEnumerable<string> args, string kit)
    {
        var psi = new ProcessStartInfo("unshare")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            WorkingDirectory = kit,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (string a in (string[])["-m", "--propagation", "private", "--", rungvx, .. args])
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment.Clear();
        psi.Environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin";
        psi.Environment["TZ"] = "UTC";
        psi.Environment["HOME"] = Path.Combine(kit, "home");
        psi.Environment["XDG_RUNTIME_DIR"] = Path.Combine(kit, "run");
        Process p = Process.Start(psi)!;
        p.StandardInput.Close();
        return p;
    }
}

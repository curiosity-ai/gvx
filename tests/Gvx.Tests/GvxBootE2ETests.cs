// Replays tests/golden/gvxboot, produced by oracle/golden_gvxboot.go: the Go
// driver (oracle/gvxbootdriver) boots sandboxes through pkg/gvx and the step
// records their output and exit status. This test runs the C# driver
// (tools/Gvx.SdkBoot.Cli, through Gvx.Sdk) in a child process on the same
// kit and compares.
//
// The test needs a kit that scripts/gvx-boot-e2e.sh builds. It skips unless
// GVX_BOOT_E2E names the kit, and on hosts where sandboxes cannot run. Every
// driver runs in a fresh private mount namespace (unshare -m).

using System.Diagnostics;
using System.Text.Json;
using Gvx.Interop;

namespace Gvx.Tests;

[Collection(SandboxE2ECollection.Name)]
[Trait("Category", "Sandbox")]
public sealed class GvxBootE2ETests
{
    /// <summary>The variable that names the kit directory.</summary>
    public const string Variable = "GVX_BOOT_E2E";

    private sealed record Case(string Name, string[] Args, string[][] Then, string Stdin, int Exit, string Stdout, string Stderr);

    private static IEnumerable<Case> Cases()
    {
        foreach (string line in Golden.Lines("gvxboot", "cases.jsonl"))
        {
            using JsonDocument doc = JsonDocument.Parse(line);
            JsonElement e = doc.RootElement;
            yield return new Case(
                e.GetProperty("name").GetString()!,
                [.. e.GetProperty("args").EnumerateArray().Select(static a => a.GetString()!)],
                e.TryGetProperty("then", out JsonElement th) ? [.. th.EnumerateArray().Select(static r => r.EnumerateArray().Select(static a => a.GetString()!).ToArray())] : [],
                e.TryGetProperty("stdin", out JsonElement si) ? si.GetString()! : "",
                e.GetProperty("exit").GetInt32(),
                e.GetProperty("stdout").GetString()!,
                e.GetProperty("stderr").GetString()!);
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

    [Fact]
    public void GoldenHasCases() => Assert.NotEmpty(Cases());

    [Theory]
    [MemberData(nameof(CaseNames))]
    public void MatchesGo(string name)
    {
        string? kit = Environment.GetEnvironmentVariable(Variable);
        Assert.SkipWhen(string.IsNullOrEmpty(kit), $"{Variable} is unset. Run scripts/gvx-boot-e2e.sh to build the kit and run these tests.");
        Assert.SkipUnless(OperatingSystem.IsLinux() && Posix.Geteuid() == 0, "booting sandboxes needs root on Linux");
        // GVX_BOOT_E2E_RUNTIME=go runs the kit's Go driver instead, to check the harness itself.
        string runtime = Environment.GetEnvironmentVariable("GVX_BOOT_E2E_RUNTIME") is { Length: > 0 } rt ? rt : "cs";
        string driver = Path.Combine(kit, runtime, "gvxbootdriver");
        Assert.True(File.Exists(driver), $"{driver} is missing; rerun scripts/gvx-boot-e2e.sh");
        Case c = Cases().Single(x => x.Name == name);

        // A sandbox must never boot in this process's mount namespace. A case
        // with Then boots again with each further argument list; the outputs
        // concatenate and the exit status is the last one.
        int exit = 0;
        string stdout = "", stderr = "";
        string[][] runs = [c.Args, .. c.Then];
        for (int r = 0; r < runs.Length; r++)
        {
            List<string> args = ["-m", "--propagation", "private", "--", driver, .. runs[r].Select(a => a.Replace("$KIT", kit, StringComparison.Ordinal))];
            (int e1, string o1, string s1) = Run("unshare", args, kit, r == 0 ? c.Stdin : "", TimeSpan.FromMinutes(3));
            exit = e1;
            stdout += o1;
            stderr += s1;
        }
        string Norm(string s) => s.Replace(kit, "$KIT", StringComparison.Ordinal);
        string context = $"case {c.Name}: {runtime} driver exit {exit}, stderr:\n{stderr}";
        Assert.True(c.Stderr == Norm(stderr), $"{context}\nwant stderr:\n{c.Stderr}");
        Assert.True(c.Stdout == Norm(stdout), $"{context}\nstdout want:\n{c.Stdout}\ngot:\n{Norm(stdout)}");
        Assert.True(c.Exit == exit, context);
    }

    private static (int Exit, string Stdout, string Stderr) Run(string file, IEnumerable<string> args, string kit, string stdin, TimeSpan timeout)
    {
        var psi = new ProcessStartInfo(file)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false,
            WorkingDirectory = kit,
        };
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }
        psi.Environment.Clear();
        psi.Environment["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin";
        psi.Environment["TZ"] = "UTC";
        // The layer cache lives below HOME.
        psi.Environment["HOME"] = Path.Combine(kit, "home");
        using Process p = Process.Start(psi)!;
        if (stdin.Length != 0)
        {
            p.StandardInput.Write(stdin);
        }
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
}

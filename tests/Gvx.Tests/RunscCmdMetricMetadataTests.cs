// Replays tests/golden/runsccmd/metric-metadata.txt, which
// oracle/golden_runsccmd.go records from "gvisor_sentry metric-metadata":
// the registration of every metric the Sentry binary creates at start-up.
// The command initializes the process-wide metric set, which happens once
// per process, so it runs in a child of the test binary.

using Gvx.Runsc;
using Gvx.Runsc.Cli;
using GvisorbinariesPkg = Gvx.Runsc.Gvisorbinaries.Gvisorbinaries;

namespace Gvx.Tests;

public sealed class RunscCmdMetricMetadataTests
{
    private const string ChildEnv = "GVX_METRIC_METADATA_CHILD";

    private static bool InChild => Environment.GetEnvironmentVariable(ChildEnv) == "1";

    /// <summary>
    /// Sorts the consecutive top-level "metrics: {" blocks, as
    /// runsccmdSortMetricBlocks in oracle/golden_runsccmd.go does. Go prints
    /// the metrics in map order and the port in registration order.
    /// </summary>
    internal static string SortMetricBlocks(string s)
    {
        var output = new System.Text.StringBuilder();
        var blocks = new List<string>();
        string cur = "";
        void Flush()
        {
            if (cur != "")
            {
                blocks.Add(cur);
                cur = "";
            }
        }
        void Emit()
        {
            blocks.Sort(StringComparer.Ordinal);
            foreach (string b in blocks)
            {
                output.Append(b);
            }
            blocks.Clear();
        }
        int start = 0;
        while (start < s.Length)
        {
            int nl = s.IndexOf('\n', start);
            int end = nl < 0 ? s.Length : nl + 1;
            string l = s[start..end];
            start = end;
            bool top = l[0] != ' ';
            if (top && l.StartsWith("metrics: {", StringComparison.Ordinal))
            {
                Flush();
                cur = l;
            }
            else if (cur != "" && !top)
            {
                cur += l;
            }
            else if (cur != "" && l == "}\n")
            {
                cur += l;
                Flush();
            }
            else
            {
                Flush();
                Emit();
                output.Append(l);
            }
        }
        Flush();
        Emit();
        return output.ToString();
    }

    [Fact]
    public void SortMetricBlocksKeepsOtherLines()
    {
        const string In = "metrics: {\n  name: \"/b\"\n}\nmetrics: {\n  name: \"/a\"\n  fields: {\n    x: 1\n  }\n}\nstages: \"s\"\n\n";
        const string Want = "metrics: {\n  name: \"/a\"\n  fields: {\n    x: 1\n  }\n}\nmetrics: {\n  name: \"/b\"\n}\nstages: \"s\"\n\n";
        Assert.Equal(Want, SortMetricBlocks(In));
    }

    [Fact]
    public void SentryMatchesGo()
    {
        Assert.SkipUnless(InChild, $"runs in its own process through {nameof(SentryInChildProcess)}");
        string exe = Path.Combine(Path.GetDirectoryName(Environment.ProcessPath!)!, "gvisor_sentry");
        string[] osArgs = [exe, "metric-metadata"];
        var stdout = new StringWriter { NewLine = "\n" };
        var stderr = new StringWriter { NewLine = "\n" };
        int exit = GoProcess.RunScoped(osArgs, stdout, stderr, Stream.Null, () =>
        {
            Sentrycli.Main(GvisorbinariesPkg.GvisorSentry, osArgs);
            return -1;
        });
        Assert.Equal("", stderr.ToString());
        Assert.Equal(0, exit);
        string want = File.ReadAllText(Golden.PathOf("runsccmd", "metric-metadata.txt"));
        Assert.Equal(want, SortMetricBlocks(stdout.ToString()));
    }

    [Fact]
    public async Task SentryInChildProcess()
    {
        Assert.SkipWhen(InChild, "this is the child process");
        string dll = typeof(RunscCmdMetricMetadataTests).Assembly.Location;
        string host = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH") is { Length: > 0 } h ? h :
            Path.GetFileNameWithoutExtension(Environment.ProcessPath) == "dotnet" ? Environment.ProcessPath! : "dotnet";
        var psi = new System.Diagnostics.ProcessStartInfo(host) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (string a in (ReadOnlySpan<string>)[dll, "-method", typeof(RunscCmdMetricMetadataTests).FullName + "." + nameof(SentryMatchesGo)])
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
        Assert.True(child.ExitCode == 0 && text.Contains("Total: 1, Errors: 0, Failed: 0, Skipped: 0", StringComparison.Ordinal), $"metric-metadata in the child exited {child.ExitCode}:\n{text}");
    }
}

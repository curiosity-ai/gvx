// Tests the metrics files of runsc/cmd/sentry/sentrycmd/boot.go: the final
// metrics export (exportFinalMetrics) and the file sink of profiling
// metrics. The Prometheus text itself is pinned by the prometheus goldens;
// these tests check the glue: the runsc_ prefix, Go's error texts, and
// os.File's sink semantics.

using Gvx.Metric;
using Gvx.Runsc.Cmd.Sentry.Sentrycmd;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Tests;

public sealed class SentrycmdMetricsTests
{
    private static SafeFileHandle TempFile(out string path)
    {
        path = Path.Combine(Path.GetTempPath(), "ctl-metrics-" + Guid.NewGuid().ToString("N"));
        return File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite);
    }

    [Fact]
    public void FinalMetricsArePrefixedAndClosed()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the sentry runs on Linux");
        var set = new MetricSet(new MetricGoldenTests.Capture());
        Assert.Null(set.NewUint64Metric("/ctl/final", new Uint64Metadata { Cumulative = true, Description = "Final count." }, out Uint64Metric? m));
        SafeFileHandle f = TempFile(out string path);
        try
        {
            Assert.Equal("getting metrics snapshot: metrics are not yet initialized", Boot.ExportFinalMetrics(set, f));
            Assert.True(f.IsClosed);
        }
        finally
        {
            File.Delete(path);
        }

        Assert.Null(set.Initialize());
        m!.IncrementBy(3);
        f = TempFile(out path);
        try
        {
            Assert.Null(Boot.ExportFinalMetrics(set, f));
            Assert.True(f.IsClosed);
            string text = File.ReadAllText(path);
            Assert.Contains("# HELP runsc_ctl_final Final count.\n", text, StringComparison.Ordinal);
            Assert.Contains("# TYPE runsc_ctl_final counter\n", text, StringComparison.Ordinal);
            Assert.Matches(@"(?m)^runsc_ctl_final 3 \d+$", text);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void ProfilingSinkWritesTruncatesAndCloses()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "the sentry runs on Linux");
        SafeFileHandle f = TempFile(out string path);
        try
        {
            int fd = Gvx.Interop.Posix.Dup((int)f.DangerousGetHandle());
            f.Dispose();
            var w = new FdProfilingMetricsWriter(fd);
            w.WriteString("abc");
            w.Write("def"u8);
            Assert.Equal("abcdef", File.ReadAllText(path));
            Assert.Null(w.Truncate(2));
            Assert.Equal("ab", File.ReadAllText(path));
            Assert.Null(w.Close());
            Assert.Equal("close metrics file: file already closed", w.Close()!.Message);
            Assert.Equal("truncate metrics file: file already closed", w.Truncate(0)!.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }
}

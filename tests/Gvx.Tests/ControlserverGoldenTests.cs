// Differential tests for pkg/control/server and the metrics.go, state.go,
// and usage.go parts of pkg/sentry/control/controlapi against
// tests/golden/controlserver (oracle/golden_controlserver.go).

using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Gvx.Errors;
using Gvx.Prometheus;
using Gvx.Sentry.Control.Controlapi;
using Gvx.Unet;
using Gvx.Urpc;
using ControlServer = Gvx.Control.Server;
using UnetSocket = Gvx.Unet.Socket;

namespace Gvx.Tests;

public sealed class ControlserverGoldenTests
{
    private static readonly ControlapiJson J = ControlapiJson.Default;

    private static byte[] Hex(string s) => s == "-" ? [] : Convert.FromHexString(s);

    private static string Text(string hex) => Encoding.UTF8.GetString(Hex(hex));

    private static IEnumerable<string[]> Lines(string file) =>
        Golden.Lines("controlserver", file).Select(l => l.Split(' '));

    private static string ErrText(Exception? e) => e is null ? "-" : Convert.ToHexStringLower(Encoding.UTF8.GetBytes("E" + e.Message));

    private static void RoundTrip<T>(string json, JsonTypeInfo<T> info)
    {
        T v = JsonSerializer.Deserialize(Encoding.UTF8.GetBytes(json), info)!;
        var buf = new GoJsonBuffer();
        Urpc.Urpc.WriteValue(buf, v, info);
        Assert.Equal(json, Encoding.UTF8.GetString(buf.WrittenSpan));
    }

    [Fact]
    public void TypesRoundTripGoJson()
    {
        int n = 0;
        foreach (string[] f in Lines("types.txt"))
        {
            if (f[0] == "const")
            {
                Assert.True(long.Parse(f[1]) == SaveOpts.DefaultSaveRestoreExecTimeout);
                continue;
            }
            string json = Text(f[1]);
            switch (f[0])
            {
                case "SaveOpts":
                    RoundTrip(json, J.SaveOpts);
                    break;
                case "MemoryUsageOpts":
                    RoundTrip(json, J.MemoryUsageOpts);
                    break;
                case "MemoryUsage":
                    RoundTrip(json, J.MemoryUsage);
                    break;
                case "MemoryUsageFileOpts":
                    RoundTrip(json, J.MemoryUsageFileOpts);
                    break;
                case "MemoryUsageFile":
                    RoundTrip(json, J.MemoryUsageFile);
                    break;
                case "MetricsExportOpts":
                    RoundTrip(json, J.MetricsExportOpts);
                    break;
                case "MetricsExportData":
                    RoundTrip(json, J.MetricsExportData);
                    break;
                case "MetricsRegistrationResponse":
                    RoundTrip(json, J.MetricsRegistrationResponse);
                    break;
                default:
                    Assert.Fail(f[0]);
                    break;
            }
            n++;
        }
        Assert.Equal(13, n);
    }

    [Fact]
    public void FilterAndVerifyMatchGo()
    {
        int n = 0;
        foreach (string[] f in Lines("filter.txt"))
        {
            switch (f[0])
            {
                case "filter":
                    var o = new MetricsExportOpts { OnlyMetrics = Text(f[1]) };
                    Assert.Equal(bool.Parse(f[3]), o.FilterFunc()!(new Gvx.Prometheus.Metric { Name = Text(f[2]) }));
                    break;
                case "filtererr":
                    // .NET words regexp syntax errors differently; see docs/port/divergences.md.
                    var e = Assert.Throws<InvalidOperationException>(() => new MetricsExportOpts { OnlyMetrics = Text(f[1]) }.FilterFunc());
                    Assert.StartsWith($"cannot compile regexp {GoText.Quote(Text(f[1]))}: ", e.Message, StringComparison.Ordinal);
                    break;
                case "nofilter":
                    Assert.Null(new MetricsExportOpts().FilterFunc());
                    break;
                case "verify":
                    MetricsExportData data = JsonSerializer.Deserialize(Hex(f[2]), J.MetricsExportData)!;
                    Exception? ve = Record.Exception(() => new MetricsExportOpts { OnlyMetrics = Text(f[1]) }.Verify(data));
                    Assert.Equal(f[3], ErrText(ve));
                    break;
            }
            n++;
        }
        Assert.Equal(7 * 5 + 3 + 1 + 4, n);
    }

    [Fact]
    public void FilterFuncDoesNotAllocate()
    {
        var o = new MetricsExportOpts { OnlyMetrics = "^alloc_(fs|net)_" };
        var m = new Gvx.Prometheus.Metric { Name = "alloc_fs_x" };
        bool hit = false;
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 100; i++)
            {
                hit ^= o.FilterFunc()!(m);
            }
        });
        Assert.Equal(0, bytes);
        Assert.False(hit);
    }

    [Fact]
    public void CreateSocketErrorsMatchGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("procfs paths are Linux-only");
        }
        foreach (string[] f in Lines("server.txt").Where(f => f[0] == "createsocket"))
        {
            Exception? e = Record.Exception(() => ControlServer.CreateSocket(Text(f[1])));
            Assert.Equal(f[2], ErrText(e));
        }
    }

    private static void RegisterEcho(ControlServer s)
    {
        s.Register("controlserverEcho.Echo", (string a) => a == "fail" ? throw new InvalidOperationException("echo failed") : a + "!", J.String, J.String, () => "");
        s.Register("controlserverEcho.Count", (long[]? a) => (long)(a?.Length ?? 0), J.Int64Array, J.Int64, () => null);
    }

    private static UnetSocket Connect(SafeHandleDir dir)
    {
        Assert.Equal(Errno.NOERRNO, UnetSocket.Connect($"/proc/self/fd/{dir.Fd}/control.sock", false, out UnetSocket? s));
        return s!;
    }

    private sealed class SafeHandleDir(string path) : IDisposable
    {
        private readonly int _fd = Gvx.Interop.Posix.Open(Encoding.UTF8.GetBytes(path + "\0"), 0, 0);

        public int Fd => _fd;

        public void Dispose() => Gvx.Interop.Posix.Close(_fd);
    }

    [Fact]
    public void ServerRepliesMatchGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("procfs paths and fd passing are Linux-only");
        }
        string tmp = Directory.CreateTempSubdirectory("gvx-controlserver").FullName;
        try
        {
            string longDir = Path.Combine(tmp, new string('d', 100));
            Directory.CreateDirectory(longDir);
            ControlServer srv = ControlServer.Create(Path.Combine(longDir, "control.sock"));
            Assert.True(srv.FD() >= 0);
            RegisterEcho(srv);
            srv.StartServing();
            using var dir = new SafeHandleDir(longDir);
            UnetSocket c = Connect(dir);
            int calls = 0;
            foreach (string[] f in Lines("server.txt"))
            {
                switch (f[0])
                {
                    case "call":
                        ControlGoldenTests.WriteMessage(c, Hex(f[2]), 0);
                        (byte[]? got, int fds) = ControlGoldenTests.ReadMessage(c);
                        Assert.Equal(0, fds);
                        Assert.Equal(Text(f[3]), Encoding.UTF8.GetString(got!));
                        calls++;
                        break;
                    case "reset":
                        srv.ResetServer();
                        c.Close();
                        c = Connect(dir);
                        break;
                    case "register":
                        RegisterEcho(srv);
                        break;
                }
            }
            Assert.Equal(6, calls);
            c.Close();
            srv.Stop(1_000_000_000);
        }
        finally
        {
            Directory.Delete(tmp, true);
        }
    }

    [Fact]
    public void MemoryUsageRecordFetch()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("memfd is Linux-only");
        }
        string path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, BitConverter.GetBytes(12345UL));
            using var usage = File.OpenHandle(path);
            using var platform = File.OpenHandle(path);
            using var rec = MemoryUsageRecord.NewMemoryUsageRecord(usage, platform);
            (ulong mapped, ulong unknown, ulong total) = rec.Fetch();
            Assert.Equal(12345UL, mapped);
            Assert.Equal(mapped + unknown, total);
            Assert.Equal(0UL, unknown % 512);
        }
        finally
        {
            File.Delete(path);
        }
    }
}

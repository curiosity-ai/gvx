// Behavior tests of the Unix log and the pinned paths of internal/gvxshim,
// after log_unix_test.go and platform_unix_test.go. The process lifecycle
// is pinned by GvxshimProcGoldenTests; these cover the log FIFO paths that
// the shim's own requests never reach.

using System.Diagnostics;
using Gvx.Internal.Gvxshim;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Tests;

public sealed class GvxshimHostTests
{
    private static HostPaths Fixture(out string tmp)
    {
        tmp = Directory.CreateTempSubdirectory("gvxshim2-").FullName;
        string bundle = Platform.CanonicalBundle(tmp);
        var id = new InstanceIdentity { Owner = Platform.CurrentOwner(), Namespace = "platform-tests", ID = "instance", Bundle = bundle };
        id.ContainerdAddress = Gvxshim.PlatformAddresses(id, "test-containerd", false).Task;
        using ShimContext ctx = ShimContext.WithTimeout(ShimContext.Background, TimeSpan.FromSeconds(30));
        return Platform.OpenPaths(ctx, id, create: true);
    }

    private static void Mkfifo(string path) =>
        Assert.Equal(0, Posix.Mknodat(-100, GoOs.CString(path), 0x1000 | 0x180, 0));

    [Fact]
    public void LogUsesContainerdFIFO()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host");
        HostPaths paths = Fixture(out string tmp);
        try
        {
            string fifo = Path.Combine(paths.Identity.Bundle, "log");
            Mkfifo(fifo);
            int reader = Posix.Open(GoOs.CString(fifo), 0x800 | 0x80000 /* O_RDONLY|O_NONBLOCK|O_CLOEXEC */, 0);
            Assert.True(reader >= 0);
            try
            {
                (GoFile diag, OwnedEntry r) = Platform.CreateDiagnostics(paths);
                diag.Dispose();
                LogOutput output = UnixLogSink.OpenLog(TestContext.Current.CancellationToken, paths, r, TimeSpan.FromSeconds(1));
                const string message = "containerd log record\n";
                Assert.Equal(message.Length, output.Writer.Write(System.Text.Encoding.UTF8.GetBytes(message)));
                byte[] data = new byte[message.Length];
                var sw = Stopwatch.StartNew();
                int offset = 0;
                while (offset < data.Length)
                {
                    Assert.True(sw.Elapsed < TimeSpan.FromSeconds(5), "containerd FIFO record was not delivered");
                    long n = Posix.Read(reader, data.AsSpan(offset));
                    if (n > 0)
                    {
                        offset += (int)n;
                        continue;
                    }
                    Thread.Sleep(5);
                }
                Assert.Equal(message, System.Text.Encoding.UTF8.GetString(data));
                using ShimContext ctx = ShimContext.WithTimeout(ShimContext.Background, TimeSpan.FromSeconds(5));
                Assert.Null(output.Close(ctx));
                Assert.True(GoOs.TryStat(fifo, out _) == Gvx.Errors.Errno.NOERRNO, "containerd FIFO removed");
            }
            finally
            {
                Posix.Close(reader);
            }
        }
        finally
        {
            paths.Close();
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void LogWithoutReaderWritesDiagnostics()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host");
        HostPaths paths = Fixture(out string tmp);
        try
        {
            Mkfifo(Path.Combine(paths.Identity.Bundle, "log"));
            (GoFile diag, OwnedEntry r) = Platform.CreateDiagnostics(paths);
            diag.Dispose();
            LogOutput output = UnixLogSink.OpenLog(TestContext.Current.CancellationToken, paths, r, TimeSpan.FromSeconds(1));
            output.Writer.Write("fallback"u8);
            using ShimContext ctx = ShimContext.WithTimeout(ShimContext.Background, TimeSpan.FromSeconds(5));
            // Close stops the worker; give it the record first.
            var sw = Stopwatch.StartNew();
            string path = Path.Combine(paths.Identity.Bundle, ".gvx-shim", "diagnostics.log");
            while (new FileInfo(path).Length == 0 && sw.Elapsed < TimeSpan.FromSeconds(5))
            {
                Thread.Sleep(5);
            }
            Assert.Null(output.Close(ctx));
            Assert.Equal("fallback", File.ReadAllText(path));
        }
        finally
        {
            paths.Close();
            Directory.Delete(tmp, recursive: true);
        }
    }

    [Fact]
    public void ReplyObserverDoesNotAllocate()
    {
        var state = new ControlState(DateTime.UtcNow.AddHours(1), TimeSpan.FromSeconds(5));
        var observer = new TaskFrameObserver(state);
        // A response frame with a 6-byte body, split across two writes.
        byte[] frame = [0, 0, 0, 6, 0, 0, 0, 1, 2, 0, 1, 2, 3, 4, 5, 6];
        long bytes = Alloc.Min(() =>
        {
            for (int i = 0; i < 64; i++)
            {
                if (observer.Observe(frame.AsSpan(0, 7)) is not null || observer.Observe(frame.AsSpan(7)) is not null)
                {
                    throw new InvalidOperationException("frame rejected");
                }
            }
        });
        Assert.Equal(0, bytes);
    }

    [Fact]
    public void PinnedDirectoryReplacementIsRejected()
    {
        Assert.SkipUnless(OperatingSystem.IsLinux(), "Linux host");
        HostPaths paths = Fixture(out string tmp);
        try
        {
            string state = Path.Combine(paths.Identity.Bundle, ".gvx-shim");
            Directory.Move(state, state + "-saved");
            Directory.CreateDirectory(state);
            Assert.Equal(0, Posix.ChmodPath(GoOs.CString(state), 0x1c0));
            var e = Assert.ThrowsAny<RunscException>(() => paths.Revalidate(paths.Snapshot));
            Assert.True(JoinError.Is(e, ShimErrors.PathChanged), e.Message);
        }
        finally
        {
            paths.Close();
            Directory.Delete(tmp, recursive: true);
        }
    }
}

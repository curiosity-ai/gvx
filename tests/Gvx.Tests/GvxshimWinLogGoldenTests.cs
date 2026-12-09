// Replays tests/golden/gvxshim/winlog.txt, written by the log_windows.go
// shadow build of oracle/golden_gvxshim.go: the Windows log sink served over
// a Unix socket listener. WinLogSink takes the same listener through the
// IShimListener seam, so the reader rules run here as in Go.

using System.Net.Sockets;
using System.Text;
using Gvx.Internal.Gvxshim;
using Gvx.Interop;
using Gvx.Runsc;

namespace Gvx.Tests;

public sealed class GvxshimWinLogGoldenTests
{
    private static string Err(Exception? e) => e is null ? "<nil>" : e.Message;

    private static (int N, Exception? Err) Write(WinLogSink s, ReadOnlySpan<byte> data)
    {
        try
        {
            return (s.Write(data), null);
        }
        catch (Exception e) when (e is RunscException or IOException)
        {
            return (0, e);
        }
    }

    private static void WaitFor(WinLogSink s, bool want)
    {
        while (s.Connected != want)
        {
            Thread.Sleep(1);
        }
    }

    private static Socket Dial(string path)
    {
        var c = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        c.Connect(new UnixDomainSocketEndPoint(path));
        return c;
    }

    // Go: io.ReadFull, reporting the error text.
    private static string ReadFull(Socket c, byte[] buf)
    {
        int n = 0;
        while (n < buf.Length)
        {
            int r = c.Receive(buf.AsSpan(n));
            if (r == 0)
            {
                return n == 0 ? "EOF" : "unexpected EOF";
            }
            n += r;
        }
        return "<nil>";
    }

    private static string Q(ReadOnlySpan<byte> b) => GoText.Quote(Encoding.Latin1.GetString(b));

    [Fact]
    public void WinLogSinkMatchesGo()
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("the replay serves a Unix socket listener");
        }
        string dir = Directory.CreateTempSubdirectory("gvxshimwinlog").FullName;
        var lines = new List<string>();
        try
        {
            string sock = Path.Combine(dir, "log.sock");
            Assert.Equal(0, UnixSocket.Socket(false, out int fd));
            Assert.Equal(0, UnixSocket.Bind(fd, sock));
            Assert.Equal(0, UnixSocket.Listen(fd, 32));
            string diagPath = Path.Combine(dir, "diagnostics.log");
            var diag = new FileStream(diagPath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite, bufferSize: 0);
            var s = new WinLogSink(new PollListener(fd), diag, TimeSpan.FromMilliseconds(200));

            (int n, Exception? err) = Write(s, "first\n"u8);
            lines.Add($"write unconnected {n} {Err(err)}");

            using Socket c1 = Dial(sock);
            WaitFor(s, true);
            (n, err) = Write(s, "to reader\n"u8);
            byte[] buf = new byte[10];
            string rerr = ReadFull(c1, buf);
            lines.Add($"write connected {n} {Err(err)} {rerr} {Q(buf)}");

            using (Socket c2 = Dial(sock))
            {
                lines.Add($"second reader eof {(c2.Receive(new byte[1]) == 0 ? "true" : "false")}");
            }

            byte[] big = new byte[8 << 20];
            big.AsSpan().Fill((byte)'x');
            (n, err) = Write(s, big);
            lines.Add($"write stalled {n} {Err(err)} connected={(s.Connected ? "true" : "false")}");
            byte[] sink = new byte[1 << 16];
            while (c1.Receive(sink) > 0)
            {
            }
            lines.Add("stalled reader drained <nil>");

            Socket c3 = Dial(sock);
            WaitFor(s, true);
            c3.Dispose();
            WaitFor(s, false);
            (n, err) = Write(s, "after reader\n"u8);
            lines.Add($"write after reader {n} {Err(err)}");

            using (Socket c4 = Dial(sock))
            {
                WaitFor(s, true);
                c4.Send([1]);
                WaitFor(s, false);
                lines.Add($"unexpected byte <nil> eof={(c4.Receive(new byte[1]) == 0 ? "true" : "false")}");
            }

            lines.Add($"close {Err(Platform.Try(s.Close))}");
            lines.Add($"close again {Err(Platform.Try(s.Close))}");
            (n, err) = Write(s, "closed\n"u8);
            lines.Add($"write closed {n} {Err(err)}");
            bool dialFailed;
            try
            {
                Dial(sock).Dispose();
                dialFailed = false;
            }
            catch (SocketException)
            {
                dialFailed = true;
            }
            lines.Add($"dial closed {(dialFailed ? "true" : "false")}");

            byte[] b = File.ReadAllBytes(diagPath);
            lines.Add($"diagnostics {b.Length} {Q(b.AsSpan(0, 6))} {Q(b.AsSpan(b.Length - 13))}");
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
        Assert.Equal(Golden.Lines("gvxshim", "winlog.txt"), lines);
    }
}

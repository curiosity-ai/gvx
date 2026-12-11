// Differential tests for runsc/boot/portforward against
// tests/golden/portforward (oracle/golden_portforward.go), plus live tests
// of the host connection.

using System.Net;
using System.Net.Sockets;
using Gvx.Errors;
using Gvx.Runsc.Boot.Portforward;
using NetSocket = System.Net.Sockets.Socket;

namespace Gvx.Tests;

public sealed class PortforwardGoldenTests
{
    /// <summary>The C# twin of portforwardConn in oracle/golden_portforward.go.</summary>
    private sealed class ScriptedConn(string name) : IProxyConn
    {
        private readonly Lock _mu = new();
        public readonly Queue<string> Reads = new();
        public readonly Queue<int> Caps = new();
        public readonly List<string> Writes = [];
        public readonly List<byte> Data = [];
        public int Closes;
        private byte _next;

        public string Name() => name;

        public Errno Read(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n)
        {
            n = 0;
            string? r;
            lock (_mu)
            {
                Reads.TryDequeue(out r);
            }
            if (r is null)
            {
                // Wait outside the lock: the other copy thread writes here.
                if (name == "to")
                {
                    cancel.Wait(new Gvx.Sync.Notification(), token);
                }
                return GoErr.EOF;
            }
            if (r == "x")
            {
                return Errno.EIO;
            }
            n = int.Parse(r);
            for (int i = 0; i < n; i++)
            {
                buf[offset + i] = _next++;
            }
            return Errno.NOERRNO;
        }

        public Errno Write(IContext ctx, byte[] buf, int offset, int count, CancelSignal cancel, CancellationToken token, out int n)
        {
            lock (_mu)
            {
                int m = count;
                if (Caps.TryDequeue(out int cp))
                {
                    if (cp < 0)
                    {
                        Writes.Add($"{count}:err");
                        n = 0;
                        return Errno.EIO;
                    }
                    m = Math.Min(m, cp);
                }
                Writes.Add($"{count}:{m}");
                Data.AddRange(buf.AsSpan(offset, m));
                n = m;
                return Errno.NOERRNO;
            }
        }

        public void Close(IContext ctx)
        {
            lock (_mu)
            {
                Closes++;
            }
        }
    }

    [Fact]
    public void ProxyMatchesGo()
    {
        int n = 0;
        foreach (string line in Golden.Lines("portforward", "proxy.txt"))
        {
            string[] f = line.Split(' ');
            var from = new ScriptedConn("from");
            var to = new ScriptedConn("to");
            if (f[1] != "-")
            {
                foreach (string r in f[1].Split(','))
                {
                    from.Reads.Enqueue(r);
                }
            }
            if (f[2] != "-")
            {
                foreach (string c in f[2].Split(','))
                {
                    to.Caps.Enqueue(int.Parse(c));
                }
            }
            var p = new Proxy(new ProxyPair { To = to, From = from }, "cid");
            using var done = new ManualResetEventSlim();
            p.AddCleanup(done.Set);
            p.Start(Context.Background(), TestContext.Current.CancellationToken);
            Assert.True(done.Wait(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken), $"proxy did not finish: {line}");
            p.Close();
            Assert.Equal(f[3], to.Writes.Count == 0 ? "-" : string.Join(",", to.Writes));
            Assert.Equal(f[4], to.Data.Count == 0 ? "-" : Convert.ToHexStringLower([.. to.Data]));
            Assert.Equal(int.Parse(f[5]), to.Closes);
            Assert.Equal(int.Parse(f[6]), from.Closes);
            n++;
        }
        Assert.Equal(7, n);
    }

    [Fact]
    public void DoCopyErrorText()
    {
        var from = new ScriptedConn("from");
        from.Reads.Enqueue("4");
        var to = new ScriptedConn("to");
        to.Caps.Enqueue(0);
        byte[] buf = new byte[Proxy.BufferSize];
        Errno e = Proxy.DoCopy(Context.Background(), to, from, buf, new CancelSignal(), TestContext.Current.CancellationToken, out string? err);
        Assert.Equal(GoErr.ShortWrite, e);
        Assert.Equal("failed to write to \"to\": err short write", err);
        e = Proxy.DoCopy(Context.Background(), to, from, buf, new CancelSignal(), TestContext.Current.CancellationToken, out err);
        Assert.Equal(GoErr.EOF, e);
        Assert.Equal("failed to read from \"from\": err EOF", err);
    }

    [Fact]
    public void HostInetConnForwardsBothWays()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("SOCK_NONBLOCK and the fd notifier are Linux-only here");
        }
        using var listener = new NetSocket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(1);
        ushort port = (ushort)((IPEndPoint)listener.LocalEndPoint!).Port;
        IProxyConn conn = Portforward.NewHostInetConn(port);
        Assert.Equal($"localhost:port:{port}", conn.Name());
        using NetSocket peer = listener.Accept();
        var cancel = new CancelSignal();
        byte[] msg = "hello"u8.ToArray();
        Assert.Equal(Errno.NOERRNO, conn.Write(Context.Background(), msg, 0, msg.Length, cancel, TestContext.Current.CancellationToken, out int w));
        Assert.Equal(5, w);
        byte[] got = new byte[5];
        Assert.Equal(5, peer.Receive(got));
        Assert.Equal(msg, got);
        // A read with no data waits until the peer writes.
        var t = new Thread(() =>
        {
            Thread.Sleep(50);
            peer.Send("world!"u8.ToArray());
        });
        t.Start();
        byte[] rb = new byte[16];
        Assert.Equal(Errno.NOERRNO, conn.Read(Context.Background(), rb, 2, 10, cancel, TestContext.Current.CancellationToken, out int r));
        t.Join();
        Assert.Equal("world!"u8.ToArray(), rb.AsSpan(2, r).ToArray());
        // A cancel signal ends a blocked read with EOF.
        new Thread(() =>
        {
            Thread.Sleep(50);
            cancel.Close();
        }).Start();
        Assert.Equal(GoErr.EOF, conn.Read(Context.Background(), rb, 0, rb.Length, cancel, TestContext.Current.CancellationToken, out _));
        conn.Close(Context.Background());
        conn.Close(Context.Background());
    }

    [Fact]
    public void HostInetConnRefused()
    {
        if (!OperatingSystem.IsLinux())
        {
            Assert.Skip("Linux errno text");
        }
        using var l = new NetSocket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        l.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        ushort port = (ushort)((IPEndPoint)l.LocalEndPoint!).Port;
        l.Close();
        var e = Assert.Throws<PortforwardException>(() => Portforward.NewHostInetConn(port));
        Assert.EndsWith(": connection refused", e.Message, StringComparison.Ordinal);
    }
}

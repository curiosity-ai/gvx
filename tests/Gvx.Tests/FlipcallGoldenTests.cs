using System.Globalization;
using Gvx.Errors;
using Gvx.Flipcall;
using Gvx.Interop;
using FC = Gvx.Flipcall.Flipcall;

namespace Gvx.Tests;

/// <summary>Differential tests for pkg/flipcall (oracle/golden_flipcall.go).</summary>
public class FlipcallGoldenTests
{
    private static string[] Lines => Golden.Lines("flipcall", "exchange.txt");

    [Fact]
    public void AllocatorMatchesGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        Assert.Null(PacketWindowAllocator.New(out var pwa));
        try
        {
            foreach (var f in Lines.Select(l => l.Split(' ', 3)))
            {
                switch (f[0])
                {
                    case "alloc":
                        var err = pwa!.Allocate(long.Parse(f[1], CultureInfo.InvariantCulture), out var d);
                        if (err is not null)
                        {
                            Assert.Equal(f[2], "err " + err.Message);
                            break;
                        }
                        long size = Posix.Lseek(pwa.FD, 0, 2);
                        Assert.Equal(f[2], $"{d.Offset} {d.Length} {size}");
                        break;
                    case "len":
                        Assert.Equal(long.Parse(f[2], CultureInfo.InvariantCulture), FC.PacketWindowLengthForDataCap(uint.Parse(f[1], CultureInfo.InvariantCulture)));
                        break;
                    case "init" when f[1] != "side":
                        var e = Endpoint.NewEndpoint(EndpointSide.ClientSide, new PacketWindowDescriptor(pwa!.FD, 0, long.Parse(f[1], CultureInfo.InvariantCulture)), out _);
                        Assert.Equal(f[2], e!.Message);
                        break;
                    case "init":
                        Assert.Equal(f[2], Endpoint.NewEndpoint((EndpointSide)7, new PacketWindowDescriptor(pwa!.FD, 0, 4096), out _)!.Message);
                        break;
                }
            }
        }
        finally
        {
            pwa!.Destroy();
        }
    }

    [Fact]
    public void ExchangeMatchesGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var snaps = Lines.Where(l => l.StartsWith("snap ", StringComparison.Ordinal))
            .Select(l => l.Split(' ')).ToDictionary(f => f[1], f => Convert.FromHexString(f[2]));
        Assert.Null(PacketWindowAllocator.New(out var pwa));
        Assert.Null(pwa!.Allocate(FC.PacketWindowLengthForDataCap(512), out var desc));
        Assert.Null(Endpoint.NewEndpoint(EndpointSide.ClientSide, desc, out var client));
        Assert.Null(Endpoint.NewEndpoint(EndpointSide.ServerSide, desc, out var server));
        var got = new Dictionary<string, byte[]>();
        void Snap(string step, uint n)
        {
            var b = new byte[FC.PacketHeaderBytes + n];
            Assert.Equal(b.Length, (int)Posix.Pread(pwa.FD, b, desc.Offset));
            lock (got)
            {
                got[step] = b;
            }
        }
        // Each side writes the payload the peer's next snapshot shows.
        uint Put(Endpoint ep, string peerStep)
        {
            var p = snaps[peerStep].AsSpan(FC.PacketHeaderBytes);
            p.CopyTo(ep.Data);
            return (uint)p.Length;
        }
        int[] sizes = [0, 1, 17, 512, 300];
        GoError? serverErr = null;
        uint last = 0;
        var t = new Thread(() =>
        {
            serverErr = server!.RecvFirst(out uint n);
            if (serverErr is not null)
            {
                return;
            }
            Snap("server-recv-0", n);
            for (int i = 1; i < sizes.Length; i++)
            {
                serverErr = server.SendRecv(Put(server, $"client-recv-{i}"), out n);
                if (serverErr is not null)
                {
                    return;
                }
                Snap($"server-recv-{i}", n);
            }
            serverErr = server.SendRecv(Put(server, "client-recv-5"), out last);
        });
        t.Start();
        Assert.Null(client!.Connect());
        Snap("client-connected", 3);
        uint len = Put(client, "server-recv-0");
        for (int i = 1; i <= sizes.Length; i++)
        {
            Assert.Null(client.SendRecv(len, out uint n));
            Snap($"client-recv-{i}", n);
            if (i < sizes.Length)
            {
                len = Put(client, $"server-recv-{i}");
            }
        }
        Assert.Null(client.SendLast(Put(client, "server-last")));
        t.Join();
        Assert.Null(serverErr);
        Snap("server-last", last);
        server!.Shutdown();
        Snap("shutdown", 0);
        Assert.Same(ShutdownError.Instance, server.SendRecv(0, out _));
        foreach (var (k, v) in snaps)
        {
            Assert.Equal(Convert.ToHexStringLower(v), Convert.ToHexStringLower(got[k]));
        }
        client.Destroy();
        server.Destroy();
        pwa.Destroy();
    }

    [Fact]
    public void ShutdownWakesBlockedPeer()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        Assert.Null(PacketWindowAllocator.New(out var pwa));
        Assert.Null(pwa!.Allocate(4096, out var desc));
        Assert.Null(Endpoint.NewEndpoint(EndpointSide.ClientSide, desc, out var client));
        Assert.Null(Endpoint.NewEndpoint(EndpointSide.ServerSide, desc, out var server));
        GoError? err = null;
        var t = new Thread(() => err = server!.RecvFirst(out _));
        t.Start();
        Thread.Sleep(50);
        server!.Shutdown();
        t.Join();
        Assert.Same(ShutdownError.Instance, err);
        Assert.Same(ShutdownError.Instance, client!.Connect());
        Assert.True(Endpoint.IsJsonObject("{\"a\":[1]} trailing"u8, out _));
        Assert.False(Endpoint.IsJsonObject("[]"u8, out _));
        Assert.False(Endpoint.IsJsonObject(""u8, out var eof));
        Assert.Equal("EOF", eof);
        client.Destroy();
        server.Destroy();
        pwa.Destroy();
    }
}

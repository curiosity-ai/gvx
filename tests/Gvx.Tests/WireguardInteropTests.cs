// Interoperability tests: the C# WireGuard endpoint (Gvx.Netbackend over
// Gvx.Wireguard and the C# netstack) against a wireguard-go peer with the Go
// netstack (oracle/wgpeer), over loopback UDP. Handshakes run in both
// directions, then ICMP, TCP, UDP, and HTTP traffic crosses the tunnel, and
// the C# side rekeys after the time and message limits on an offset clock.
// The oracle's host golden run builds wgpeer into GVX_HOST_GOLDEN.

using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Gvx.Netbackend;
using Gvx.Tcpip;
using Gvx.Tcpip.Adapters.Gonet;
using Gvx.Tcpip.Network.Ipv4;
using Gvx.Wireguard;
using X25519 = Gvx.Wireguard.Crypto.X25519;
using NetStack = Gvx.Tcpip.Stack.Stack;
using WgDevice = Gvx.Wireguard.Device;

namespace Gvx.Tests;

[Trait("Category", HostGolden.Category)]
public sealed class WireguardInteropTests
{
    /// <summary>The system clock shifted by an offset that tests advance.</summary>
    private sealed class OffsetClock : Gvx.Wireguard.IClock
    {
        public long Offset;

        public long Now() => SystemClock.Instance.Now() + Volatile.Read(ref Offset);

        public long WallUnixNanos() => SystemClock.Instance.WallUnixNanos() + Volatile.Read(ref Offset);

        public IClockTimer NewTimer(Action f) => SystemClock.Instance.NewTimer(f);

        public uint Jitter(uint n) => SystemClock.Instance.Jitter(n);
    }

    private sealed class GoPeer : IDisposable
    {
        public required Process Proc;
        public int Port;
        public string Pub = "";
        public readonly List<string> Lines = [];

        public string WaitLine(string prefix, int timeoutMs = 30000)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                lock (Lines)
                {
                    foreach (string l in Lines)
                    {
                        if (l.StartsWith(prefix, StringComparison.Ordinal))
                        {
                            return l;
                        }
                    }
                }
                Thread.Sleep(20);
            }
            throw new TimeoutException($"wgpeer printed no {prefix} line; got: {string.Join(" | ", Lines)}");
        }

        public void Dispose()
        {
            try
            {
                Proc.StandardInput.Close();
                if (!Proc.WaitForExit(5000))
                {
                    Proc.Kill();
                }
            }
            catch (InvalidOperationException)
            {
            }
            Proc.Dispose();
            if (Environment.GetEnvironmentVariable("GVX_WG_DEBUG") is { Length: > 0 } dbg)
            {
                lock (Lines)
                {
                    File.AppendAllLines(dbg, Lines.Select(l => "GO " + l));
                }
            }
        }
    }

    private static string PeerBinary()
    {
        string? dir = Environment.GetEnvironmentVariable(HostGolden.Variable);
        Assert.SkipWhen(string.IsNullOrEmpty(dir), $"{HostGolden.Variable} is unset; oracle/hostgolden builds wgpeer there");
        string bin = Path.Combine(dir!, OperatingSystem.IsWindows() ? "wgpeer.exe" : "wgpeer");
        Assert.SkipUnless(File.Exists(bin), $"{bin} is missing; rerun oracle/hostgolden");
        return bin;
    }

    private static (byte[] Priv, byte[] Pub) NewKey()
    {
        byte[] priv = RandomNumberGenerator.GetBytes(32);
        priv[0] &= 248;
        priv[31] = (byte)((priv[31] & 127) | 64);
        byte[] pub = new byte[32];
        X25519.ScalarBaseMult(pub, priv);
        return (priv, pub);
    }

    private static GoPeer StartPeer(params string[] args)
    {
        var psi = new ProcessStartInfo(PeerBinary())
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        if (Environment.GetEnvironmentVariable("GVX_WG_DEBUG") is { Length: > 0 })
        {
            psi.ArgumentList.Add("-v");
        }
        foreach (string a in args)
        {
            psi.ArgumentList.Add(a);
        }
        var p = new GoPeer { Proc = Process.Start(psi)! };
        p.Proc.OutputDataReceived += (_, e) =>
        {
            if (e.Data is { } d)
            {
                lock (p.Lines)
                {
                    p.Lines.Add(d);
                }
            }
        };
        p.Proc.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is { } d)
            {
                lock (p.Lines)
                {
                    p.Lines.Add("stderr: " + d);
                }
            }
        };
        p.Proc.BeginOutputReadLine();
        p.Proc.BeginErrorReadLine();
        string ready = p.WaitLine("ready ");
        foreach (string f in ready.Split(' '))
        {
            if (f.StartsWith("port=", StringComparison.Ordinal))
            {
                p.Port = int.Parse(f[5..]);
            }
            else if (f.StartsWith("pub=", StringComparison.Ordinal))
            {
                p.Pub = f[4..];
            }
        }
        return p;
    }

    private static WireGuardEndpoint NewEndpoint(byte[] priv, string peerPub, string peerEndpoint, OffsetClock clock)
    {
        var cfg = new WireGuardConfig
        {
            PrivateKey = priv,
            PeerPublicKey = Convert.FromHexString(peerPub),
            PeerEndpoint = peerEndpoint,
            GuestIPv4 = GoNetip.ParsePrefix("10.0.2.15/24"),
            AllowedIPs = [GoNetip.ParsePrefix("10.0.2.0/24")],
            ListenUDPAddr = "127.0.0.1:0",
            HostDNSServers = ["127.0.0.1:53"],
            DebugLogger = Environment.GetEnvironmentVariable("GVX_WG_DEBUG") is { Length: > 0 } dbg ? s => File.AppendAllText(dbg, s + "\n") : null,
            Logger = Environment.GetEnvironmentVariable("GVX_WG_DEBUG") is { Length: > 0 } dbg2 ? s => File.AppendAllText(dbg2, "ERR " + s + "\n") : null,
        };
        Assert.Null(WireGuardEndpoint.NewWireGuardEndpoint(cfg, out WireGuardEndpoint? ep));
        ep!.DeviceOptionsForTest = new DeviceOptions { Clock = clock };
        return ep;
    }

    private static FullAddress Peer(ushort port) => new() { Addr = Address.AddrFrom4([10, 0, 2, 2]), Port = port };

    private static string Echo(NetStack s, string msg)
    {
        using TcpConn c = Gonet.DialTCP(s, Peer(7), Ipv4.ProtocolNumber);
        c.SetDeadline(DateTime.UtcNow.AddSeconds(15));
        byte[] b = Encoding.ASCII.GetBytes(msg);
        c.Write(b);
        byte[] got = new byte[b.Length];
        c.ReadExactly(got);
        return Encoding.ASCII.GetString(got);
    }

    private static void HttpBytes(NetStack s, int n)
    {
        using TcpConn c = Gonet.DialTCP(s, Peer(80), Ipv4.ProtocolNumber);
        c.SetDeadline(DateTime.UtcNow.AddSeconds(30));
        c.Write(Encoding.ASCII.GetBytes($"GET /bytes?n={n} HTTP/1.0\r\nHost: wgpeer\r\n\r\n"));
        using var ms = new MemoryStream();
        c.CopyTo(ms);
        byte[] all = ms.ToArray();
        int body = all.AsSpan().IndexOf("\r\n\r\n"u8) + 4;
        Assert.StartsWith("HTTP/1.0 200 OK", Encoding.ASCII.GetString(all, 0, 15));
        Assert.Equal(n, all.Length - body);
        for (int i = 0; i < n; i++)
        {
            if (all[body + i] != (byte)(((i * 7) + 3) % 251))
            {
                Assert.Fail($"byte {i} differs");
            }
        }
    }

    private static void UdpEcho(NetStack s)
    {
        using UdpConn u = Gonet.DialUDP(s, null, Peer(7), Ipv4.ProtocolNumber);
        byte[] got = new byte[64];
        for (int i = 0; i < 20; i++)
        {
            u.Write("udp-echo"u8.ToArray());
            u.SetReadDeadline(DateTime.UtcNow.AddMilliseconds(500));
            try
            {
                int n = u.Read(got);
                Assert.Equal("udp-echo", Encoding.ASCII.GetString(got, 0, n));
                return;
            }
            catch (Exception e) when (e is TimeoutException or IOException or GonetException)
            {
            }
        }
        Assert.Fail("no UDP echo");
    }

    // An ICMP echo to the Go peer's tunnel address; polls for the reply.
    private static void Ping(NetStack s)
    {
        var wq = new Gvx.Waiter.Queue();
        Assert.Null(s.NewEndpoint(Gvx.Tcpip.Transport.Icmp.Icmp.ProtocolNumber4, Ipv4.ProtocolNumber, wq, out Gvx.Tcpip.IEndpoint? ep));
        try
        {
            byte[] echo = new byte[Gvx.Tcpip.Header.Header.ICMPv4MinimumSize + 4];
            var ih = new Gvx.Tcpip.Header.ICMPv4(echo);
            ih.SetType(Gvx.Tcpip.Header.ICMPv4Type.ICMPv4Echo);
            ih.SetSequence(1);
            "ping"u8.CopyTo(echo.AsSpan(Gvx.Tcpip.Header.Header.ICMPv4MinimumSize));
            Assert.Null(ep!.Write(new BytesPayloader(echo), new WriteOptions { To = Peer(0) }, out _));
            byte[] outBuf = new byte[256];
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < 10000)
            {
                Error? rerr = ep.Read(new SliceWriter(outBuf), new ReadOptions { NeedRemoteAddr = true }, out ReadResult res);
                if (rerr is null)
                {
                    Assert.Equal("10.0.2.2", res.RemoteAddr.Addr.ToString());
                    Assert.Equal("ping"u8.ToArray(), outBuf.AsSpan(Gvx.Tcpip.Header.Header.ICMPv4MinimumSize, 4).ToArray());
                    Assert.Equal(Gvx.Tcpip.Header.ICMPv4Type.ICMPv4EchoReply, new Gvx.Tcpip.Header.ICMPv4(outBuf).Type());
                    return;
                }
                Thread.Sleep(10);
            }
            Assert.Fail("no ICMP echo reply");
        }
        finally
        {
            ep!.Close();
        }
    }

    private static Keypair CurrentKeypair(WgDevice dev) =>
        dev.LookupPeerForTest().KeypairsState.Current() ?? throw new InvalidOperationException("no keypair");

    [Fact]
    public void CSharpInitiates()
    {
        (byte[] priv, byte[] pub) = NewKey();
        string goPriv = Convert.ToHexStringLower(NewKey().Priv);
        using GoPeer go = StartPeer("-private", goPriv, "-peer-public", Convert.ToHexStringLower(pub), "-address", "10.0.2.2/24", "-allowed", "10.0.2.15/32");
        var clock = new OffsetClock();
        WireGuardEndpoint ep = NewEndpoint(priv, go.Pub, $"127.0.0.1:{go.Port}", clock);
        try
        {
            Assert.Null(ep.Start(out NetStack? s));
            Assert.Equal("hello over wireguard", Echo(s!, "hello over wireguard"));
            Ping(s!);
            UdpEcho(s!);
            HttpBytes(s!, 300_000);
            WgDevice dev = ep.DeviceForTest()!;
            Keypair first = CurrentKeypair(dev);
            Assert.True(first.IsInitiator);

            // RekeyAfterTime: an initiator rekeys on the next send after 120 s.
            // The Go peer refuses initiations closer than 20 ms of real time.
            Thread.Sleep(50);
            Interlocked.Add(ref clock.Offset, WgDevice.RekeyAfterTime + 1_000_000_000);
            Assert.Equal("after time", Echo(s!, "after time"));
            WaitForNewKeypair(dev, first);
            Keypair second = CurrentKeypair(dev);
            Assert.Equal("on the new key", Echo(s!, "on the new key"));

            // RekeyAfterMessages: the next send past the limit rekeys.
            Thread.Sleep(50);
            second.StoreSendNonce(WgDevice.RekeyAfterMessages + 1);
            Interlocked.Add(ref clock.Offset, WgDevice.RekeyTimeout + 1_000_000_000);
            Assert.Equal("after messages", Echo(s!, "after messages"));
            WaitForNewKeypair(dev, second);
            HttpBytes(s!, 50_000);
            string text = dev.IpcGet();
            Assert.Contains("tx_bytes=", text);
            Assert.DoesNotContain("last_handshake_time_sec=0\n", text);
        }
        finally
        {
            Assert.Null(ep.Close());
        }
    }

    private static void WaitForNewKeypair(WgDevice dev, Keypair old)
    {
        var sw = Stopwatch.StartNew();
        while (sw.ElapsedMilliseconds < 25000)
        {
            Keypair? k = dev.LookupPeerForTest().KeypairsState.Current();
            if (k is not null && k != old)
            {
                return;
            }
            Thread.Sleep(20);
        }
        Assert.Fail("no rekey");
    }

    [Fact]
    public void GoInitiates()
    {
        (byte[] priv, byte[] pub) = NewKey();
        string goPriv = Convert.ToHexStringLower(NewKey().Priv);
        var clock = new OffsetClock();
        // The C# side starts with a dead endpoint and learns the Go peer's
        // address from its handshake initiation.
        string goPub = Convert.ToHexStringLower(PubOf(goPriv));
        WireGuardEndpoint ep = NewEndpoint(priv, goPub, "127.0.0.1:9", clock);
        try
        {
            Assert.Null(ep.PreBindUDP());
            int port = ep.LocalUDPAddr()!.Port;
            Assert.Null(ep.Start(out NetStack? s));
            using Gvx.Tcpip.Adapters.Gonet.TcpListener ln = Gonet.ListenTCP(s!, new FullAddress { Port = 9000 }, Ipv4.ProtocolNumber);
            var server = new Thread(() =>
            {
                using TcpConn c = ln.Accept();
                byte[] b = new byte[13];
                c.ReadExactly(b);
                c.Write(b);
            })
            { IsBackground = true };
            server.Start();
            using GoPeer go = StartPeer("-private", goPriv, "-peer-public", Convert.ToHexStringLower(pub), "-peer-endpoint", $"127.0.0.1:{port}",
                "-keepalive", "1", "-address", "10.0.2.2/24", "-allowed", "10.0.2.15/32", "-dial", "10.0.2.15:9000", "-send", "hello-from-go");
            Assert.Equal("dial ok hello-from-go", go.WaitLine("dial "));
            Assert.False(CurrentKeypair(ep.DeviceForTest()!).IsInitiator);
            Assert.Equal("reply path", Echo(s!, "reply path"));
            Assert.Contains($"endpoint=127.0.0.1:{go.Port}\n", ep.DeviceForTest()!.IpcGet());
        }
        finally
        {
            Assert.Null(ep.Close());
        }
    }

    private static byte[] PubOf(string privHex)
    {
        byte[] pub = new byte[32];
        X25519.ScalarBaseMult(pub, Convert.FromHexString(privHex));
        return pub;
    }
}

// C# twin of oracle/bench_sock_test.go: 4 KiB round trips over a Unix stream
// pair and a loopback TCP connection, on the kernel of KernelBench.Setup.

using BenchmarkDotNet.Attributes;
using Gvx.Abi;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket;
using Gvx.Sentry.Vfs;
using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Usermem;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using KTask = Gvx.Sentry.Kernel.Task;
using SocketPkg = Gvx.Sentry.Socket.Socket;
using SysErr = Gvx.Syserr.Error;
using TcpipRoute = Gvx.Tcpip.Route;
using TcpipStack = Gvx.Tcpip.Stack.Stack;

namespace Gvx.Benchmarks;

[Config(typeof(PortConfig))]
public class SockBench
{
    private KTask _t = null!;
    private ISocket _ua = null!, _uc = null!, _ta = null!, _tc = null!;
    private readonly List<FileDescription> _files = [];
    private IOSequence _src;
    private IOSequence _dst;

    /// <summary>A root network namespace with lo and 127.0.0.1/8 (Go: sockBenchNetNS).</summary>
    internal static InetNamespace NetNS(UserNamespace userNS)
    {
        var s = TcpipStack.New(new Options
        {
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol],
            TransportProtocols = [Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocol],
            HandleLocal = true,
        });
        if (s.CreateNICWithOptions((NICID)1, Gvx.Tcpip.Link.Loopback.Loopback.New(), new NICOptions { Name = "lo" }) is not null ||
            s.AddProtocolAddress((NICID)1, new ProtocolAddress
            {
                Protocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber,
                AddressWithPrefix = new AddressWithPrefix(Address.AddrFrom4([127, 0, 0, 1]), 8),
            }, default) is not null)
        {
            throw new InvalidOperationException("lo");
        }
        Subnet.NewSubnet(Address.AddrFrom4([127, 0, 0, 0]), AddressMask.MaskFromBytes([255, 0, 0, 0]), out var lo);
        s.SetRouteTable([new TcpipRoute { Destination = lo, NIC = (NICID)1 }]);
        return InetNamespace.NewRootNamespace(Gvx.Sentry.Socket.Netstack.Stack.NewStack(s, 1), null, userNS);
    }

    private static void Check(SysErr? err, string what)
    {
        if (err is not null)
        {
            throw new InvalidOperationException($"{what}: {err}");
        }
    }

    [GlobalSetup]
    public void GlobalSetup()
    {
        Gvx.Sentry.Socket.Unix.Unix.Register();
        Gvx.Sentry.Socket.Netstack.Netstack.Register();
        (_, _t) = KernelBench.Setup(NetNS);
        var buf = new byte[4096];
        for (int i = 0; i < buf.Length; i++)
        {
            buf[i] = (byte)i;
        }
        _src = IOSequence.OfBytes(buf);
        _dst = IOSequence.OfBytes(new byte[4096]);

        Check(SocketPkg.Pair(_t, Linux.AF_UNIX, Linux.SOCK_STREAM, 0, out var fa, out var fc), "Pair");
        _files.Add(fa!);
        _files.Add(fc!);
        _ua = (ISocket)fa!.Impl();
        _uc = (ISocket)fc!.Impl();

        // 127.0.0.1:8080
        byte[] addr = [2, 0, 0x1f, 0x90, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        Check(SocketPkg.New(_t, Linux.AF_INET, Linux.SOCK_STREAM, 0, out var fl), "socket");
        _files.Add(fl!);
        var l = (ISocket)fl!.Impl();
        Check(l.Bind(_t, addr), "Bind");
        Check(l.Listen(_t, 1), "Listen");
        Check(SocketPkg.New(_t, Linux.AF_INET, Linux.SOCK_STREAM, 0, out var ft), "socket");
        _files.Add(ft!);
        _ta = (ISocket)ft!.Impl();
        SysErr? cerr = _ta.Connect(_t, addr, false);
        if (cerr is not null && cerr != SyserrNetstack.ErrConnectStarted)
        {
            throw new InvalidOperationException($"Connect: {cerr}");
        }
        int fd;
        while (true)
        {
            SysErr? aerr = l.Accept(_t, false, 0, false, out fd, out _, out _);
            if (aerr is null)
            {
                break;
            }
            if (aerr != Syserr.ErrWouldBlock && aerr != Syserr.ErrTryAgain)
            {
                throw new InvalidOperationException($"Accept: {aerr}");
            }
        }
        FileDescription fs = _t.FDTable()!.Remove(_t, fd)!;
        _files.Add(fs);
        _tc = (ISocket)fs.Impl();
    }

    [GlobalCleanup]
    public void GlobalCleanup()
    {
        foreach (FileDescription f in _files)
        {
            f.DecRef(_t);
        }
    }

    /// <summary>Sends 4 KiB on a and receives it whole on c (Go: sockBenchRoundTrip).</summary>
    internal static void RoundTrip(KTask t, ISocket a, ISocket c, IOSequence src, IOSequence dst)
    {
        SysErr? err = a.SendMsg(t, src, [], Linux.MSG_DONTWAIT, false, default, default, out long n);
        if (err is not null || n != src.NumBytes)
        {
            throw new InvalidOperationException($"SendMsg: {n} {err}");
        }
        for (long got = 0; got < dst.NumBytes;)
        {
            err = c.RecvMsg(t, dst.DropFirst(got), Linux.MSG_DONTWAIT, false, default, false, 0,
                out long m, out _, out _, out _, out ControlMessages cms);
            cms.Release(t);
            if (err == Syserr.ErrWouldBlock || err == Syserr.ErrTryAgain)
            {
                continue;
            }
            if (err is not null)
            {
                throw new InvalidOperationException($"RecvMsg: {err}");
            }
            got += m;
        }
    }

    [Benchmark(Description = "Sock/UnixStream4K")]
    public void UnixStream4K() => RoundTrip(_t, _ua, _uc, _src, _dst);

    [Benchmark(Description = "Sock/TCPLoopback4K")]
    public void TCPLoopback4K() => RoundTrip(_t, _ta, _tc, _src, _dst);
}

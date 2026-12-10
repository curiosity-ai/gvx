// Tests of Dispatcher.ProcessOnRelease: segments that queue while a user
// holds a TCP endpoint are processed by the thread that releases it, before
// UnlockUser returns, unless the dispatcher is paused; then the endpoint's
// processor takes them when the stack resumes, as in Go.

using Gvx.Tcpip;
using Gvx.Tcpip.Stack;
using Gvx.Tcpip.Transport.Tcp;
using Gvx.Waiter;
using H = Gvx.Tcpip.Header.Header;
using TcpEndpoint = Gvx.Tcpip.Transport.Tcp.Endpoint;
using TcpipRoute = Gvx.Tcpip.Route;

namespace Gvx.Tests;

public sealed class TcpReleaseInlineTests
{
    private sealed class Payload(byte[] data) : IPayloader
    {
        private int _off;

        public long Len() => data.Length - _off;

        public Gvx.Errors.Errno Read(Span<byte> p, out int n)
        {
            n = Math.Min(p.Length, data.Length - _off);
            data.AsSpan(_off, n).CopyTo(p);
            _off += n;
            return n == 0 ? Gvx.Errors.GoErr.EOF : Gvx.Errors.Errno.NOERRNO;
        }
    }

    private static void Check(Error? err)
    {
        if (err is not null)
        {
            throw new InvalidOperationException(err.ToString());
        }
    }

    // Returns a stack and a connected client and accepted server over lo.
    private static (Stack S, IEndpoint C, TcpEndpoint Srv) Pair()
    {
        Stack s = Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol],
            TransportProtocols = [Tcp.NewProtocol],
            HandleLocal = true,
        });
        Address addr = Address.AddrFrom4([127, 0, 0, 1]);
        Check(s.CreateNIC((NICID)1, Gvx.Tcpip.Link.Loopback.Loopback.New()));
        Check(s.AddProtocolAddress((NICID)1, new ProtocolAddress
        {
            Protocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber,
            AddressWithPrefix = new AddressWithPrefix(addr, 8),
        }, default));
        s.SetRouteTable([new TcpipRoute { Destination = new AddressWithPrefix(addr, 8).Subnet(), NIC = (NICID)1 }]);
        var lwq = new Queue();
        Check(s.NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, lwq, out IEndpoint? l));
        Check(l!.Bind(new FullAddress { Addr = addr, Port = 80 }));
        Check(l.Listen(8));
        Entry le = Entry.NewChannelEntry(EventMask.ReadableEvents, out Gvx.Sync.Notification lch);
        lwq.EventRegister(le);
        Check(s.NewEndpoint(Tcp.ProtocolNumber, H.IPv4ProtocolNumber, new Queue(), out IEndpoint? c));
        Error? cerr = c!.Connect(new FullAddress { Addr = addr, Port = 80 });
        if (cerr is not null and not ErrConnectStarted)
        {
            throw new InvalidOperationException(cerr.ToString());
        }
        IEndpoint? srv = null;
        while (srv is null)
        {
            if (l.Accept(out _, out srv, out _) is not null)
            {
                Assert.True(lch.Receive(10_000));
            }
        }
        lwq.EventUnregister(le);
        l.Close();
        return (s, c, (TcpEndpoint)srv);
    }

    private static void Close(Stack s, IEndpoint c, TcpEndpoint srv)
    {
        c.Abort();
        srv.Abort();
        s.Close();
        s.Wait();
    }

    [Fact]
    public void ReleaseProcessesQueuedSegments()
    {
        (Stack s, IEndpoint c, TcpEndpoint srv) = Pair();
        try
        {
            for (int round = 0; round < 20; round++)
            {
                srv.LockUser();
                long n = 0;
                Error? werr = null;
                // The segment queues: the server endpoint is owned by its user.
                werr = c.Write(new Payload(new byte[100]), default, out n);
                Check(werr);
                Assert.Equal(100, n);
                Assert.Equal(EventMask.None, srv.Readiness(EventMask.ReadableEvents) & EventMask.ReadableEvents);
                srv.UnlockUser();
                // Processed before UnlockUser returned, without the processor.
                Assert.NotEqual(EventMask.None, srv.Readiness(EventMask.ReadableEvents) & EventMask.ReadableEvents);
                Check(srv.Read(new TcpBenchDrain(), default, out ReadResult res));
                Assert.Equal(100, res.Count);
            }
        }
        finally
        {
            Close(s, c, srv);
        }
    }

    [Fact]
    public void PausedDispatcherDefersToProcessor()
    {
        (Stack s, IEndpoint c, TcpEndpoint srv) = Pair();
        try
        {
            srv.LockUser();
            Check(c.Write(new Payload(new byte[100]), default, out long n));
            s.Pause();
            srv.UnlockUser();
            Assert.Equal(EventMask.None, srv.Readiness(EventMask.ReadableEvents) & EventMask.ReadableEvents);
            s.Resume();
            var deadline = DateTime.UtcNow.AddSeconds(10);
            while ((srv.Readiness(EventMask.ReadableEvents) & EventMask.ReadableEvents) == EventMask.None)
            {
                Assert.True(DateTime.UtcNow < deadline);
                Thread.Sleep(1);
            }
            Check(srv.Read(new TcpBenchDrain(), default, out ReadResult res));
            Assert.Equal(100, res.Count);
        }
        finally
        {
            Close(s, c, srv);
        }
    }

    private sealed class TcpBenchDrain : Gvx.Io.IWriter
    {
        public Gvx.Errors.Errno Write(ReadOnlySpan<byte> p, out int n)
        {
            n = p.Length;
            return Gvx.Errors.Errno.NOERRNO;
        }
    }
}

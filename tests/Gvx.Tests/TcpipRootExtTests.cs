// Tests for RouteList, SockError.Payload, BytesPayloader, and the zero
// allocation paths of ports, internal/tcp, and SliceWriter.

using Gvx.Errors;
using Gvx.Tcpip;
using Gvx.Tcpip.Internal.Tcp;
using Gvx.Tcpip.Ports;
using Gvx.Time;

namespace Gvx.Tests;

public class TcpipRootExtTests
{
    private static Route R(int nic) => new() { NIC = (NICID)nic };

    private static string Nics(in RouteList l)
    {
        var s = new List<int>();
        for (Route? r = l.Front(); r is not null; r = r.Next())
        {
            s.Add((int)r.NIC);
        }
        return string.Join(",", s);
    }

    [Fact]
    public void RouteListKeepsGoOrder()
    {
        RouteList l = default;
        Assert.True(l.Empty());
        Route a = R(1), b = R(2), c = R(3), d = R(4);
        l.PushBack(b);
        l.PushFront(a);
        l.PushBack(d);
        l.InsertBefore(d, c);
        Assert.Equal("1,2,3,4", Nics(l));
        Assert.Equal(4, l.Len());
        Assert.Same(a, l.Front());
        Assert.Same(d, l.Back());
        Assert.Same(b, c.Prev());
        l.Remove(b);
        Assert.Equal("1,3,4", Nics(l));

        RouteList m = default;
        Route e = R(5);
        m.PushBack(e);
        l.PushBackList(ref m);
        Assert.True(m.Empty());
        Assert.Equal("1,3,4,5", Nics(l));

        // Copy is the Go value copy: the links come along.
        Route copy = c.Copy();
        Assert.NotSame(c, copy);
        Assert.Same(d, copy.Next());
        Assert.True(copy.Equal(c));
    }

    [Fact]
    public void SockErrorCarriesPayload()
    {
        var so = new SocketOptions();
        View v = View.NewWithData([1, 2, 3]);
        so.QueueLocalErr(ErrMessageTooLong.Instance, (NetworkProtocolNumber)0x800, 1400, default, v);
        SockError? e = so.PeekErr();
        Assert.NotNull(e);
        Assert.Same(v, e.Payload);
        Assert.Equal(1400u, ((LocalSockError)e.Cause!).Info());
        Assert.Same(e, so.DequeueErr());
        Assert.Null(so.DequeueErr());
        v.Release();
    }

    [Fact]
    public void BytesPayloaderReadsLikeBytesReader()
    {
        var p = new BytesPayloader(new byte[] { 1, 2, 3, 4, 5 });
        Assert.Equal(5, p.Len());
        Span<byte> buf = stackalloc byte[3];
        Assert.Equal(Errno.NOERRNO, p.Read(buf, out int n));
        Assert.Equal(3, n);
        Assert.Equal(2, p.Len());
        Assert.Equal(Errno.NOERRNO, p.Read(buf, out n));
        Assert.Equal(2, n);
        Assert.Equal(GoErr.EOF, p.Read(buf, out n));
        Assert.Equal(0, n);
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        TSOffset o = TSOffset.NewTSOffset(12345);
        MonotonicTime now = default(MonotonicTime).Add(new Duration(987_654_321_000));
        var sw = new SliceWriter(new byte[1 << 20]);
        ReadOnlySpan<byte> chunk = [1, 2, 3, 4];
        FlagCounter c = default;
        ulong acc = 0;

        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 1000; i++)
        {
            acc += o.TSVal(now);
            acc += (ulong)o.Elapsed(now, (uint)i).Nanoseconds();
            c.AddRef((BitFlags)(i & 7));
            acc += (ulong)c.TotalRefs() + (ulong)c.FlagRefs(BitFlags.MostRecentFlag) + (uint)c.SharedFlags();
            acc += c.AllRefsHave(BitFlags.TupleOnlyFlag) ? 1UL : 0;
            sw.Write(chunk, out int n);
            acc += (ulong)n;
        }
        long allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.Equal(0, allocated);
        Assert.NotEqual(0UL, acc);
    }
}

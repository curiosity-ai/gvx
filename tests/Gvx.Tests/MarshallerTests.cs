using Gvx.Abi;
using Gvx.Errors;
using Gvx.Marshalling;

namespace Gvx.Tests;

/// <summary>Guest memory of fixed size starting at Base; reads past the end fault after a partial copy.</summary>
internal sealed class FakeMemory(ulong @base, int size) : ICopyContext
{
    public readonly byte[] Bytes = new byte[size];
    private readonly byte[] _scratch = new byte[4096];

    public Span<byte> CopyScratchBuffer(int n) => _scratch.AsSpan(0, n);

    private int Avail(Addr addr, int want)
    {
        if (addr.Value < @base || addr.Value >= @base + (ulong)Bytes.Length)
        {
            return -1;
        }
        return Math.Min(want, Bytes.Length - (int)(addr.Value - @base));
    }

    public Errno CopyInBytes(Addr addr, Span<byte> dst, out int n)
    {
        n = Math.Max(0, Avail(addr, dst.Length));
        if (n > 0)
        {
            Bytes.AsSpan((int)(addr.Value - @base), n).CopyTo(dst);
        }
        return n == dst.Length ? Errno.NOERRNO : Errno.EFAULT;
    }

    public Errno CopyOutBytes(Addr addr, ReadOnlySpan<byte> src, out int n)
    {
        n = Math.Max(0, Avail(addr, src.Length));
        if (n > 0)
        {
            src[..n].CopyTo(Bytes.AsSpan((int)(addr.Value - @base)));
        }
        return n == src.Length ? Errno.NOERRNO : Errno.EFAULT;
    }
}

public sealed class MarshallerTests
{
    [Fact]
    public void RoundTripsAbiStruct()
    {
        var mem = new FakeMemory(0x1000, 64);
        var ts = new Timespec { Sec = 1700000000, Nsec = 123456789 };
        Assert.Equal(Errno.NOERRNO, mem.CopyOut(0x1008, ts, out int n));
        Assert.Equal(16, n);
        Assert.Equal(Errno.NOERRNO, mem.CopyIn(0x1008, out Timespec back));
        Assert.Equal(ts.Sec, back.Sec);
        Assert.Equal(ts.Nsec, back.Nsec);
    }

    [Fact]
    public void ShortCopyInLeavesPartialStructLikeGo()
    {
        var mem = new FakeMemory(0x1000, 16);
        mem.Bytes.AsSpan().Fill(0xab);
        var ts = new Timespec { Sec = 1, Nsec = 2 };
        Assert.Equal(Errno.EFAULT, mem.CopyIn(0x100c, ref ts, out int n));
        Assert.Equal(4, n);
        Assert.Equal(0xababababL, ts.Sec & 0xffffffff);
        Assert.Equal(0L, ts.Sec >> 32); // untouched high half of Sec = 1
        Assert.Equal(2, ts.Nsec);
    }

    [Fact]
    public void MarshalBytesAdvancesDestination()
    {
        Span<byte> buf = stackalloc byte[20];
        var rest = Marshaller.MarshalBytes(new Timespec { Sec = -1, Nsec = 5 }, buf);
        Assert.Equal(4, rest.Length);
        Marshaller.UnmarshalBytes(out Timespec ts, buf);
        Assert.Equal(-1, ts.Sec);
        Assert.Equal(5, ts.Nsec);
    }

    [Fact]
    public void CopyOutDoesNotAllocate()
    {
        var mem = new FakeMemory(0x1000, 256);
        var st = new Gvx.Abi.Amd64.Stat();
        mem.CopyOut(0x1000, st, out _);
        long before = GC.GetAllocatedBytesForCurrentThread();
        for (int i = 0; i < 100; i++)
        {
            mem.CopyOut(0x1000, st, out _);
            mem.CopyIn(0x1000, ref st, out _);
        }
        Assert.Equal(0, GC.GetAllocatedBytesForCurrentThread() - before);
    }
}

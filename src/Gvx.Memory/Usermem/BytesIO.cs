// Port of pkg/usermem/bytes_io.go and bytes_io_unsafe.go.

using Gvx.Errors;
using Gvx.Safemem;

namespace Gvx.Usermem;

/// <summary>An IIO over a byte array, with addresses as array offsets (Go: usermem.BytesIO).</summary>
public sealed class BytesIO(byte[] bytes) : IIO
{
    /// <summary>The backing memory.</summary>
    public byte[] Bytes { get; } = bytes;

    /// <inheritdoc/>
    public Errno CopyOut(IContext ctx, Addr addr, ReadOnlySpan<byte> src, IOOpts opts, out int n)
    {
        var e = RangeCheck(addr, src.Length, out int rn);
        if (rn == 0)
        {
            n = 0;
            return e;
        }
        src[..rn].CopyTo(Bytes.AsSpan((int)addr.Value));
        n = rn;
        return e;
    }

    /// <inheritdoc/>
    public Errno CopyIn(IContext ctx, Addr addr, Span<byte> dst, IOOpts opts, out int n)
    {
        var e = RangeCheck(addr, dst.Length, out int rn);
        if (rn == 0)
        {
            n = 0;
            return e;
        }
        Bytes.AsSpan((int)addr.Value, rn).CopyTo(dst);
        n = rn;
        return e;
    }

    /// <inheritdoc/>
    public Errno ZeroOut(IContext ctx, Addr addr, long toZero, IOOpts opts, out long n)
    {
        n = 0;
        if (toZero > int.MaxValue)
        {
            return Errno.EINVAL;
        }
        var e = RangeCheck(addr, (int)toZero, out int rn);
        if (rn == 0)
        {
            return e;
        }
        Bytes.AsSpan((int)addr.Value, rn).Clear();
        n = rn;
        return e;
    }

    /// <inheritdoc/>
    public Errno CopyOutFrom(IContext ctx, AddrRangeSeq ars, IReader src, IOOpts opts, out long n)
    {
        var rngErr = BlocksFromAddrRanges(ars, out BlockSeq dsts);
        var e = src.ReadToBlocks(dsts, out ulong got);
        n = (long)got;
        return e != Errno.NOERRNO ? e : rngErr;
    }

    /// <inheritdoc/>
    public Errno CopyInTo(IContext ctx, AddrRangeSeq ars, IWriter dst, IOOpts opts, out long n)
    {
        var rngErr = BlocksFromAddrRanges(ars, out BlockSeq srcs);
        var e = dst.WriteFromBlocks(srcs, out ulong got);
        n = (long)got;
        return e != Errno.NOERRNO ? e : rngErr;
    }

    /// <inheritdoc/>
    public Errno SwapUint32(IContext ctx, Addr addr, uint value, IOOpts opts, out uint old)
    {
        old = 0;
        var e = RangeCheck(addr, 4, out _);
        return e != Errno.NOERRNO ? e : Block.SwapUint32(Block.FromSafeSlice(Bytes, (int)addr.Value, 4), value, out old);
    }

    /// <inheritdoc/>
    public Errno CompareAndSwapUint32(IContext ctx, Addr addr, uint old, uint value, IOOpts opts, out uint prev)
    {
        prev = 0;
        var e = RangeCheck(addr, 4, out _);
        return e != Errno.NOERRNO ? e : Block.CompareAndSwapUint32(Block.FromSafeSlice(Bytes, (int)addr.Value, 4), old, value, out prev);
    }

    /// <inheritdoc/>
    public Errno LoadUint32(IContext ctx, Addr addr, IOOpts opts, out uint value)
    {
        value = 0;
        var e = RangeCheck(addr, 4, out _);
        return e != Errno.NOERRNO ? e : Block.LoadUint32(Block.FromSafeSlice(Bytes, (int)addr.Value, 4), out value);
    }

    private Errno RangeCheck(Addr addr, int length, out int n)
    {
        n = 0;
        if (length == 0)
        {
            return Errno.NOERRNO;
        }
        if (length < 0)
        {
            return Errno.EINVAL;
        }
        ulong max = (ulong)Bytes.Length;
        if (addr.Value >= max)
        {
            return Errno.EFAULT;
        }
        Addr end = addr.AddLength((ulong)length, out bool ok);
        if (!ok || end.Value > max)
        {
            n = (int)(max - addr.Value);
            return Errno.EFAULT;
        }
        n = length;
        return Errno.NOERRNO;
    }

    private Errno BlocksFromAddrRanges(AddrRangeSeq ars, out BlockSeq seq)
    {
        switch (ars.NumRanges)
        {
            case 0:
                seq = default;
                return Errno.NOERRNO;
            case 1:
            {
                var e = BlockFromAddrRange(ars.Head(), out Block b);
                seq = BlockSeq.Of(b);
                return e;
            }
            default:
            {
                var blocks = new List<Block>(ars.NumRanges);
                for (; !ars.IsEmpty; ars = ars.Tail())
                {
                    var e = BlockFromAddrRange(ars.Head(), out Block b);
                    if (b.Len != 0)
                    {
                        blocks.Add(b);
                    }
                    if (e != Errno.NOERRNO)
                    {
                        seq = BlockSeq.FromSlice([.. blocks]);
                        return e;
                    }
                }
                seq = BlockSeq.FromSlice([.. blocks]);
                return Errno.NOERRNO;
            }
        }
    }

    private Errno BlockFromAddrRange(AddrRange ar, out Block b)
    {
        var e = RangeCheck(ar.Start, (int)ar.Length(), out int n);
        b = n == 0 ? default : Block.FromSafeSlice(Bytes, (int)ar.Start.Value, n);
        return e;
    }
}

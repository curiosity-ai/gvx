// Port of pkg/usermem/usermem.go and marshal.go.

using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using Gvx.Errors;
using Gvx.Marshalling;
using Gvx.Safemem;

namespace Gvx.Usermem;

/// <summary>Options for <see cref="IIO"/> operations (Go: usermem.IOOpts).</summary>
/// <param name="IgnorePermissions">Bypass memory protections, as ptrace and /proc/[pid]/mem do.</param>
public readonly record struct IOOpts(bool IgnorePermissions);

/// <summary>
/// Access to a task's memory (Go: usermem.IO). n reports partial progress
/// even when an errno is returned.
/// </summary>
public interface IIO
{
    /// <summary>Copies src to addr.</summary>
    Errno CopyOut(IContext ctx, Addr addr, ReadOnlySpan<byte> src, IOOpts opts, out int n);

    /// <summary>Copies from addr into dst.</summary>
    Errno CopyIn(IContext ctx, Addr addr, Span<byte> dst, IOOpts opts, out int n);

    /// <summary>Zeroes toZero bytes at addr.</summary>
    Errno ZeroOut(IContext ctx, Addr addr, long toZero, IOOpts opts, out long n);

    /// <summary>Copies from src into the ranges ars.</summary>
    Errno CopyOutFrom(IContext ctx, AddrRangeSeq ars, IReader src, IOOpts opts, out long n);

    /// <summary>Copies from the ranges ars into dst.</summary>
    Errno CopyInTo(IContext ctx, AddrRangeSeq ars, IWriter dst, IOOpts opts, out long n);

    /// <summary>Atomically swaps the uint32 at addr.</summary>
    Errno SwapUint32(IContext ctx, Addr addr, uint value, IOOpts opts, out uint old);

    /// <summary>Atomically compares and swaps the uint32 at addr. prev is the old value.</summary>
    Errno CompareAndSwapUint32(IContext ctx, Addr addr, uint old, uint value, IOOpts opts, out uint prev);

    /// <summary>Atomically loads the uint32 at addr.</summary>
    Errno LoadUint32(IContext ctx, Addr addr, IOOpts opts, out uint value);
}

/// <summary>Sequential reads and writes at an advancing address (Go: usermem.IOReadWriter).</summary>
public sealed class IOReadWriter(IContext ctx, IIO io, Addr addr, IOOpts opts)
{
    /// <summary>The context for copies.</summary>
    public IContext Ctx { get; set; } = ctx;

    /// <summary>The memory accessed.</summary>
    public IIO IO { get; set; } = io;

    /// <summary>The next address.</summary>
    public Addr Addr { get; set; } = addr;

    /// <summary>Copy options.</summary>
    public IOOpts Opts { get; set; } = opts;

    /// <summary>Reads into dst and advances Addr.</summary>
    public Errno Read(Span<byte> dst, out int n)
    {
        var e = IO.CopyIn(Ctx, Addr, dst, Opts, out n);
        return Advance(n, e);
    }

    /// <summary>Writes src and advances Addr.</summary>
    public Errno Write(ReadOnlySpan<byte> src, out int n)
    {
        var e = IO.CopyOut(Ctx, Addr, src, Opts, out n);
        return Advance(n, e);
    }

    private Errno Advance(int n, Errno e)
    {
        Addr end = Addr.AddLength((ulong)n, out bool ok);
        if (ok)
        {
            Addr = end;
        }
        else
        {
            Addr = ulong.MaxValue;
            if (e != Errno.NOERRNO)
            {
                e = Errno.EFAULT;
            }
        }
        return e;
    }
}

/// <summary>Package functions of pkg/usermem.</summary>
public static class UsermemFuncs
{
    private const int CopyStringIncrement = 64;
    private const int CopyStringMaxInitBufLen = 256;

    /// <summary>
    /// Copies a NUL-terminated string of at most maxlen bytes from addr.
    /// Returns ENAMETOOLONG if no NUL is found; s holds the bytes read.
    /// </summary>
    public static Errno CopyStringIn(IContext ctx, IIO uio, Addr addr, int maxlen, IOOpts opts, out ByteString s)
    {
        // Go grows a heap buffer from min(maxlen, 256) bytes. The port reads
        // into stack scratch first and rents larger buffers from the pool, so
        // the result string is the only allocation.
        Span<byte> buf = stackalloc byte[CopyStringMaxInitBufLen];
        buf = buf[..Math.Max(Math.Min(maxlen, CopyStringMaxInitBufLen), 0)];
        byte[]? rented = null;
        try
        {
            int done = 0;
            while (done < maxlen)
            {
                int readlen = Math.Min(CopyStringIncrement, maxlen - done);
                Addr end = addr.AddLength((ulong)readlen, out bool ok);
                if (!ok)
                {
                    s = new ByteString(buf[..done]);
                    return Errno.EFAULT;
                }
                if (addr.RoundDown() != end.RoundDown())
                {
                    end = end.RoundDown();
                    readlen = (int)(end.Value - addr.Value);
                }
                if (done + readlen > buf.Length)
                {
                    int newLen = Math.Min(buf.Length * 2, maxlen);
                    byte[] next = ArrayPool<byte>.Shared.Rent(newLen);
                    buf[..done].CopyTo(next);
                    if (rented != null)
                    {
                        ArrayPool<byte>.Shared.Return(rented);
                    }
                    rented = next;
                    buf = next.AsSpan(0, newLen);
                }
                var e = uio.CopyIn(ctx, addr, buf.Slice(done, readlen), opts, out int n);
                int i = buf.Slice(done, n).IndexOf((byte)0);
                if (i >= 0)
                {
                    s = new ByteString(buf[..(done + i)]);
                    return Errno.NOERRNO;
                }
                done += n;
                if (e != Errno.NOERRNO)
                {
                    s = new ByteString(buf[..done]);
                    return e;
                }
                addr = end;
            }
            s = new ByteString(buf);
            return Errno.ENAMETOOLONG;
        }
        finally
        {
            if (rented != null)
            {
                ArrayPool<byte>.Shared.Return(rented);
            }
        }
    }

    /// <summary>Copies src to the ranges in order.</summary>
    public static Errno CopyOutVec(IContext ctx, IIO uio, AddrRangeSeq ars, ReadOnlySpan<byte> src, IOOpts opts, out int done)
    {
        done = 0;
        while (!ars.IsEmpty && done < src.Length)
        {
            AddrRange ar = ars.Head();
            int cplen = src.Length - done;
            if ((ulong)cplen >= ar.Length())
            {
                cplen = (int)ar.Length();
            }
            var e = uio.CopyOut(ctx, ar.Start, src.Slice(done, cplen), opts, out int n);
            done += n;
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            ars = ars.DropFirst(n);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Copies from the ranges in order into dst.</summary>
    public static Errno CopyInVec(IContext ctx, IIO uio, AddrRangeSeq ars, Span<byte> dst, IOOpts opts, out int done)
    {
        done = 0;
        while (!ars.IsEmpty && done < dst.Length)
        {
            AddrRange ar = ars.Head();
            int cplen = dst.Length - done;
            if ((ulong)cplen >= ar.Length())
            {
                cplen = (int)ar.Length();
            }
            var e = uio.CopyIn(ctx, ar.Start, dst.Slice(done, cplen), opts, out int n);
            done += n;
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            ars = ars.DropFirst(n);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Zeroes up to toZero bytes of the ranges in order.</summary>
    public static Errno ZeroOutVec(IContext ctx, IIO uio, AddrRangeSeq ars, long toZero, IOOpts opts, out long done)
    {
        done = 0;
        while (!ars.IsEmpty && done < toZero)
        {
            AddrRange ar = ars.Head();
            long cplen = toZero - done;
            if ((ulong)cplen >= ar.Length())
            {
                cplen = (long)ar.Length();
            }
            var e = uio.ZeroOut(ctx, ar.Start, cplen, opts, out long n);
            done += n;
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            ars = ars.DropFirst(n);
        }
        return Errno.NOERRNO;
    }

    private static bool IsASCIIWhitespace(byte b) => b == ' ' || (b >= 9 && b <= 13);

    /// <summary>
    /// Parses whitespace-separated decimal int32 values from the ranges into
    /// dsts. n is the number of bytes consumed.
    /// </summary>
    public static Errno CopyInt32StringsInVec(IContext ctx, IIO uio, AddrRangeSeq ars, Span<int> dsts, IOOpts opts, out long n)
    {
        n = 0;
        if (dsts.IsEmpty)
        {
            return Errno.NOERRNO;
        }
        byte[] buf = new byte[ars.NumBytes];
        var cperr = CopyInVec(ctx, uio, ars, buf, opts, out int got);
        ReadOnlySpan<byte> b = buf.AsSpan(0, got);
        int i = 0, j = 0;
        for (; j < dsts.Length; j++)
        {
            while (i < b.Length && IsASCIIWhitespace(b[i]))
            {
                i++;
            }
            if (i == b.Length)
            {
                break;
            }
            int next = i + 1;
            while (next < b.Length && !IsASCIIWhitespace(b[next]))
            {
                next++;
            }
            if (!ParseInt32(b[i..next], out int val))
            {
                n = i;
                return Errno.EINVAL;
            }
            dsts[j] = val;
            i = next;
        }
        while (i < b.Length && IsASCIIWhitespace(b[i]))
        {
            i++;
        }
        n = i;
        if (cperr != Errno.NOERRNO)
        {
            return cperr;
        }
        return j == 0 ? Errno.EINVAL : Errno.NOERRNO;
    }

    /// <summary>Parses one int32 (see <see cref="CopyInt32StringsInVec"/>).</summary>
    public static Errno CopyInt32StringInVec(IContext ctx, IIO uio, AddrRangeSeq ars, ref int dst, IOOpts opts, out long n) =>
        CopyInt32StringsInVec(ctx, uio, ars, new Span<int>(ref dst), opts, out n);

    // strconv.ParseInt(s, 10, 32): optional sign, decimal digits, an
    // underscore-free literal, and range checked.
    internal static bool ParseInt32(ReadOnlySpan<byte> s, out int val)
    {
        val = 0;
        if (s.IsEmpty)
        {
            return false;
        }
        bool neg = false;
        if (s[0] == '+' || s[0] == '-')
        {
            neg = s[0] == '-';
            s = s[1..];
            if (s.IsEmpty)
            {
                return false;
            }
        }
        long v = 0;
        foreach (byte c in s)
        {
            if (c < '0' || c > '9')
            {
                return false;
            }
            v = v * 10 + (c - '0');
            if (v > (long)int.MaxValue + 1)
            {
                return false;
            }
        }
        if (neg)
        {
            v = -v;
        }
        if (v < int.MinValue || v > int.MaxValue)
        {
            return false;
        }
        val = (int)v;
        return true;
    }

    /// <summary>Copies the binary encoding of src to addr (Go: CopyObjectOut).</summary>
    public static Errno CopyObjectOut<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.NonPublicFields)] T>(
        IContext ctx, IIO uio, Addr addr, in T src, IOOpts opts, out int n) where T : unmanaged
    {
        var w = new IOReadWriter(ctx, uio, addr, opts);
        byte[] b = new byte[Binary.Size<T>()];
        Binary.Marshal(b, Binary.LittleEndian, new ReadOnlySpan<T>(in src));
        return w.Write(b, out n);
    }

    /// <summary>Copies a binary-encoded value from addr into dst (Go: CopyObjectIn).</summary>
    public static Errno CopyObjectIn<[DynamicallyAccessedMembers(DynamicallyAccessedMemberTypes.PublicFields | DynamicallyAccessedMemberTypes.NonPublicFields)] T>(
        IContext ctx, IIO uio, Addr addr, ref T dst, IOOpts opts, out int n) where T : unmanaged
    {
        var r = new IOReadWriter(ctx, uio, addr, opts);
        byte[] buf = new byte[Binary.Size<T>()];
        int done = 0;
        while (done < buf.Length)
        {
            var e = r.Read(buf.AsSpan(done), out int got);
            done += got;
            if (done < buf.Length && (e != Errno.NOERRNO || got == 0))
            {
                // io.ReadFull: EOF after a partial read is ErrUnexpectedEOF.
                n = 0;
                return e != Errno.NOERRNO ? e : (done == 0 ? GoErr.EOF : GoErr.UnexpectedEOF);
            }
        }
        Binary.Unmarshal(buf, Binary.LittleEndian, ref dst);
        n = (int)(r.Addr.Value - addr.Value);
        return Errno.NOERRNO;
    }
}

/// <summary>A sequence of ranges in an IO (Go: usermem.IOSequence).</summary>
public readonly record struct IOSequence(IIO IO, AddrRangeSeq Addrs, IOOpts Opts)
{
    /// <summary>The number of bytes.</summary>
    public long NumBytes => Addrs.NumBytes;

    /// <summary>Drops the first n bytes.</summary>
    public IOSequence DropFirst(long n) => this with { Addrs = Addrs.DropFirst(n) };

    /// <summary>Keeps the first n bytes.</summary>
    public IOSequence TakeFirst(long n) => this with { Addrs = Addrs.TakeFirst(n) };

    /// <summary>Copies src into the sequence.</summary>
    public Errno CopyOut(IContext ctx, ReadOnlySpan<byte> src, out int n) => UsermemFuncs.CopyOutVec(ctx, IO, Addrs, src, Opts, out n);

    /// <summary>Copies from the sequence into dst.</summary>
    public Errno CopyIn(IContext ctx, Span<byte> dst, out int n) => UsermemFuncs.CopyInVec(ctx, IO, Addrs, dst, Opts, out n);

    /// <summary>Zeroes up to toZero bytes of the sequence.</summary>
    public Errno ZeroOut(IContext ctx, long toZero, out long n) => UsermemFuncs.ZeroOutVec(ctx, IO, Addrs, toZero, Opts, out n);

    /// <summary>Copies from src into the sequence.</summary>
    public Errno CopyOutFrom(IContext ctx, IReader src, out long n) => IO.CopyOutFrom(ctx, Addrs, src, Opts, out n);

    /// <summary>Copies from the sequence into dst.</summary>
    public Errno CopyInTo(IContext ctx, IWriter dst, out long n) => IO.CopyInTo(ctx, Addrs, dst, Opts, out n);

    /// <summary>Returns a reader over the sequence.</summary>
    public IOSequenceReadWriter Reader(IContext ctx) => new(ctx, this);

    /// <summary>Returns a writer over the sequence.</summary>
    public IOSequenceReadWriter Writer(IContext ctx) => new(ctx, this);

    /// <summary>Returns a sequence over buf at addresses [0, len) (Go: BytesIOSequence).</summary>
    public static IOSequence OfBytes(byte[] buf) =>
        new(new BytesIO(buf), AddrRangeSeq.Of(new AddrRange(0, (ulong)buf.Length)), default);
}

/// <summary>Reads or writes an IOSequence, consuming it (Go: IOSequenceReadWriter).</summary>
public sealed class IOSequenceReadWriter(IContext ctx, IOSequence s)
{
    private IContext _ctx = ctx;
    private IOSequence _s = s;

    /// <summary>Reinitializes the reader.</summary>
    public void Init(IContext ctx, IOSequence src)
    {
        _ctx = ctx;
        _s = src;
    }

    /// <summary>Reads into dst. Returns GoErr.EOF once the sequence is consumed.</summary>
    public Errno Read(Span<byte> dst, out int n)
    {
        var e = _s.CopyIn(_ctx, dst, out n);
        _s = _s.DropFirst(n);
        if (e == Errno.NOERRNO && _s.NumBytes == 0)
        {
            e = GoErr.EOF;
        }
        return e;
    }

    /// <summary>The bytes left.</summary>
    public int Len => (int)_s.NumBytes;

    /// <summary>Writes src. Returns GoErr.EndOfIOSequence on a short write.</summary>
    public Errno Write(ReadOnlySpan<byte> src, out int n)
    {
        var e = _s.CopyOut(_ctx, src, out n);
        _s = _s.DropFirst(n);
        if (e == Errno.NOERRNO && n < src.Length)
        {
            e = GoErr.EndOfIOSequence;
        }
        return e;
    }
}

/// <summary>An ICopyContext over an IIO (Go: usermem.IOCopyContext).</summary>
public sealed class IOCopyContext(IContext ctx, IIO io, IOOpts opts) : ICopyContext
{
    /// <inheritdoc/>
    public Span<byte> CopyScratchBuffer(int size) => new byte[size];

    /// <inheritdoc/>
    public Errno CopyOutBytes(Addr addr, ReadOnlySpan<byte> src, out int n) => io.CopyOut(ctx, addr, src, opts, out n);

    /// <inheritdoc/>
    public Errno CopyInBytes(Addr addr, Span<byte> dst, out int n) => io.CopyIn(ctx, addr, dst, opts, out n);
}

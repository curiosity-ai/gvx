// Port of pkg/safemem/block_unsafe.go and the pkg/safecopy entry points it uses.
// Copies that need safecopy go through Gvx.Interop.SafecopyHost where it is
// installed (linux/amd64), so a fault returns GoErr.SafecopySegv or
// GoErr.SafecopyBus instead of crashing the process.

using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Interop;

namespace Gvx.Safemem;

/// <summary>
/// A contiguous span of memory: either part of a managed array or a range of
/// host addresses. NeedSafecopy marks memory that another party may change or
/// unmap, which Go copies with fault recovery (see Gvx.Interop.SafecopyHost).
/// </summary>
/// <remarks>
/// Go blocks always hold a raw pointer. A managed array can move, so the
/// port keeps the array and an offset instead; <see cref="Addr"/> is only
/// defined for pointer blocks.
/// </remarks>
public readonly struct Block
{
    private readonly byte[]? _array;
    private readonly nint _start; // array offset, or host address
    private readonly int _length;
    private readonly bool _needSafecopy;

    private Block(byte[]? array, nint start, int length, bool needSafecopy)
    {
        _array = array;
        _start = start;
        _length = length;
        _needSafecopy = needSafecopy;
    }

    /// <summary>Returns a block over memory that only the caller can change.</summary>
    public static Block FromSafeSlice(byte[] array) => FromArray(array, 0, array.Length, false);

    /// <summary>Returns a block over array[start, start+length) that only the caller can change.</summary>
    public static Block FromSafeSlice(byte[] array, int start, int length) => FromArray(array, start, length, false);

    /// <summary>Returns a block over array memory that another party may change.</summary>
    public static Block FromUnsafeSlice(byte[] array) => FromArray(array, 0, array.Length, true);

    /// <summary>Returns a block over array[start, start+length) that another party may change.</summary>
    public static Block FromUnsafeSlice(byte[] array, int start, int length) => FromArray(array, start, length, true);

    private static Block FromArray(byte[] array, int start, int length, bool needSafecopy)
    {
        _ = array.AsSpan(start, length); // bounds check
        return length == 0 ? default : new Block(array, start, length, needSafecopy);
    }

    /// <summary>Returns a block over host memory that only the caller can change.</summary>
    public static Block FromSafePointer(nint ptr, int length) => FromPointer(ptr, length, false);

    /// <summary>Returns a block over host memory that another party may change.</summary>
    public static Block FromUnsafePointer(nint ptr, int length) => FromPointer(ptr, length, true);

    private static Block FromPointer(nint ptr, int length, bool needSafecopy)
    {
        nuint u = (nuint)ptr;
        if (u + (nuint)length < u)
        {
            ThrowOverflow(u, length);
        }
        return new Block(null, ptr, length, needSafecopy);
    }

    /// <summary>Returns the block without its first n bytes. Throws if n is negative.</summary>
    public Block DropFirst(int n)
    {
        if (n < 0)
        {
            ThrowInvalidN(n);
        }
        return DropFirst64((ulong)n);
    }

    /// <summary>Returns the block without its first n bytes.</summary>
    public Block DropFirst64(ulong n) =>
        n >= (ulong)_length ? default : new Block(_array, _start + (nint)n, _length - (int)n, _needSafecopy);

    /// <summary>Returns the first n bytes of the block. Throws if n is negative.</summary>
    public Block TakeFirst(int n)
    {
        if (n < 0)
        {
            ThrowInvalidN(n);
        }
        return TakeFirst64((ulong)n);
    }

    /// <summary>Returns the first n bytes of the block.</summary>
    public Block TakeFirst64(ulong n)
    {
        if (n == 0)
        {
            return default;
        }
        return n >= (ulong)_length ? this : new Block(_array, _start, (int)n, _needSafecopy);
    }

    /// <summary>Returns the block's memory (Go: ToSlice).</summary>
    public Span<byte> ToSpan() =>
        _array is not null ? _array.AsSpan((int)_start, _length) : HostMemory.Span(_start, _length);

    /// <summary>Returns the host address of a pointer block.</summary>
    public nint Addr => _array is null ? _start : throw new InvalidOperationException("array-backed Block has no stable address");

    /// <summary>The backing array, or null for a pointer block.</summary>
    public byte[]? Array => _array;

    /// <summary>The offset into <see cref="Array"/>, or the host address.</summary>
    public nint Start => _start;

    /// <summary>The length in bytes.</summary>
    public int Len => _length;

    /// <summary>Reports whether the memory may change under the caller.</summary>
    public bool NeedSafecopy => _needSafecopy;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static Block Raw(byte[]? array, nint start, int length, bool needSafecopy) => new(array, start, length, needSafecopy);

    internal Block WithNeedSafecopy(bool v) => new(_array, _start, _length, v);

    /// <summary>Formats the block as Go does. Array blocks show offsets into the array.</summary>
    public override string ToString()
    {
        if (_array is null && _start == 0 && _length == 0)
        {
            return "<nil>";
        }
        var c = CultureInfo.InvariantCulture;
        string prefix = _array is null ? "" : "array+";
        return $"[{prefix}0x{((ulong)_start).ToString("x", c)}-0x{((ulong)_start + (ulong)_length).ToString("x", c)}){(_needSafecopy ? "*" : "")}";
    }

    /// <summary>Copies min(dst.Len, src.Len) bytes. n is the count copied.</summary>
    public static Errno Copy(Block dst, Block src, out int n)
    {
        Span<byte> d = dst.ToSpan();
        ReadOnlySpan<byte> s = src.ToSpan();
        n = Math.Min(d.Length, s.Length);
        if ((dst._needSafecopy || src._needSafecopy) && SafecopyHost.Enabled)
        {
            // Go copies with safecopy when either side needs it. The span
            // form of copyN gives the same count and fault as CopyIn and
            // CopyOut when only one side can fault.
            if (n == 0)
            {
                return Errno.NOERRNO;
            }
            n = (int)SafecopyHost.Copy(d[..n], s[..n], out SafecopyResult f);
            return f.Signal == 0 ? Errno.NOERRNO : FaultErrno(f.Signal);
        }
        // Without fault recovery both paths are a memmove.
        CopyBytes(s[..n], d);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Copies src to the start of dst, which holds at least src.Length bytes
    /// (Go: safemem.Copy from a safe slice). n is the count copied.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno CopyFromSpan(Block dst, ReadOnlySpan<byte> src, out int n)
    {
        Span<byte> d = dst.ToSpan()[..src.Length];
        if (dst._needSafecopy && SafecopyHost.Enabled && src.Length != 0)
        {
            n = (int)SafecopyHost.Copy(d, src, out SafecopyResult f);
            return f.Signal == 0 ? Errno.NOERRNO : FaultErrno(f.Signal);
        }
        CopyBytes(src, d);
        n = src.Length;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Copies dst.Length bytes from the start of src into dst (Go:
    /// safemem.Copy into a safe slice). n is the count copied.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static Errno CopyToSpan(Span<byte> dst, Block src, out int n)
    {
        ReadOnlySpan<byte> s = src.ToSpan()[..dst.Length];
        if (src._needSafecopy && SafecopyHost.Enabled && dst.Length != 0)
        {
            n = (int)SafecopyHost.Copy(dst, s, out SafecopyResult f);
            return f.Signal == 0 ? Errno.NOERRNO : FaultErrno(f.Signal);
        }
        CopyBytes(s, dst);
        n = dst.Length;
        return Errno.NOERRNO;
    }

    /// <summary>The Errno form of a safecopy fault (Go: SegvError or BusError).</summary>
    public static Errno FaultErrno(ulong signal) => signal == 7 ? GoErr.SafecopyBus : GoErr.SafecopySegv;

    // Span.CopyTo calls the native memmove above 2 KiB on x64 and arm64,
    // through a GC transition that costs more than a managed copy of a few
    // pages. Copy medium spans in managed chunks instead.
    private const int ManagedCopyChunk = 2048;
    private const int NativeCopyMin = 16384;

    /// <summary>
    /// Copies src to the start of dst, like src.CopyTo(dst), but in managed
    /// 2 KiB chunks for medium lengths. Overlapping spans fall back to CopyTo.
    /// </summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static void CopyBytes(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        if (src.Length <= ManagedCopyChunk || src.Length >= NativeCopyMin)
        {
            src.CopyTo(dst);
            return;
        }
        CopyChunked(src, dst);
    }

    private static void CopyChunked(ReadOnlySpan<byte> src, Span<byte> dst)
    {
        if (src.Overlaps(dst) || dst.Length < src.Length)
        {
            src.CopyTo(dst);
            return;
        }
        int off = 0;
        for (; off + ManagedCopyChunk <= src.Length; off += ManagedCopyChunk)
        {
            src.Slice(off, ManagedCopyChunk).CopyTo(dst.Slice(off, ManagedCopyChunk));
        }
        src[off..].CopyTo(dst[off..]);
    }

    /// <summary>Zeroes dst. n is the count zeroed.</summary>
    public static Errno Zero(Block dst, out int n)
    {
        if (dst._needSafecopy && SafecopyHost.Enabled && dst._length != 0)
        {
            n = (int)SafecopyHost.ZeroOut(dst.ToSpan(), out SafecopyResult f);
            return f.Signal == 0 ? Errno.NOERRNO : FaultErrno(f.Signal);
        }
        dst.ToSpan().Clear();
        n = dst._length;
        return Errno.NOERRNO;
    }

    /// <summary>Atomically swaps the first 4 bytes. Throws if the block is shorter.</summary>
    public static Errno SwapUint32(Block b, uint value, out uint old)
    {
        if (b._length < 4)
        {
            ThrowInsufficient(b._length);
        }
        if (!b.IsAligned(4))
        {
            old = 0;
            return Errno.EFAULT;
        }
        if (b._array is null && SafecopyHost.Enabled)
        {
            SafecopyResult r = SafecopyHost.SwapUint32(b._start, value);
            old = r.Signal == 0 ? (uint)r.Value : 0;
            return r.Signal == 0 ? Errno.NOERRNO : FaultErrno(r.Signal);
        }
        old = Interlocked.Exchange(ref b.RefAt<uint>(), value);
        return Errno.NOERRNO;
    }

    /// <summary>Atomically swaps the first 8 bytes. Throws if the block is shorter.</summary>
    public static Errno SwapUint64(Block b, ulong value, out ulong old)
    {
        if (b._length < 8)
        {
            ThrowInsufficient(b._length);
        }
        if (!b.IsAligned(8))
        {
            old = 0;
            return Errno.EFAULT;
        }
        if (b._array is null && SafecopyHost.Enabled)
        {
            SafecopyResult r = SafecopyHost.SwapUint64(b._start, value);
            old = r.Signal == 0 ? r.Value : 0;
            return r.Signal == 0 ? Errno.NOERRNO : FaultErrno(r.Signal);
        }
        old = Interlocked.Exchange(ref b.RefAt<ulong>(), value);
        return Errno.NOERRNO;
    }

    /// <summary>Atomic compare-and-swap on the first 4 bytes. prev is the old value.</summary>
    public static Errno CompareAndSwapUint32(Block b, uint old, uint value, out uint prev)
    {
        if (b._length < 4)
        {
            ThrowInsufficient(b._length);
        }
        if (!b.IsAligned(4))
        {
            prev = 0;
            return Errno.EFAULT;
        }
        if (b._array is null && SafecopyHost.Enabled)
        {
            SafecopyResult r = SafecopyHost.CompareAndSwapUint32(b._start, old, value);
            prev = r.Signal == 0 ? (uint)r.Value : 0;
            return r.Signal == 0 ? Errno.NOERRNO : FaultErrno(r.Signal);
        }
        prev = Interlocked.CompareExchange(ref b.RefAt<uint>(), value, old);
        return Errno.NOERRNO;
    }

    /// <summary>Atomically loads the first 4 bytes.</summary>
    public static Errno LoadUint32(Block b, out uint value)
    {
        if (b._length < 4)
        {
            ThrowInsufficient(b._length);
        }
        if (!b.IsAligned(4))
        {
            value = 0;
            return Errno.EFAULT;
        }
        if (b._array is null && SafecopyHost.Enabled)
        {
            SafecopyResult r = SafecopyHost.LoadUint32(b._start);
            value = r.Signal == 0 ? (uint)r.Value : 0;
            return r.Signal == 0 ? Errno.NOERRNO : FaultErrno(r.Signal);
        }
        value = Volatile.Read(ref b.RefAt<uint>());
        return Errno.NOERRNO;
    }

    // Array data starts 8-byte aligned on 64-bit runtimes, so the offset
    // decides alignment. Go's safecopy reports misalignment as EFAULT.
    private bool IsAligned(int a) => (_start & (a - 1)) == 0;

    private ref T RefAt<T>() where T : unmanaged =>
        ref _array is not null
            ? ref MemoryMarshal.Cast<byte, T>(_array.AsSpan((int)_start, Unsafe.SizeOf<T>()))[0]
            : ref HostMemory.Ref<T>(_start);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowInvalidN(int n) => throw new ArgumentOutOfRangeException(nameof(n), $"invalid n: {n}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowInsufficient(int len) => throw new ArgumentException($"insufficient length: {len}");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowOverflow(nuint p, int len) =>
        throw new ArgumentException($"ptr 0x{((ulong)p).ToString("x", CultureInfo.InvariantCulture)} + len 0x{len.ToString("x", CultureInfo.InvariantCulture)} overflows");
}

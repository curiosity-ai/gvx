// Port of pkg/tcpip/link/sharedmem/pipe/pipe.go and pipe_unsafe.go.

using System.Runtime.CompilerServices;
using Gvx.Interop;

namespace Gvx.Tcpip.Link.Sharedmem.Pipe;

/// <summary>Constants of the shared-memory pipe format (pipe.go).</summary>
internal static class PipeFormat
{
    public const ulong Jump = (ulong)uint.MaxValue + 1;
    public const ulong OffsetMask = uint.MaxValue;
    public const ulong RevolutionMask = ~OffsetMask;
    public const ulong SizeOfSlotHeader = 8;
    public const ulong SlotFree = 1UL << 63;
    public const ulong SlotSizeMask = uint.MaxValue;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong PayloadToSlotSize(ulong payloadSize)
    {
        ulong s = SizeOfSlotHeader + payloadSize;
        return (s + SizeOfSlotHeader - 1) & ~(SizeOfSlotHeader - 1);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public static ulong SlotToPayloadSize(ulong offset) => offset - SizeOfSlotHeader;
}

/// <summary>
/// The memory a pipe lives in (pipe.go's pipe). Go holds a byte slice; the port holds the
/// base address and length of memory that the caller keeps mapped or pinned, because the
/// ring is shared with another process and read with 64-bit atomics.
/// </summary>
internal struct PipeBuffer
{
    private nint _base;
    private int _len;

    public readonly int Length => _len;

    public readonly nint Base => _base;

    /// <summary>Uses the memory rounded down to a multiple of the slot header size.</summary>
    public void Init(nint addr, int length)
    {
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length));
        }
        _base = addr;
        _len = length & ~((int)PipeFormat.SizeOfSlotHeader - 1);
    }

    public readonly Span<byte> Bytes() => _base == 0 ? default : HostMemory.Span(_base, _len);

    /// <summary>Returns the payload of the slot at idx (data).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly Span<byte> Data(ulong idx, ulong size)
    {
        ulong off = (idx & PipeFormat.OffsetMask) + PipeFormat.SizeOfSlotHeader;
        if (off > (ulong)_len || size > (ulong)_len - off)
        {
            ThrowRange();
        }
        return HostMemory.Span(_base + (nint)off, (int)size);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private readonly ref ulong Slot(ulong idx)
    {
        ulong off = idx & PipeFormat.OffsetMask;
        if (off + 8 > (ulong)_len)
        {
            ThrowRange();
        }
        return ref HostMemory.Ref<ulong>(_base + (nint)off);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void Write(ulong idx, ulong v) => Slot(idx) = v;

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly void WriteAtomic(ulong idx, ulong v) => Volatile.Write(ref Slot(idx), v);

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    public readonly ulong ReadAtomic(ulong idx) => Volatile.Read(ref Slot(idx));

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowRange() => throw new IndexOutOfRangeException();
}

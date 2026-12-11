// Writable host memory at a stable address, for hypervisor backends that map
// host pages into a guest (hvcommon.Stage2Backend.AllocCopy). Go hands such
// memory around as a []byte whose address never changes; .NET needs either
// native memory or a pinned array for that.
//
// Why unsafe: the hypervisor and the copy logic address the buffer by its
// host address, and a span over native memory needs a raw pointer.

using System.Runtime.InteropServices;

namespace Gvx.Interop;

/// <summary>
/// A block of writable host memory with a fixed address: aligned native
/// memory or a pinned managed array. Dispose releases it.
/// </summary>
public sealed unsafe class HostBuffer : IDisposable
{
    private byte* _base;
    private readonly ulong _length;
    private readonly bool _native;
    private GCHandle _pin;

    private HostBuffer(byte* p, ulong length, bool native, GCHandle pin)
    {
        _base = p;
        _length = length;
        _native = native;
        _pin = pin;
    }

    /// <summary>
    /// Allocates length zeroed bytes of native memory aligned to alignment, a
    /// power of two. A zero length yields an empty buffer at address 0.
    /// </summary>
    public static HostBuffer Allocate(ulong length, ulong alignment = 4096)
    {
        if (alignment == 0 || (alignment & (alignment - 1)) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(alignment), "alignment must be a power of two");
        }
        if (length == 0)
        {
            return new HostBuffer(null, 0, false, default);
        }
        byte* p = (byte*)NativeMemory.AlignedAlloc((nuint)length, (nuint)alignment);
        NativeMemory.Clear(p, (nuint)length);
        return new HostBuffer(p, length, true, default);
    }

    /// <summary>Pins array for the life of the buffer and views its bytes.</summary>
    public static HostBuffer Pin(byte[] array)
    {
        var pin = GCHandle.Alloc(array, GCHandleType.Pinned);
        return new HostBuffer((byte*)pin.AddrOfPinnedObject(), (ulong)array.Length, false, pin);
    }

    /// <summary>The host address of the first byte. Zero after Dispose.</summary>
    public nint Address => (nint)_base;

    /// <summary>The length in bytes.</summary>
    public ulong Length => _length;

    /// <summary>Reports whether Dispose has run.</summary>
    public bool IsDisposed => _base == null && _length != 0;

    /// <summary>Returns the bytes [off, off+n). Throws if the range leaves the buffer.</summary>
    public Span<byte> Span(ulong off, int n)
    {
        if (n < 0 || off > _length || (ulong)n > _length - off)
        {
            ThrowRange(off, n);
        }
        ObjectDisposedException.ThrowIf(_base == null && _length != 0, this);
        return new Span<byte>(_base + off, n);
    }

    private void ThrowRange(ulong off, int n) =>
        throw new ArgumentOutOfRangeException(nameof(off), $"range [{off}, +{n}) exceeds buffer of {_length} bytes");

    public void Dispose()
    {
        if (_base == null)
        {
            return;
        }
        if (_native)
        {
            NativeMemory.AlignedFree(_base);
        }
        _base = null;
        if (_pin.IsAllocated)
        {
            _pin.Free();
        }
    }
}

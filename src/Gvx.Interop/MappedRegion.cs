// Read-only views of host memory as spans.
//
// Why unsafe: a memory-mapped file has no managed array behind it, and Span
// cannot address more than 2 GiB from one origin. Images and memory files are
// larger, so callers address them with 64-bit offsets and receive short spans.
// This is the only unsafe code needed for that; see CLAUDE.md "Unsafe code inventory".

using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Gvx.Interop;

/// <summary>
/// A read-only region of bytes addressed with 64-bit offsets. The region is
/// either a private read-only file mapping or a pinned managed array.
/// </summary>
public sealed unsafe class MappedRegion : IDisposable
{
    private byte* _base;
    private readonly ulong _length;
    private readonly MemoryMappedFile? _file;
    private readonly MemoryMappedViewAccessor? _view;
    private GCHandle _pin;

    private MappedRegion(byte* p, ulong length, MemoryMappedFile? file, MemoryMappedViewAccessor? view, GCHandle pin)
    {
        _base = p;
        _length = length;
        _file = file;
        _view = view;
        _pin = pin;
    }

    /// <summary>Region size in bytes.</summary>
    public ulong Length => _length;

    /// <summary>Maps the whole file read-only. An empty file yields an empty region.</summary>
    public static MappedRegion MapFile(SafeFileHandle file)
    {
        long size = RandomAccess.GetLength(file);
        if (size == 0)
        {
            return FromArray([]);
        }
        var mmf = MemoryMappedFile.CreateFromFile(file, null, 0, MemoryMappedFileAccess.Read, HandleInheritability.None, leaveOpen: true);
        try
        {
            var view = mmf.CreateViewAccessor(0, size, MemoryMappedFileAccess.Read);
            byte* p = null;
            view.SafeMemoryMappedViewHandle.AcquirePointer(ref p);
            p += view.PointerOffset;
            return new MappedRegion(p, (ulong)size, mmf, view, default);
        }
        catch
        {
            mmf.Dispose();
            throw;
        }
    }

    /// <summary>Wraps a managed array; the array is pinned until Dispose.</summary>
    public static MappedRegion FromArray(byte[] data)
    {
        var pin = GCHandle.Alloc(data, GCHandleType.Pinned);
        return new MappedRegion((byte*)pin.AddrOfPinnedObject(), (ulong)data.Length, null, null, pin);
    }

    /// <summary>
    /// Returns the span [off, off+n). The caller validates the range against
    /// Length first; this method re-checks it and throws on violation.
    /// </summary>
    public ReadOnlySpan<byte> Span(ulong off, int n)
    {
        if (off > _length || (ulong)n > _length - off || n < 0)
        {
            ThrowRange(off, n);
        }
        ObjectDisposedException.ThrowIf(_base == null, this);
        return new ReadOnlySpan<byte>(_base + off, n);
    }

    /// <summary>A copyable view of the region for inline storage in hot objects.</summary>
    public RegionView View => new(_base, _length);

    /// <summary>
    /// Returns [off, off+n) without re-checking the range. The caller must
    /// have validated off and n against Length (Image.CheckRange does) and
    /// must not call it after Dispose.
    /// </summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    public ReadOnlySpan<byte> SpanUnchecked(ulong off, int n)
    {
        System.Diagnostics.Debug.Assert(_base != null && off <= _length && (ulong)n <= _length - off);
        return new ReadOnlySpan<byte>(_base + off, n);
    }

    private void ThrowRange(ulong off, int n) =>
        throw new ArgumentOutOfRangeException(nameof(off), $"range [{off}, +{n}) exceeds region of {_length} bytes");

    public void Dispose()
    {
        if (_base == null)
        {
            return;
        }
        _base = null;
        if (_view is not null)
        {
            _view.SafeMemoryMappedViewHandle.ReleasePointer();
            _view.Dispose();
            _file!.Dispose();
        }
        if (_pin.IsAllocated)
        {
            _pin.Free();
        }
    }
}

/// <summary>
/// Pointer and length of a MappedRegion, stored inline so reads avoid an
/// object dereference (Go keeps its slice header inline the same way). The
/// owner must reset its copy to default before disposing the region; a
/// default view has length 0, so every range check then fails.
/// </summary>
public readonly unsafe struct RegionView
{
    private readonly byte* _base;
    public readonly ulong Length;

    internal RegionView(byte* p, ulong length)
    {
        _base = p;
        Length = length;
    }

    /// <summary>Returns [off, off+n). The caller has validated the range against Length.</summary>
    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.AggressiveInlining)]
    public ReadOnlySpan<byte> SpanUnchecked(ulong off, int n)
    {
        System.Diagnostics.Debug.Assert(_base != null && off <= Length && (ulong)n <= Length - off);
        return new ReadOnlySpan<byte>(_base + off, n);
    }

    /// <summary>Returns the address of byte off. The caller has validated off against Length.</summary>
    public nint AddressUnchecked(ulong off)
    {
        System.Diagnostics.Debug.Assert(_base != null && off <= Length);
        return (nint)(_base + off);
    }
}

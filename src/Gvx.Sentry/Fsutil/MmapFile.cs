// Port of pkg/sentry/fsutil/mmap_file.go, mmap_no_internal_file.go,
// mmap_unsafe.go, and mmap_file_state.go.
//
// The stateify hooks (afterLoad resets the file descriptor to -1) are not
// ported; Gvx.Sentry does not use the stateify generator yet.

using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;

namespace Gvx.Sentry.Fsutil;

/// <summary>
/// A memmap.File that owns a host file descriptor for a Mappable (Go:
/// fsutil.MmapFile). IncRef may be called on pages without a reference as
/// long as MappableRelease has not been called.
/// </summary>
public interface IMmapFile : IFile
{
    /// <summary>
    /// Sets the file descriptor. It must be called on new objects before
    /// first use. A non-negative fd is owned and closed when no longer in
    /// use. With a negative fd, MapInternal and DataFD never succeed.
    /// Preconditions: MappableRelease has never been called.
    /// </summary>
    void SetFD(long fd);

    /// <summary>
    /// Tells the file that its owning Mappable is being destroyed. The file
    /// keeps the descriptor, and stays valid, until every page reference is gone.
    /// </summary>
    void MappableRelease();
}

/// <summary>Package-level helpers of pkg/sentry/fsutil.</summary>
public static partial class Fsutil
{
    /// <summary>
    /// Returns a block over a host mapping of a file (Go:
    /// unsafeBlockFromMapping). The host file's length is not under our
    /// control, so touching it may raise SIGBUS; the block requires safecopy.
    /// </summary>
    internal static Block UnsafeBlockFromMapping(nint addr, int size) => Block.FromUnsafePointer(addr, size);
}

/// <summary>
/// Reference counting for MmapFile implementations that do not unmap pages
/// with zero references, so need no per-page counts (Go: fsutil.MmapFileRefs).
/// </summary>
public class MmapFileRefs
{
    /// <summary>Called once MappableRelease has been called and every page reference is released.</summary>
    public Func<Errno>? Closer;

    // The sum of page reference counts over the file, plus long.MinValue
    // (the sign bit) once MappableRelease has been called.
    private Gvx.AtomicBitops.Int64 _refs;

    /// <summary>The saved reference word (Go: the refs field), for checkpoints.</summary>
    internal long SavedRefs
    {
        get => _refs.Load();
        set => _refs.Store(value);
    }

    /// <summary>Implements MmapFile.MappableRelease.</summary>
    public void MappableRelease()
    {
        while (true)
        {
            long refs = _refs.Load();
            if (refs < 0)
            {
                return; // MappableRelease already called
            }
            if (!_refs.CompareAndSwap(refs, refs + long.MinValue))
            {
                continue;
            }
            if (refs == 0)
            {
                Close();
            }
            return;
        }
    }

    /// <summary>Implements memmap.File.IncRef.</summary>
    public void IncRef(FileRange fr, uint memCgID)
    {
        long n = (long)(fr.Length() >> HostArch.PageShift);
        while (true)
        {
            long refs = _refs.Load();
            if (refs == long.MinValue)
            {
                throw new InvalidOperationException("IncRef called with zero references after MappableRelease");
            }
            long realRefs = refs & long.MaxValue;
            if (realRefs + n < realRefs)
            {
                ThrowOverflow(realRefs, refs, n, fr);
            }
            if (_refs.CompareAndSwap(refs, refs + n))
            {
                return;
            }
        }
    }

    /// <summary>Implements memmap.File.DecRef.</summary>
    public void DecRef(FileRange fr)
    {
        long n = (long)(fr.Length() >> HostArch.PageShift);
        while (true)
        {
            long refs = _refs.Load();
            long realRefs = refs & long.MaxValue;
            if (realRefs < n)
            {
                ThrowUnderflow(realRefs, refs, n, fr);
            }
            long newRefs = refs - n;
            if (!_refs.CompareAndSwap(refs, newRefs))
            {
                continue;
            }
            if (newRefs == long.MinValue)
            {
                Close();
            }
            return;
        }
    }

    private void Close()
    {
        Errno err = Closer!();
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"fsutil.MmapFileRefs: {Closer.Target?.GetType().Name}.Close failed: {err.Message()}");
        }
    }

    // Go's %#x of an int64: a sign, then the magnitude.
    private static string GoHex(long v) =>
        v < 0 ? "-0x" + unchecked((ulong)-v).ToString("x", System.Globalization.CultureInfo.InvariantCulture) : "0x" + v.ToString("x", System.Globalization.CultureInfo.InvariantCulture);

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowOverflow(long realRefs, long refs, long n, FileRange fr) =>
        throw new InvalidOperationException($"fsutil.MmapFileRefs reference count {realRefs} ({GoHex(refs)}) + {n} ({fr}) overflows");

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowUnderflow(long realRefs, long refs, long n, FileRange fr) =>
        throw new InvalidOperationException($"fsutil.MmapFileRefs reference count {realRefs} ({GoHex(refs)}) < {n} ({fr})");
}

/// <summary>
/// An MmapFile whose MapInternal fails, for device files that cannot be (or
/// have not been tested to be) mapped into the sentry. It may still be mapped
/// into application address spaces, except on platform/kvm. Set Closer to
/// Close before calling MappableRelease (Go: fsutil.MmapNoInternalFile).
/// </summary>
public class MmapNoInternalFile : MmapFileRefs, IMmapFile
{
    // Immutable after SetFD.
    private long _fd;

    /// <summary>Implements MmapFile.SetFD.</summary>
    public void SetFD(long fd) => _fd = fd;

    /// <summary>Closes the descriptor; the Closer for MmapFileRefs.</summary>
    public Errno Close()
    {
        Errno err = Errno.NOERRNO;
        if (_fd >= 0)
        {
            err = Gvx.Host.HostErrno.FromResult(Posix.Close((int)_fd));
            _fd = -1;
        }
        return err;
    }

    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs) => MemmapPkg.NoMapInternal(out bs);

    public MemoryType MemoryType() => MemmapPkg.NoMapInternalMemoryType();

    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    public Errno DataFD(FileRange fr, out long fd)
    {
        fd = _fd;
        return Errno.NOERRNO;
    }

    public long FD() => _fd;
}

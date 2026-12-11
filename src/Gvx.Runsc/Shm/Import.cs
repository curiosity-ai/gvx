// Port of pkg/gvx/shm/import.go.
//
// Go returns errors that wrap sentinel values with %w. The port throws
// ShmException with Go's message; its Kind names the sentinel that
// errors.Is would match. Memmap methods return Errno as elsewhere.

using System.Globalization;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Memmap;
using Gvx.Sync;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;

namespace Gvx.Shm;

/// <summary>The sentinel that an import error wraps (Go's Err* values).</summary>
public enum ShmError
{
    /// <summary>No sentinel: a host error such as a failed fstat or mmap.</summary>
    Other,

    /// <summary>ErrInvalidRange.</summary>
    InvalidRange,

    /// <summary>ErrMisaligned.</summary>
    Misaligned,

    /// <summary>ErrQuotaExceeded.</summary>
    QuotaExceeded,

    /// <summary>ErrUnsealedMemory.</summary>
    UnsealedMemory,

    /// <summary>ErrUnsupportedBackend.</summary>
    UnsupportedBackend,

    /// <summary>ErrImporterClosed.</summary>
    ImporterClosed,
}

/// <summary>An import error with Go's message. Kind is the wrapped sentinel.</summary>
public sealed class ShmException(ShmError kind, string message, Errno hostErr = Errno.NOERRNO) : Exception(message)
{
    /// <summary>The sentinel errors.Is matches, or Other.</summary>
    public ShmError Kind { get; } = kind;

    /// <summary>The host errno that Other errors wrap, or NOERRNO.</summary>
    public Errno HostErr { get; } = hostErr;
}

/// <summary>The host whose backing an importer uses (the GOOS of Go's build).</summary>
internal enum ShmHost
{
    Linux,
    Darwin,
    Windows,
}

/// <summary>Package-level values of pkg/gvx/shm.</summary>
public static class Shm
{
    /// <summary>The default per-sandbox imported shared-memory budget cap: 4 GiB.</summary>
    public const ulong DefaultMaxQuotaBytes = 4UL << 30;

    internal const string ErrInvalidRange = "shm: invalid range";
    internal const string ErrMisaligned = "shm: offset or size not aligned to host mapping granularity";
    internal const string ErrQuotaExceeded = "shm: per-sandbox shared-memory quota exceeded";
    internal const string ErrUnsealedMemory = "shm: backing memfd requires F_SEAL_SHRINK";
    internal const string ErrUnsupportedBackend = "shm: shared-memory import unsupported on this platform";
    internal const string ErrImporterClosed = "shm: importer closed";

    /// <summary>
    /// The default per-sandbox imported shared-memory quota: min(4 GiB, 25% of
    /// hostRAM). When hostRAM is zero, it returns 4 GiB.
    /// </summary>
    public static ulong DefaultQuotaBytes(ulong hostRAM)
    {
        if (hostRAM == 0)
        {
            return DefaultMaxQuotaBytes;
        }
        ulong quarter = hostRAM / 4;
        if (quarter == 0)
        {
            return HostArch.PageSize;
        }
        return Math.Min(DefaultMaxQuotaBytes, quarter);
    }

    internal static ShmHost CurrentHost =>
        OperatingSystem.IsWindows() ? ShmHost.Windows :
        OperatingSystem.IsMacOS() ? ShmHost.Darwin : ShmHost.Linux;

    internal static string Hex(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    internal static string Dec(ulong v) => v.ToString(CultureInfo.InvariantCulture);

    internal static string Dec(long v) => v.ToString(CultureInfo.InvariantCulture);
}

/// <summary>Configures one per-sandbox Importer (Go: shm.Options).</summary>
public record struct Options(string PlatformName, ulong HostMappingAlign, ulong QuotaBytes);

/// <summary>
/// Owns the per-sandbox imported shared-memory quota and tracks active
/// sandbox claims (Go: shm.Importer).
/// </summary>
public sealed class Importer
{
    private readonly string _platformName;
    private readonly ulong _align;
    private readonly ulong _quotaBytes;
    private readonly ShmHost _host;

    private readonly Lock _mu = new();
    private ulong _usedBytes;
    private bool _everUsed;
    private bool _closed;
    private readonly HashSet<ImportedRegion> _regions = new(ReferenceEqualityComparer.Instance);

    /// <summary>Constructs a per-sandbox Importer (Go: NewImporter).</summary>
    public Importer(Options opts)
        : this(opts, Shm.CurrentHost)
    {
    }

    /// <summary>Constructs an importer with another host's backing, for tests.</summary>
    internal Importer(Options opts, ShmHost host)
    {
        _platformName = opts.PlatformName ?? "";
        _align = opts.HostMappingAlign == 0 ? HostArch.PageSize : opts.HostMappingAlign;
        _quotaBytes = opts.QuotaBytes == 0 ? Shm.DefaultMaxQuotaBytes : opts.QuotaBytes;
        _host = host;
    }

    /// <summary>The required offset and size alignment in bytes.</summary>
    public ulong Alignment() => _align;

    /// <summary>The maximum total imported bytes permitted for this sandbox.</summary>
    public ulong QuotaBytes() => _quotaBytes;

    /// <summary>The currently charged bytes across regions that are still mapped.</summary>
    public ulong UsedBytes()
    {
        lock (_mu)
        {
            return _usedBytes;
        }
    }

    /// <summary>Reports whether at least one region was imported into this sandbox.</summary>
    public bool HasImported()
    {
        lock (_mu)
        {
            return _everUsed;
        }
    }

    /// <summary>
    /// Validates alignment, sealing, and quota, then maps fd into Sentry
    /// address space without execute permission. Throws ShmException.
    /// </summary>
    public ImportedRegion ImportFD(long fd, ulong offset, ulong size, bool writable)
    {
        if (size == 0 || offset + size < offset)
        {
            throw new ShmException(ShmError.InvalidRange, $"{Shm.ErrInvalidRange}: offset={Shm.Hex(offset)} size={Shm.Hex(size)}");
        }
        if (offset % _align != 0 || size % _align != 0)
        {
            throw new ShmException(ShmError.Misaligned, $"{Shm.ErrMisaligned}: offset={Shm.Hex(offset)} size={Shm.Hex(size)} align={Shm.Hex(_align)}");
        }
        Charge(size);
        IBackingView backing;
        try
        {
            backing = ShmBacking.Map(_host, _platformName, fd, offset, size, writable);
        }
        catch
        {
            ReleaseCharge(size);
            throw;
        }
        return Track(new ImportedRegion(this, backing, size, size, writable));
    }

    /// <summary>
    /// Validates an untrusted descriptor whose host size may be rounded up to
    /// HostMappingAlign above guestSize. Maps the whole host view, checks base
    /// alignment, charges the host size, and limits guest mappings to
    /// guestSize. Throws ShmException.
    /// </summary>
    public ImportedRegion ImportWholeFD(long fd, ulong guestSize, ulong maxHostSize, bool writable)
    {
        if (guestSize == 0 || guestSize % HostArch.PageSize != 0)
        {
            throw new ShmException(ShmError.InvalidRange, $"{Shm.ErrInvalidRange}: guest size {Shm.Dec(guestSize)}");
        }
        ulong hostSize = ShmBacking.Stat(_host, fd);
        if (hostSize == 0 || hostSize < guestSize || (maxHostSize > 0 && hostSize > maxHostSize))
        {
            throw new ShmException(ShmError.InvalidRange, $"{Shm.ErrInvalidRange}: host size {Shm.Dec(hostSize)}, guest size {Shm.Dec(guestSize)}, max {Shm.Dec(maxHostSize)}");
        }
        if (hostSize % _align != 0)
        {
            throw new ShmException(ShmError.Misaligned, $"{Shm.ErrMisaligned}: host size {Shm.Hex(hostSize)} align {Shm.Hex(_align)}");
        }
        Charge(hostSize);
        IBackingView backing;
        try
        {
            backing = ShmBacking.Map(_host, _platformName, fd, 0, hostSize, writable);
        }
        catch
        {
            ReleaseCharge(hostSize);
            throw;
        }
        if (backing.Length > 0 && (ulong)backing.Base % _align != 0)
        {
            backing.Unmap();
            ReleaseCharge(hostSize);
            throw new ShmException(ShmError.Misaligned, $"{Shm.ErrMisaligned}: mapped base {Shm.Hex((ulong)backing.Base)} align {Shm.Hex(_align)}");
        }
        return Track(new ImportedRegion(this, backing, guestSize, hostSize, writable));
    }

    private void Charge(ulong size)
    {
        lock (_mu)
        {
            if (_closed)
            {
                throw new ShmException(ShmError.ImporterClosed, Shm.ErrImporterClosed);
            }
            if (_usedBytes + size < _usedBytes || _usedBytes + size > _quotaBytes)
            {
                throw new ShmException(ShmError.QuotaExceeded, $"{Shm.ErrQuotaExceeded}: requested={Shm.Dec(size)} used={Shm.Dec(_usedBytes)} quota={Shm.Dec(_quotaBytes)}");
            }
            _usedBytes += size;
        }
    }

    private ImportedRegion Track(ImportedRegion r)
    {
        bool closed;
        lock (_mu)
        {
            closed = _closed;
            if (!closed)
            {
                _everUsed = true;
                _regions.Add(r);
            }
        }
        if (closed)
        {
            r.Release();
            throw new ShmException(ShmError.ImporterClosed, Shm.ErrImporterClosed);
        }
        return r;
    }

    /// <summary>
    /// Drops all sandbox claims held by the importer. A region unmaps its host
    /// view only once its claim and all page references reach zero.
    /// </summary>
    public void ReleaseAll()
    {
        ImportedRegion[] regs;
        lock (_mu)
        {
            _closed = true;
            regs = [.. _regions];
            _regions.Clear();
        }
        foreach (ImportedRegion r in regs)
        {
            r.DropClaim();
        }
    }

    internal void ReleaseCharge(ulong size)
    {
        lock (_mu)
        {
            _usedBytes = _usedBytes >= size ? _usedBytes - size : 0;
        }
    }

    internal void Untrack(ImportedRegion r)
    {
        lock (_mu)
        {
            _regions.Remove(r);
        }
    }
}

/// <summary>
/// An imported host shared-memory mapping as a non-executable Mappable and
/// File (Go: shm.ImportedRegion).
/// </summary>
public sealed class ImportedRegion : IMappable, IFile
{
    private readonly Importer _importer;
    private readonly ulong _size;
    private readonly ulong _hostSize;
    private readonly bool _writable;

    // A hot lock on the fault path: CrossGoroutineMutex is cheaper than Lock.
    private CrossGoroutineMutex _mu;
    private IBackingView? _backing;
    private bool _claimed;
    private long _pageRefs;
    private long _mappingRefs;
    private bool _unmapped;

    internal ImportedRegion(Importer importer, IBackingView backing, ulong size, ulong hostSize, bool writable)
    {
        _importer = importer;
        _backing = backing;
        _size = size;
        _hostSize = hostSize;
        _writable = writable;
        _claimed = true;
    }

    /// <summary>The guest-visible byte length of the region.</summary>
    public ulong Size() => _size;

    /// <summary>The host backing byte length charged to the sandbox quota.</summary>
    public ulong HostSize() => _hostSize > 0 ? _hostSize : _size;

    /// <summary>Reports whether guest mappings may write to this region.</summary>
    public bool Writable() => _writable;

    /// <summary>
    /// The host bytes while the mapping stays alive, or an empty span after
    /// the region unmaps. The span is valid only while the caller holds a
    /// claim or a page reference.
    /// </summary>
    public Span<byte> Bytes()
    {
        _mu.Lock();
        try
        {
            if (_unmapped || _backing is null)
            {
                return default;
            }
            return _backing.Bytes();
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Reports whether the host view has been unmapped.</summary>
    public bool Unmapped()
    {
        _mu.Lock();
        try
        {
            return _unmapped;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>
    /// Drops the caller's claim. Without guest page or mapping references, it
    /// unmaps the host view and returns its quota at once.
    /// </summary>
    public void Release()
    {
        _importer.Untrack(this);
        DropClaim();
    }

    internal void DropClaim()
    {
        _mu.Lock();
        try
        {
            if (!_claimed)
            {
                return;
            }
            _claimed = false;
            MaybeUnmapLocked();
        }
        finally
        {
            _mu.Unlock();
        }
    }

    private void MaybeUnmapLocked()
    {
        if (_unmapped || _claimed || _pageRefs > 0 || _mappingRefs > 0)
        {
            return;
        }
        _unmapped = true;
        IBackingView? b = _backing;
        _backing = null;
        b?.Unmap();
        _importer.ReleaseCharge(HostSize());
    }

    /// <inheritdoc/>
    public void IncRef(FileRange fr, uint memCgID)
    {
        if (fr.Length() == 0)
        {
            return;
        }
        _mu.Lock();
        try
        {
            _pageRefs += (long)(fr.Length() / HostArch.PageSize);
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <inheritdoc/>
    public void DecRef(FileRange fr)
    {
        if (fr.Length() == 0)
        {
            return;
        }
        _mu.Lock();
        try
        {
            long pages = (long)(fr.Length() / HostArch.PageSize);
            _pageRefs = _pageRefs >= pages ? _pageRefs - pages : 0;
            MaybeUnmapLocked();
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>Implements memmap.File.MapInternal. It refuses execute access.</summary>
    public Errno MapInternal(FileRange fr, AccessType at, out BlockSeq bs)
    {
        bs = default;
        if (at.Execute)
        {
            return Errno.EACCES;
        }
        if (at.Write && !_writable)
        {
            return Errno.EACCES;
        }
        if (!fr.WellFormed() || fr.Length() == 0 || fr.End > _size)
        {
            return Errno.EINVAL;
        }
        _mu.Lock();
        try
        {
            if (_unmapped || _backing is null)
            {
                return Errno.EIO;
            }
            bs = BlockSeq.Of(Block.FromSafePointer(_backing.Base + (nint)fr.Start, checked((int)fr.Length())));
            return Errno.NOERRNO;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <inheritdoc/>
    public MemoryType MemoryType() => MemmapPkg.DefaultMemoryType();

    /// <inheritdoc/>
    public Errno BufferReadAt(ulong off, Span<byte> dst, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    /// <inheritdoc/>
    public Errno BufferWriteAt(ulong off, ReadOnlySpan<byte> src, out ulong n) => MemmapPkg.NoBufferedIOFallback(out n);

    /// <inheritdoc/>
    public Errno DataFD(FileRange fr, out long fd)
    {
        fd = -1;
        if (!fr.WellFormed() || fr.Length() == 0 || fr.End > _size)
        {
            return Errno.EINVAL;
        }
        _mu.Lock();
        try
        {
            if (_unmapped || _backing is null)
            {
                return Errno.EIO;
            }
            long f = _backing.Fd;
            if (f < 0)
            {
                return Errno.ENOSYS;
            }
            fd = f;
            return Errno.NOERRNO;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <inheritdoc/>
    public long FD()
    {
        _mu.Lock();
        try
        {
            return _unmapped || _backing is null ? -1 : _backing.Fd;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <summary>
    /// Enforces the non-executable and writability constraints of the region
    /// on opts before a guest mapping.
    /// </summary>
    public Errno ConfigureMMap(MMapOpts opts)
    {
        if (opts.Perms.Execute)
        {
            return Errno.EACCES;
        }
        opts.MaxPerms = opts.MaxPerms with { Execute = false };
        if (!_writable)
        {
            if (opts.Perms.Write && !opts.Private)
            {
                return Errno.EACCES;
            }
            if (!opts.Private)
            {
                opts.MaxPerms = opts.MaxPerms with { Write = false };
            }
        }
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public Errno AddMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        if (writable && !_writable)
        {
            return Errno.EACCES;
        }
        ulong end = offset + ar.Length();
        if (end < offset || end > _size)
        {
            return Errno.EINVAL;
        }
        _mu.Lock();
        try
        {
            if (_unmapped || _backing is null)
            {
                return Errno.EIO;
            }
            _mappingRefs++;
            return Errno.NOERRNO;
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <inheritdoc/>
    public void RemoveMapping(IContext ctx, IMappingSpace ms, AddrRange ar, ulong offset, bool writable)
    {
        _mu.Lock();
        try
        {
            if (_mappingRefs > 0)
            {
                _mappingRefs--;
            }
            MaybeUnmapLocked();
        }
        finally
        {
            _mu.Unlock();
        }
    }

    /// <inheritdoc/>
    public Errno CopyMapping(IContext ctx, IMappingSpace ms, AddrRange srcAR, AddrRange dstAR, ulong offset, bool writable) =>
        AddMapping(ctx, ms, dstAR, offset, writable);

    /// <summary>Implements memmap.Mappable.Translate. It refuses execute access.</summary>
    public Errno Translate(IContext ctx, MappableRange required, MappableRange optional, AccessType at, out Translation[] ts, out bool busError)
    {
        ts = [];
        busError = false;
        if (at.Execute || (at.Write && !_writable))
        {
            return Errno.EACCES;
        }
        if (required.End > _size)
        {
            busError = true;
            return Errno.EFAULT;
        }
        ulong end = Math.Min(optional.End, _size);
        bool alive;
        _mu.Lock();
        try
        {
            alive = !_unmapped && _backing is not null;
        }
        finally
        {
            _mu.Unlock();
        }
        if (!alive)
        {
            busError = true;
            return Errno.EIO;
        }
        ts = [new Translation(new MappableRange(optional.Start, end), this, optional.Start, new AccessType(true, _writable, false))];
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public bool MayUseHugepages() => false;

    /// <inheritdoc/>
    public Errno InvalidateUnsavable(IContext ctx) => Errno.NOERRNO;
}

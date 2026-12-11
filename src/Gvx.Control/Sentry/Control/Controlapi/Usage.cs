// Port of pkg/sentry/control/controlapi/usage.go: memory usage reporting.

using System.Text.Json.Serialization;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Usage;
using Gvx.Urpc;
using Microsoft.Win32.SafeHandles;
using UrpcFilePayload = Gvx.Urpc.FilePayload;

namespace Gvx.Sentry.Control.Controlapi;

/// <summary>Usage options (Go: MemoryUsageOpts).</summary>
public sealed class MemoryUsageOpts
{
    /// <summary>Requests a full accounting. A partial one leaves most memory in Unknown.</summary>
    [JsonPropertyName("Full")]
    public bool Full { get; set; }
}

/// <summary>A memory usage report in bytes (Go: MemoryUsage).</summary>
public sealed class MemoryUsage
{
    /// <summary>MemoryFile memory not counted in any kind; Total includes it only for a partial accounting.</summary>
    public ulong Unknown { get; set; }

    public ulong System { get; set; }

    public ulong Anonymous { get; set; }

    public ulong PageCache { get; set; }

    public ulong Mapped { get; set; }

    public ulong Tmpfs { get; set; }

    public ulong Ramdiskfs { get; set; }

    public ulong Total { get; set; }
}

/// <summary>Usage file options (Go: MemoryUsageFileOpts).</summary>
public sealed class MemoryUsageFileOpts
{
    /// <summary>Makes both sides agree on the format of the shared buffer.</summary>
    public ulong Version { get; set; }
}

/// <summary>The handle to the usage file (Go: MemoryUsageFile).</summary>
public sealed class MemoryUsageFile : UrpcFilePayload;

/// <summary>
/// A mapping of the real-time usage file plus the platform memory file
/// (Go: MemoryUsageRecord). Dispose unmaps the usage file, as Go's
/// finalizer does.
/// </summary>
public sealed class MemoryUsageRecord : IDisposable
{
    private const int ProtRead = 1;
    private const int MapShared = 1;

    private nint _mmap;
    private readonly RTMemoryStats _stats;
    private readonly SafeFileHandle _mf;

    private MemoryUsageRecord(nint mmap, SafeFileHandle mf)
    {
        _mmap = mmap;
        _stats = new RTMemoryStats(mmap);
        _mf = mf;
    }

    /// <summary>Maps usageFile and records platformFile (Go: NewMemoryUsageRecord).</summary>
    public static MemoryUsageRecord NewMemoryUsageRecord(SafeFileHandle usageFile, SafeFileHandle platformFile)
    {
        long mmap = Posix.Mmap(0, RTMemoryStats.Size, ProtRead, MapShared, (int)usageFile.DangerousGetHandle(), 0);
        if (mmap < 0 && mmap > -4096)
        {
            throw new InvalidOperationException($"mmap returned {-mmap}, want 0");
        }
        return new MemoryUsageRecord((nint)mmap, platformFile);
    }

    /// <summary>
    /// Returns the mapped bytes, the platform file's allocated bytes, and
    /// their sum (Go: Fetch). Throws with the fstat errno on failure.
    /// </summary>
    public (ulong Mapped, ulong Unknown, ulong Total) Fetch()
    {
        long blocks = Posix.FstatBlocks((int)_mf.DangerousGetHandle());
        if (blocks < 0)
        {
            var e = (Errno)(uint)(-blocks);
            throw new UrpcException(e.Message(), e);
        }
        ulong fmem = (ulong)blocks * 512;
        ulong rtmapped = _stats.LoadRTMapped();
        return (rtmapped, fmem, rtmapped + fmem);
    }

    /// <summary>Unmaps the usage file.</summary>
    public void Dispose()
    {
        nint m = Interlocked.Exchange(ref _mmap, 0);
        if (m != 0)
        {
            Posix.Munmap(m, RTMemoryStats.Size);
        }
        GC.SuppressFinalize(this);
    }

    ~MemoryUsageRecord() => Dispose();
}

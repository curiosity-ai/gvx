// Port of pkg/sentry/usage: cpu.go, io.go, memory.go, memory_unsafe.go,
// memory_xplat.go, and usage.go.
//
// usage_state_autogen.go is not ported; see docs/port/divergences.md.

using Gvx.Errors;
using MemutilPkg = Gvx.Memutil.Memutil;
using Gvx.Memutil;
using Gvx.Interop;
using AtomicUint64 = Gvx.AtomicBitops.Uint64;

namespace Gvx.Sentry.Usage;

/// <summary>CPU usage of a task or group (Go: usage.CPUStats). Times are nanoseconds.</summary>
public struct CPUStats
{
    /// <summary>Time spent executing application code.</summary>
    public long UserTime;

    /// <summary>Time spent executing sentry code.</summary>
    public long SysTime;

    /// <summary>Times control was ceded voluntarily.</summary>
    public ulong VoluntarySwitches;

    /// <summary>Adds s2 to this.</summary>
    public void Accumulate(CPUStats s2)
    {
        UserTime += s2.UserTime;
        SysTime += s2.SysTime;
        VoluntarySwitches += s2.VoluntarySwitches;
    }

    /// <summary>Returns this minus an earlier sample.</summary>
    public readonly CPUStats DifferenceSince(CPUStats earlierSample) => new()
    {
        UserTime = UserTime - earlierSample.UserTime,
        SysTime = SysTime - earlierSample.SysTime,
        VoluntarySwitches = VoluntarySwitches - earlierSample.VoluntarySwitches,
    };
}

/// <summary>I/O counters (Go: usage.IO). A class: Go uses it by pointer and its fields are atomics.</summary>
public sealed partial class IO
{
    public AtomicUint64 CharsRead;
    public AtomicUint64 CharsWritten;
    public AtomicUint64 ReadSyscalls;
    public AtomicUint64 WriteSyscalls;
    public AtomicUint64 BytesRead;
    public AtomicUint64 BytesWritten;
    public AtomicUint64 BytesWriteCancelled;

    /// <summary>Copies this into other.</summary>
    public void Clone(IO other)
    {
        other.CharsRead.Store(CharsRead.Load());
        other.CharsWritten.Store(CharsWritten.Load());
        other.ReadSyscalls.Store(ReadSyscalls.Load());
        other.WriteSyscalls.Store(WriteSyscalls.Load());
        other.BytesRead.Store(BytesRead.Load());
        other.BytesWritten.Store(BytesWritten.Load());
        other.BytesWriteCancelled.Store(BytesWriteCancelled.Load());
    }

    public void AccountReadSyscall(long bytes)
    {
        ReadSyscalls.Add(1);
        if (bytes > 0)
        {
            CharsRead.Add((ulong)bytes);
        }
    }

    public void AccountWriteSyscall(long bytes)
    {
        WriteSyscalls.Add(1);
        if (bytes > 0)
        {
            CharsWritten.Add((ulong)bytes);
        }
    }

    public void AccountReadIO(long bytes)
    {
        if (bytes > 0)
        {
            BytesRead.Add((ulong)bytes);
        }
    }

    public void AccountWriteIO(long bytes)
    {
        if (bytes > 0)
        {
            BytesWritten.Add((ulong)bytes);
        }
    }

    /// <summary>Adds io to this.</summary>
    public void Accumulate(IO io)
    {
        CharsRead.Add(io.CharsRead.Load());
        CharsWritten.Add(io.CharsWritten.Load());
        ReadSyscalls.Add(io.ReadSyscalls.Load());
        WriteSyscalls.Add(io.WriteSyscalls.Load());
        BytesRead.Add(io.BytesRead.Load());
        BytesWritten.Add(io.BytesWritten.Load());
        BytesWriteCancelled.Add(io.BytesWriteCancelled.Load());
    }
}

/// <summary>The kind of a memory allocation (Go: usage.MemoryKind).</summary>
public enum MemoryKind : long
{
    System,
    Anonymous,
    PageCache,
    Tmpfs,
    Ramdiskfs,
    Mapped,
}

/// <summary>A snapshot of memory usage by kind (Go: usage.MemoryStats).</summary>
public record struct MemoryStats(ulong System, ulong Anonymous, ulong PageCache, ulong Tmpfs, ulong Mapped, ulong Ramdiskfs);

/// <summary>Per-kind counters (Go: usage.memoryStats).</summary>
public sealed class MemoryKindStats
{
    internal AtomicUint64 System;
    internal AtomicUint64 Anonymous;
    internal AtomicUint64 PageCache;
    internal AtomicUint64 Tmpfs;
    internal AtomicUint64 Mapped;
    internal AtomicUint64 Ramdiskfs;

    private ref AtomicUint64 Of(MemoryKind kind)
    {
        switch (kind)
        {
            case MemoryKind.System: return ref System;
            case MemoryKind.Anonymous: return ref Anonymous;
            case MemoryKind.PageCache: return ref PageCache;
            case MemoryKind.Mapped: return ref Mapped;
            case MemoryKind.Tmpfs: return ref Tmpfs;
            case MemoryKind.Ramdiskfs: return ref Ramdiskfs;
            default: throw new InvalidOperationException($"invalid memory kind: {(long)kind}");
        }
    }

    internal void IncLocked(ulong val, MemoryKind kind) => Of(kind).Add(val);

    internal void DecLocked(ulong val, MemoryKind kind) => Of(kind).Add(~(val - 1));

    internal ulong TotalLocked() =>
        System.RacyLoad() + Anonymous.RacyLoad() + PageCache.RacyLoad() + Mapped.RacyLoad() + Tmpfs.RacyLoad() + Ramdiskfs.RacyLoad();

    internal MemoryStats CopyLocked() =>
        new(System.RacyLoad(), Anonymous.RacyLoad(), PageCache.RacyLoad(), Tmpfs.RacyLoad(), Mapped.RacyLoad(), Ramdiskfs.RacyLoad());
}

/// <summary>Dirty and writeback page counters (Go: usage.DirtyMemoryStats).</summary>
public sealed class DirtyMemoryStats
{
    public AtomicUint64 Dirty;
    public AtomicUint64 Writeback;

    public void IncDirty(ulong val) => Dirty.Add(val);

    public void DecDirty(ulong val) => Dirty.Add(~(val - 1));

    public void IncWriteback(ulong val) => Writeback.Add(val);

    public void DecWriteback(ulong val) => Writeback.Add(~(val - 1));

    public (ulong Dirty, ulong Writeback) Copy() => (Dirty.Load(), Writeback.Load());
}

/// <summary>
/// Memory statistics that other processes read in real time (Go:
/// usage.RTMemoryStats). It lives in managed memory or in a shared host mapping.
/// </summary>
public sealed class RTMemoryStats
{
    /// <summary>The size of the shared struct in bytes.</summary>
    public const int Size = 8;

    private readonly nint _addr;
    private ulong _local;

    public RTMemoryStats()
    {
    }

    /// <summary>Views the struct at a host address (Go: RTMemoryStatsPointer).</summary>
    public RTMemoryStats(nint addr) => _addr = addr;

    private ref ulong RTMappedRef => ref _addr != 0 ? ref HostMemory.Ref<ulong>(_addr) : ref _local;

    /// <summary>Atomically loads RTMapped.</summary>
    public ulong LoadRTMapped() => Volatile.Read(ref RTMappedRef);

    /// <summary>Atomically adds to RTMapped.</summary>
    public ulong AddRTMapped(ulong v) => Interlocked.Add(ref RTMappedRef, v);
}

/// <summary>Memory accounting (Go: usage.MemoryLocked).</summary>
public sealed class MemoryLocked
{
    private readonly Lock _mu = new();
    private readonly MemoryKindStats _stats = new();

    /// <summary>Real-time statistics.</summary>
    public RTMemoryStats RTMemoryStats { get; init; } = new();

    /// <summary>The memfd holding RTMemoryStats, or -1.</summary>
    public long File { get; init; } = -1;

    /// <summary>Per memory cgroup counters.</summary>
    public Dictionary<uint, MemoryKindStats> MemCgIDToMemStats { get; } = [];

    /// <summary>Returns accounting in managed memory (Go: NewMemoryLocked).</summary>
    public static MemoryLocked NewMemoryLocked() => new();

    private void IncLockedPerCg(ulong val, MemoryKind kind, uint memCgID)
    {
        if (!MemCgIDToMemStats.TryGetValue(memCgID, out MemoryKindStats? ms))
        {
            ms = new MemoryKindStats();
            MemCgIDToMemStats[memCgID] = ms;
        }
        ms.IncLocked(val, kind);
    }

    private void DecLockedPerCg(ulong val, MemoryKind kind, uint memCgID)
    {
        if (!MemCgIDToMemStats.TryGetValue(memCgID, out MemoryKindStats? ms))
        {
            throw new InvalidOperationException($"invalid memory cgroup id: {memCgID}");
        }
        ms.DecLocked(val, kind);
    }

    /// <summary>Adds val bytes of kind.</summary>
    public void Inc(ulong val, MemoryKind kind, uint memCgID)
    {
        lock (_mu)
        {
            _stats.IncLocked(val, kind);
            if (memCgID != 0)
            {
                IncLockedPerCg(val, kind, memCgID);
            }
            if (kind == MemoryKind.Mapped)
            {
                RTMemoryStats.AddRTMapped(val);
            }
        }
    }

    /// <summary>Removes val bytes of kind.</summary>
    public void Dec(ulong val, MemoryKind kind, uint memCgID)
    {
        lock (_mu)
        {
            _stats.DecLocked(val, kind);
            if (memCgID != 0)
            {
                DecLockedPerCg(val, kind, memCgID);
            }
            if (kind == MemoryKind.Mapped)
            {
                RTMemoryStats.AddRTMapped(~(val - 1));
            }
        }
    }

    /// <summary>Moves val bytes from one kind to another. RTMapped is not updated, as in Go.</summary>
    public void Move(ulong val, MemoryKind to, MemoryKind from, uint memCgID)
    {
        lock (_mu)
        {
            _stats.DecLocked(val, from);
            _stats.IncLocked(val, to);
            if (memCgID != 0)
            {
                DecLockedPerCg(val, from, memCgID);
                IncLockedPerCg(val, to, memCgID);
            }
        }
    }

    public ulong Total()
    {
        lock (_mu)
        {
            return _stats.TotalLocked();
        }
    }

    public ulong TotalPerCg(uint memCgID)
    {
        lock (_mu)
        {
            if (memCgID == 0)
            {
                return _stats.TotalLocked();
            }
            return MemCgIDToMemStats.TryGetValue(memCgID, out MemoryKindStats? ms) ? ms.TotalLocked() : 0;
        }
    }

    public (MemoryStats Stats, ulong Total) Copy()
    {
        lock (_mu)
        {
            return (_stats.CopyLocked(), _stats.TotalLocked());
        }
    }

    public (MemoryStats Stats, ulong Total) CopyPerCg(uint memCgID)
    {
        lock (_mu)
        {
            if (memCgID == 0)
            {
                return (_stats.CopyLocked(), _stats.TotalLocked());
            }
            return MemCgIDToMemStats.TryGetValue(memCgID, out MemoryKindStats? ms) ? (ms.CopyLocked(), ms.TotalLocked()) : (default, 0);
        }
    }
}

/// <summary>Package-level state of pkg/sentry/usage.</summary>
public static class Usage
{
    private const ulong ProtRead = 1;
    private const ulong ProtWrite = 2;
    private const ulong MapShared = 1;

    private static readonly Lazy<Exception?> s_init = new(InitOnce);

    /// <summary>Global dirty memory counters.</summary>
    public static DirtyMemoryStats DirtyMemoryAccounting { get; } = new();

    /// <summary>Global accounting; set by <see cref="Init"/>.</summary>
    public static MemoryLocked? MemoryAccounting { get; set; }

    /// <summary>The smallest total memory reported.</summary>
    public static ulong MinimumTotalMemoryBytes { get; set; } = 2UL << 30;

    /// <summary>The largest total memory reported, if not 0.</summary>
    public static ulong MaximumTotalMemoryBytes { get; set; }

    /// <summary>Creates MemoryAccounting over a shared memfd. Throws Go's error text on failure.</summary>
    public static void Init()
    {
        if (s_init.Value is { } e)
        {
            throw e;
        }
    }

    private static Exception? InitOnce()
    {
        const string name = "memory-usage";
        try
        {
            MemutilPkg.CreateMemFD(name, 0, out long fd);
            if (Posix.Ftruncate((int)fd, RTMemoryStats.Size) is var r && r < 0)
            {
                return new IOException($"error truncating usage file: {Host.HostErrno.FromResult(r).Message()}");
            }
            Errno err = MemutilPkg.MapFile(0, RTMemoryStats.Size, ProtRead | ProtWrite, MapShared, (ulong)fd, 0, out ulong mmap);
            if (err != Errno.NOERRNO)
            {
                return new IOException($"error mapping usage file: {err.Message()}");
            }
            MemoryAccounting = new MemoryLocked { File = fd, RTMemoryStats = new RTMemoryStats((nint)mmap) };
            return null;
        }
        catch (MemutilException e)
        {
            return new IOException($"error creating usage file: {e.Message}", e);
        }
    }

    /// <summary>Returns the total memory to report given the configured size and current usage.</summary>
    public static ulong TotalMemory(ulong memSize, ulong used)
    {
        if (memSize < MinimumTotalMemoryBytes)
        {
            memSize = MinimumTotalMemoryBytes;
        }
        if (memSize < used)
        {
            memSize = used;
            // Bump to the next power of 2 to reduce how often this changes.
            if (Bits.MostSignificantOne64(memSize) is var msb && msb < 63)
            {
                memSize = 1UL << (msb + 1);
            }
        }
        if (MaximumTotalMemoryBytes > 0 && memSize > MaximumTotalMemoryBytes)
        {
            memSize = MaximumTotalMemoryBytes;
        }
        return memSize;
    }
}

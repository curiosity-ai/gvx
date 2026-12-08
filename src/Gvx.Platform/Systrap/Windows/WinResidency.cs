// Port of pkg/sentry/platform/systrap/residency_windows.go: the index of the
// shared views between stub processes and memory files, so that residency
// scans and unmaps of the memory file see the pages that stubs fault in.

using System.Runtime.Versioning;
using Gvx.Interop;
using Gvx.Sentry.Memmap;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>The residency methods of a memory file (Go: residencySource, which pgalloc.MemoryFile implements on Windows).</summary>
public interface IResidencySource
{
    /// <summary>Registers fn to fill residency bits of scanned ranges; returns the stop function.</summary>
    Action ObserveResidency(ResidencyObserver fn);

    /// <summary>The uncommitted subranges of fr and the commit sequence number.</summary>
    List<FileRange> UncommittedRanges(FileRange fr, out ulong lastCommitSeq);

    /// <summary>Marks the resident pages of fr committed.</summary>
    void MarkCommittedPages(FileRange fr, ReadOnlySpan<byte> resident, ulong lastCommitSeq);
}

/// <summary>Fills resident bits for the pages of fr.</summary>
public delegate void ResidencyObserver(FileRange fr, Span<byte> resident);

/// <summary>The owner of residency views (Go: *addressSpace in the residency index).</summary>
public interface IResidencyOwner
{
    /// <summary>Counts an active scan that references the owner (Go: residencyWG.Add(1)).</summary>
    void ResidencyAdd();

    /// <summary>Ends an active scan (Go: residencyWG.Done).</summary>
    void ResidencyDone();

    /// <summary>Sets bits in resident for pages of fr that the owner's views keep resident (Go: addressSpace.scanResidency).</summary>
    void ScanResidency(ulong file, FileRange fr, Span<byte> resident);
}

/// <summary>A shared view of a memory file in a stub (Go: memView).</summary>
public sealed class MemView(IResidencyOwner? owner, IResidencySource? src, ulong file, ulong va, ulong fileOff, ulong size)
{
    public IResidencyOwner? As { get; } = owner;

    public IResidencySource? Src { get; } = src;

    public ulong File { get; } = file;

    public ulong VA { get; } = va;

    public ulong FileOff { get; } = fileOff;

    public ulong Size { get; } = size;
}

/// <summary>The index of shared views by file bucket (Go: residencyIndex).</summary>
public sealed class ResidencyIndex
{
    /// <summary>The size of the file range of one bucket: 1 MiB.</summary>
    public const int BucketShift = 20;

    private readonly Lock _mu = new();
    private Dictionary<BucketKey, List<MemView>>? _buckets;

    /// <summary>A copy of the buckets for tests.</summary>
    public Dictionary<BucketKey, List<MemView>> Buckets
    {
        get
        {
            lock (_mu)
            {
                return _buckets is null ? [] : _buckets.ToDictionary(kv => kv.Key, kv => kv.Value.ToList());
            }
        }
    }

    /// <summary>Whether bit 0 is set in every byte (Go: allResidentBitsSet).</summary>
    public static bool AllResidentBitsSet(ReadOnlySpan<byte> b)
    {
        foreach (byte v in b)
        {
            if ((v & 1) == 0)
            {
                return false;
            }
        }
        return true;
    }

    /// <summary>Whether bit 0 is set in any byte (Go: anyResidentBitSet).</summary>
    public static bool AnyResidentBitSet(ReadOnlySpan<byte> b)
    {
        foreach (byte v in b)
        {
            if ((v & 1) != 0)
            {
                return true;
            }
        }
        return false;
    }

    private void AddViewLocked(MemView? v)
    {
        if (v is null || v.Size == 0)
        {
            return;
        }
        _buckets ??= [];
        for (ulong n = v.FileOff >> BucketShift; n <= (v.FileOff + v.Size - 1) >> BucketShift; n++)
        {
            var bk = new BucketKey(v.File, n);
            if (!_buckets.TryGetValue(bk, out List<MemView>? list))
            {
                list = [];
                _buckets[bk] = list;
            }
            list.Add(v);
        }
    }

    private void RemoveViewLocked(MemView? v)
    {
        if (v is null || v.Size == 0 || _buckets is null)
        {
            return;
        }
        for (ulong n = v.FileOff >> BucketShift; n <= (v.FileOff + v.Size - 1) >> BucketShift; n++)
        {
            var bk = new BucketKey(v.File, n);
            if (!_buckets.TryGetValue(bk, out List<MemView>? list) || list.Count == 0)
            {
                continue;
            }
            list.RemoveAll(o => o == v);
            if (list.Count == 0)
            {
                _buckets.Remove(bk);
            }
        }
    }

    /// <summary>Adds a view (Go: addView).</summary>
    public void AddView(MemView? v)
    {
        if (v is null || v.Size == 0)
        {
            return;
        }
        lock (_mu)
        {
            AddViewLocked(v);
        }
    }

    /// <summary>Removes a view (Go: removeView).</summary>
    public void RemoveView(MemView? v)
    {
        if (v is null || v.Size == 0)
        {
            return;
        }
        lock (_mu)
        {
            RemoveViewLocked(v);
        }
    }

    /// <summary>Replaces old views with add under one lock (Go: replaceViews).</summary>
    public void ReplaceViews(MemView? add, params ReadOnlySpan<MemView> remove)
    {
        lock (_mu)
        {
            foreach (MemView old in remove)
            {
                RemoveViewLocked(old);
            }
            AddViewLocked(add);
        }
    }

    /// <summary>Sets the resident bits of pages of fr that a stub view keeps resident (Go: scanResidency).</summary>
    public void ScanResidency(ulong file, FileRange fr, Span<byte> resident)
    {
        int pageCount = (int)(fr.Length() >> 12);
        if (file == 0 || pageCount == 0 || resident.Length < pageCount || AllResidentBitsSet(resident[..pageCount]))
        {
            return;
        }
        var targets = new List<IResidencyOwner>();
        lock (_mu)
        {
            if (_buckets is not null && _buckets.Count > 0)
            {
                for (ulong n = fr.Start >> BucketShift; n <= (fr.End - 1) >> BucketShift; n++)
                {
                    if (!_buckets.TryGetValue(new BucketKey(file, n), out List<MemView>? list))
                    {
                        continue;
                    }
                    foreach (MemView v in list)
                    {
                        if (v.Size == 0 || v.FileOff >= fr.End || v.FileOff + v.Size <= fr.Start || v.As is null)
                        {
                            continue;
                        }
                        if (!targets.Contains(v.As))
                        {
                            targets.Add(v.As);
                        }
                    }
                }
                foreach (IResidencyOwner a in targets)
                {
                    a.ResidencyAdd();
                }
            }
        }
        bool complete = false;
        Span<byte> buf = resident[..pageCount];
        foreach (IResidencyOwner a in targets)
        {
            if (!complete)
            {
                a.ScanResidency(file, fr, buf);
                complete = AllResidentBitsSet(buf);
            }
            a.ResidencyDone();
        }
    }
}

/// <summary>The residency queries of a stub process (Go: QueryProcessWorkingSetRange and QueryProcessWorkingSetValid of internal/xsys/unix).</summary>
[SupportedOSPlatform("windows")]
public static class WorkingSet
{
    private const int Batch = 4096;

    /// <summary>Stores the Valid bit of the pages at addr into vec, one byte per page. Returns 0 or a Linux errno.</summary>
    public static int QueryRange(nint process, ulong addr, Span<byte> vec)
    {
        if ((addr & 0xfff) != 0)
        {
            return 22; // EINVAL
        }
        if (vec.IsEmpty)
        {
            return 0;
        }
        var infos = new Nt.WorkingSetExInfo[Math.Min(vec.Length, Batch)];
        for (int done = 0; done < vec.Length;)
        {
            int n = Math.Min(vec.Length - done, infos.Length);
            for (int i = 0; i < n; i++)
            {
                infos[i] = new Nt.WorkingSetExInfo { VirtualAddress = addr + ((ulong)(done + i) * 0x1000) };
            }
            int err = Nt.QueryWorkingSetEx(process, infos.AsSpan(0, n));
            if (err != 0)
            {
                return WinErrno(err);
            }
            for (int i = 0; i < n; i++)
            {
                vec[done + i] = (byte)(infos[i].VirtualAttributes & 1);
            }
            done += n;
        }
        return 0;
    }

    /// <summary>For each page whose bit 0 is clear in vec, sets bit 0 when the page is valid in process. Returns 0 or a Linux errno.</summary>
    public static int QueryValid(nint process, ulong addr, Span<byte> vec)
    {
        if ((addr & 0xfff) != 0)
        {
            return 22;
        }
        if (vec.IsEmpty || ResidencyIndex.AllResidentBitsSet(vec))
        {
            return 0;
        }
        var infos = new Nt.WorkingSetExInfo[Math.Min(vec.Length, Batch)];
        var idxs = new int[infos.Length];
        int k = 0;
        int Flush(Span<byte> v)
        {
            if (k == 0)
            {
                return 0;
            }
            int err = Nt.QueryWorkingSetEx(process, infos.AsSpan(0, k));
            if (err != 0)
            {
                return WinErrno(err);
            }
            for (int j = 0; j < k; j++)
            {
                v[idxs[j]] |= (byte)(infos[j].VirtualAttributes & 1);
            }
            k = 0;
            return 0;
        }
        for (int i = 0; i < vec.Length; i++)
        {
            if ((vec[i] & 1) != 0)
            {
                continue;
            }
            infos[k] = new Nt.WorkingSetExInfo { VirtualAddress = addr + ((ulong)i * 0x1000) };
            idxs[k] = i;
            k++;
            if (k == infos.Length)
            {
                int e = Flush(vec);
                if (e != 0)
                {
                    return e;
                }
            }
        }
        return Flush(vec);
    }

    // winErrno maps a Win32 error to the Linux errno that internal/xsys/unix gives.
    private static int WinErrno(int err) => err switch
    {
        8 or 14 or 1455 or 1453 => 12, // ENOMEM
        87 or 487 or 131 => 22, // EINVAL
        5 => 13, // EACCES
        6 => 9, // EBADF
        2 => 2, // ENOENT
        112 => 28, // ENOSPC
        1224 => 16, // EBUSY
        50 or 120 => 95, // ENOTSUP
        _ => err,
    };
}

// Port of pkg/sentry/platform/systrap/alias_windows.go: the reverse index
// from frames of a host file to the patched copies and the writable views
// that name them, and the address space methods that lower, restore, and
// drop views and copies when another view writes a frame.

using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using Gvx.Sentry.Memmap;
using AccessType = Gvx.AccessType;

namespace Gvx.Sentry.Platform.Systrap.Windows;

/// <summary>One frame of a host file that a stub can map (Go: frameKey).</summary>
public readonly record struct FrameKey(ulong File, ulong Off);

/// <summary>One bucket of an index: a file and a 1 MiB range number (Go: bucketKey).</summary>
public readonly record struct BucketKey(ulong File, ulong N);

/// <summary>The owner of the copies and views of an index (Go: *addressSpace in the alias index).</summary>
public interface IAliasOwner
{
    /// <summary>Returns the block of an installed copy to data state (Go: dropExecCopy).</summary>
    Exception? DropExecCopy(CopyEntry e);
}

/// <summary>A patched copy of a frame that an exec block holds (Go: copyEntry).</summary>
public sealed class CopyEntry(IAliasOwner owner, ulong @base, FrameKey key)
{
    public IAliasOwner As { get; } = owner;

    public ulong Base { get; } = @base;

    public FrameKey Key { get; } = key;

    /// <summary>Whether the stub maps the copy.</summary>
    public bool Installed;

    /// <summary>Whether a write faulted after the entry started.</summary>
    public bool Poisoned;
}

/// <summary>A guest range that maps frames of a file with write permission (Go: writeView).</summary>
public sealed class WriteView(IAliasOwner owner, ulong va, ulong file, ulong off, ulong size)
{
    public IAliasOwner As { get; } = owner;

    public ulong VA { get; } = va;

    public ulong File { get; } = file;

    public ulong Off { get; } = off;

    public ulong Size { get; } = size;
}

/// <summary>The page of a writable view that maps a frame (Go: viewHit).</summary>
public readonly record struct ViewHit(IAliasOwner As, ulong VA);

/// <summary>The reverse index from frames to copies and writable views (Go: aliasIndex).</summary>
public sealed class AliasIndex
{
    /// <summary>The size of the file range of one bucket: 1 MiB.</summary>
    public const int BucketShift = 20;

    private sealed class Bucket
    {
        public readonly Dictionary<ulong, List<CopyEntry>> Copies = [];
        public readonly List<WriteView> Views = [];
    }

    private readonly Lock _mu = new();
    private Dictionary<BucketKey, Bucket>? _buckets;
    private readonly ConcurrentDictionary<ulong, StrongBox<long>> _fileCopies = new();

    /// <summary>The number of buckets.</summary>
    public int BucketCount
    {
        get
        {
            lock (_mu)
            {
                return _buckets?.Count ?? 0;
            }
        }
    }

    /// <summary>The counter of the copies of file (Go: copyCount).</summary>
    public StrongBox<long> CopyCount(ulong file) => _fileCopies.GetOrAdd(file, static _ => new StrongBox<long>());

    private Bucket BucketLocked(BucketKey k)
    {
        _buckets ??= [];
        if (!_buckets.TryGetValue(k, out Bucket? b))
        {
            b = new Bucket();
            _buckets[k] = b;
        }
        return b;
    }

    private void DropIfEmptyLocked(BucketKey k, Bucket b)
    {
        if (b.Copies.Count == 0 && b.Views.Count == 0)
        {
            _buckets!.Remove(k);
        }
    }

    private static BucketKey FrameBucket(FrameKey key) => new(key.File, key.Off >> BucketShift);

    /// <summary>Records e as a pending copy and returns the writable views of its frame except the one at e.Base (Go: begin).</summary>
    public List<ViewHit> Begin(CopyEntry e)
    {
        lock (_mu)
        {
            BucketKey bk = FrameBucket(e.Key);
            Bucket b = BucketLocked(bk);
            if (!b.Copies.TryGetValue(e.Key.Off, out List<CopyEntry>? list))
            {
                list = [];
                b.Copies[e.Key.Off] = list;
            }
            list.Add(e);
            Interlocked.Increment(ref CopyCount(e.Key.File).Value);
            var hits = new List<ViewHit>();
            foreach (WriteView v in b.Views)
            {
                if (v.File != e.Key.File || e.Key.Off < v.Off || e.Key.Off - v.Off >= v.Size)
                {
                    continue;
                }
                ulong va = v.VA + (e.Key.Off - v.Off);
                if (v.As != e.As || va != e.Base)
                {
                    hits.Add(new ViewHit(v.As, va));
                }
            }
            return hits;
        }
    }

    /// <summary>Turns a pending copy into an installed one; false and removed when poisoned (Go: install).</summary>
    public bool Install(CopyEntry e)
    {
        lock (_mu)
        {
            if (e.Poisoned)
            {
                RemoveLocked(e);
                return false;
            }
            e.Installed = true;
            return true;
        }
    }

    /// <summary>Forgets a copy; accepts one already gone (Go: remove).</summary>
    public void Remove(CopyEntry e)
    {
        lock (_mu)
        {
            RemoveLocked(e);
        }
    }

    private void RemoveLocked(CopyEntry e)
    {
        BucketKey bk = FrameBucket(e.Key);
        if (_buckets is null || !_buckets.TryGetValue(bk, out Bucket? b))
        {
            return;
        }
        if (b.Copies.TryGetValue(e.Key.Off, out List<CopyEntry>? old))
        {
            int gone = old.RemoveAll(o => o == e);
            if (gone != 0)
            {
                Interlocked.Add(ref CopyCount(e.Key.File).Value, -gone);
            }
            if (old.Count == 0)
            {
                b.Copies.Remove(e.Key.Off);
            }
        }
        DropIfEmptyLocked(bk, b);
    }

    /// <summary>Poisons the pending copies of key and returns its installed copies (Go: invalidate).</summary>
    public List<CopyEntry> Invalidate(FrameKey key)
    {
        lock (_mu)
        {
            var installed = new List<CopyEntry>();
            if (_buckets is null || !_buckets.TryGetValue(FrameBucket(key), out Bucket? b) || !b.Copies.TryGetValue(key.Off, out List<CopyEntry>? list))
            {
                return installed;
            }
            foreach (CopyEntry e in list)
            {
                if (e.Installed)
                {
                    installed.Add(e);
                }
                else
                {
                    e.Poisoned = true;
                }
            }
            return installed;
        }
    }

    /// <summary>Drops every installed copy of key and returns the first failure (Go: dropAll).</summary>
    public Exception? DropAll(FrameKey key)
    {
        Exception? first = null;
        foreach (CopyEntry e in Invalidate(key))
        {
            Exception? err = e.As.DropExecCopy(e);
            if (err is not null && first is null)
            {
                first = err;
            }
        }
        return first;
    }

    /// <summary>Whether a live copy of key exists that is not the copy of the block at (owner, va) (Go: otherCopy).</summary>
    public bool OtherCopy(FrameKey key, IAliasOwner owner, ulong va)
    {
        lock (_mu)
        {
            return OtherCopyLocked(key, owner, va);
        }
    }

    /// <summary>The lock that OtherCopyLocked needs.</summary>
    internal Lock Mu => _mu;

    internal bool OtherCopyLocked(FrameKey key, IAliasOwner owner, ulong va)
    {
        if (_buckets is null || !_buckets.TryGetValue(FrameBucket(key), out Bucket? b) || !b.Copies.TryGetValue(key.Off, out List<CopyEntry>? list))
        {
            return false;
        }
        foreach (CopyEntry e in list)
        {
            if (!e.Poisoned && (e.As != owner || e.Base != va))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>The live copies of the frames in [off, off+length) of file, by offset (Go: copiesIn).</summary>
    public List<CopyEntry> CopiesIn(ulong file, ulong off, ulong length)
    {
        lock (_mu)
        {
            var o = new List<CopyEntry>();
            if (_buckets is null || _buckets.Count == 0)
            {
                return o;
            }
            for (ulong n = off >> BucketShift; n <= (off + length - 1) >> BucketShift; n++)
            {
                if (!_buckets.TryGetValue(new BucketKey(file, n), out Bucket? b))
                {
                    continue;
                }
                foreach ((ulong co, List<CopyEntry> list) in b.Copies)
                {
                    if (co < off || co >= off + length)
                    {
                        continue;
                    }
                    foreach (CopyEntry e in list)
                    {
                        if (!e.Poisoned)
                        {
                            o.Add(e);
                        }
                    }
                }
            }
            // Go sorts with sort.Slice after a map walk; equal offsets keep the walk order here.
            return [.. o.OrderBy(e => e.Key.Off)];
        }
    }

    /// <summary>The keys of the frames in the range that have a live copy, by offset (Go: framesIn).</summary>
    public List<FrameKey> FramesIn(ulong file, ulong off, ulong length)
    {
        var keys = new List<FrameKey>();
        foreach (CopyEntry e in CopiesIn(file, off, length))
        {
            if (keys.Count == 0 || keys[^1] != e.Key)
            {
                keys.Add(e.Key);
            }
        }
        return keys;
    }

    /// <summary>Adds a writable view (Go: addView).</summary>
    public void AddView(WriteView v)
    {
        lock (_mu)
        {
            for (ulong n = v.Off >> BucketShift; n <= (v.Off + v.Size - 1) >> BucketShift; n++)
            {
                BucketLocked(new BucketKey(v.File, n)).Views.Add(v);
            }
        }
    }

    /// <summary>Removes a writable view (Go: removeView).</summary>
    public void RemoveView(WriteView v)
    {
        lock (_mu)
        {
            for (ulong n = v.Off >> BucketShift; n <= (v.Off + v.Size - 1) >> BucketShift; n++)
            {
                var bk = new BucketKey(v.File, n);
                if (_buckets is null || !_buckets.TryGetValue(bk, out Bucket? b))
                {
                    continue;
                }
                b.Views.RemoveAll(o => o == v);
                DropIfEmptyLocked(bk, b);
            }
        }
    }
}

/// <summary>The alias methods of the address space (Go: alias_windows.go).</summary>
public sealed partial class WinAddressSpace
{
    // lowerAliasLocked makes the view page at va read-only when it is a
    // writable view of the frame key. Callers hold Mu.
    internal void LowerAliasLocked(ulong va, FrameKey key)
    {
        if (Released || Sp.Dead)
        {
            return;
        }
        if (!Win.Lookup(va, out ViewInfo? vi, out _) || vi!.Prot != ViewProt.ReadWrite)
        {
            return;
        }
        if (vi.Backing is not SectionRef sec || sec.File != key.File || sec.FileBase + vi.Off != key.Off)
        {
            return;
        }
        try
        {
            Win.Protect(va, WinPlatform.BlockSize, ViewProt.Read);
        }
        catch (Exception e)
        {
            throw MapErr(WinErrors.Wrap($"lower the view at {WinNt.Hex(va)}", e));
        }
        AliasProt ??= [];
        AliasProt[va] = key;
    }

    // lowerHits lowers the writable views that begin found and reports the first failure.
    internal static Exception? LowerHits(List<ViewHit> hits, FrameKey key)
    {
        Exception? first = null;
        foreach (ViewHit h in hits)
        {
            var a = (WinAddressSpace)h.As;
            lock (a.Mu)
            {
                try
                {
                    a.LowerAliasLocked(h.VA, key);
                }
                catch (Exception e) when (first is null)
                {
                    first = e;
                }
                catch (Exception)
                {
                }
            }
        }
        return first;
    }

    // relowerLocked lowers the writable view at va again when another copy of its frame exists.
    internal void RelowerLocked(ulong va, FrameKey key)
    {
        if (P.Alias.OtherCopy(key, this, va))
        {
            LowerAliasLocked(va, key);
        }
    }

    // aliasMappedLocked updates the index for a MapFile call. Callers hold Mu.
    internal Exception? AliasMappedLocked(ulong guest, ulong length, SectionRef sec, ulong off, AccessType at, bool[] keep)
    {
        for (int i = 0; i < keep.Length; i++)
        {
            if (!keep[i])
            {
                AliasProt?.Remove(guest + ((ulong)i * WinPlatform.BlockSize));
            }
        }
        RemoveWriteViewsLocked(guest, guest + length);
        if (!at.Write || sec.File == 0)
        {
            return null;
        }
        var v = new WriteView(this, guest, sec.File, off, length);
        int idx = WViews.FindIndex(w => w.VA > guest);
        if (idx < 0)
        {
            idx = WViews.Count;
        }
        WViews.Insert(idx, v);
        P.Alias.AddView(v);

        // A copy of a frame in the new range already exists. Lower its page now, in runs.
        Exception? failed = null;
        ulong runStart = 0, runLen = 0;
        void Flush()
        {
            if (runLen == 0)
            {
                return;
            }
            try
            {
                Win.Protect(runStart, runLen, ViewProt.Read);
                AliasProt ??= [];
                for (ulong a = runStart; a < runStart + runLen; a += WinPlatform.BlockSize)
                {
                    AliasProt[a] = new FrameKey(sec.File, off + (a - guest));
                }
            }
            catch (Exception e)
            {
                failed ??= MapErr(WinErrors.Wrap($"lower [{WinNt.Hex(runStart)}, {WinNt.Hex(runStart + runLen)})", e));
            }
            runLen = 0;
        }
        foreach (CopyEntry e in P.Alias.CopiesIn(sec.File, off, length))
        {
            ulong va = guest + (e.Key.Off - off);
            if (keep[(va - guest) / WinPlatform.BlockSize] || (e.As == this && e.Base == va))
            {
                Flush();
                continue;
            }
            if (runLen != 0 && runStart + runLen != va)
            {
                Flush();
            }
            if (runLen == 0)
            {
                runStart = va;
            }
            runLen += WinPlatform.BlockSize;
        }
        Flush();
        return failed;
    }

    // removeWriteViewsLocked removes the part of every writable view that overlaps [start, end).
    internal void RemoveWriteViewsLocked(ulong start, ulong end)
    {
        int i = WViews.FindIndex(w => w.VA + w.Size > start);
        if (i < 0)
        {
            i = WViews.Count;
        }
        int j = i;
        var pieces = new List<WriteView>();
        for (; j < WViews.Count && WViews[j].VA < end; j++)
        {
            WriteView v = WViews[j];
            P.Alias.RemoveView(v);
            if (v.VA < start)
            {
                pieces.Add(new WriteView(this, v.VA, v.File, v.Off, start - v.VA));
            }
            if (v.VA + v.Size > end)
            {
                pieces.Add(new WriteView(this, end, v.File, v.Off + (end - v.VA), v.VA + v.Size - end));
            }
        }
        if (i == j)
        {
            return;
        }
        WViews.RemoveRange(i, j - i);
        WViews.InsertRange(i, pieces);
        foreach (WriteView p in pieces)
        {
            P.Alias.AddView(p);
        }
    }

    // aliasUnmappedLocked updates the index for an unmap of [start, end).
    internal void AliasUnmappedLocked(ulong start, ulong end)
    {
        RemoveWriteViewsLocked(start, end);
        if (AliasProt is null || AliasProt.Count == 0)
        {
            return;
        }
        if ((end - start) / WinPlatform.BlockSize > (ulong)AliasProt.Count)
        {
            foreach (ulong va in AliasProt.Keys.ToList())
            {
                if (va >= start && va < end)
                {
                    AliasProt.Remove(va);
                }
            }
            return;
        }
        for (ulong va = start; va < end; va += WinPlatform.BlockSize)
        {
            AliasProt.Remove(va);
        }
    }

    // releaseAliasLocked removes every record of the address space from the index.
    internal void ReleaseAliasLocked()
    {
        foreach (WriteView v in WViews)
        {
            P.Alias.RemoveView(v);
        }
        WViews.Clear();
        AliasProt = null;
    }

    /// <summary>
    /// Serves a write fault on a page that the engine lowered because a copy
    /// of its frame exists (Go: aliasWriteFault). Returns true when the
    /// thread repeats the write; throws when a copy or view is stuck.
    /// </summary>
    internal bool AliasWriteFault(ulong addr)
    {
        ulong page = WinPlatform.BlockRound(addr);
        FrameKey key;
        lock (Mu)
        {
            if (AliasProt is null || !AliasProt.TryGetValue(page, out key))
            {
                return false;
            }
            if (!AliasStillLoweredLocked(page, key))
            {
                AliasProt.Remove(page);
                return false;
            }
        }
        Interlocked.Increment(ref _aliasFaults);
        if (P.Alias.DropAll(key) is { } err)
        {
            throw err;
        }
        lock (Mu)
        {
            if (AliasProt is null || !AliasProt.TryGetValue(page, out FrameKey k) || k != key || !AliasStillLoweredLocked(page, key))
            {
                // Another call changed the page. The write repeats.
                return true;
            }
            lock (P.Alias.Mu)
            {
                if (P.Alias.OtherCopyLocked(key, this, page))
                {
                    // A new copy appeared after the drop. The write faults again.
                    return true;
                }
                try
                {
                    Win.Protect(page, WinPlatform.BlockSize, ViewProt.ReadWrite);
                }
                catch (Exception e)
                {
                    throw MapErr(WinErrors.Wrap($"restore the view at {WinNt.Hex(page)}", e));
                }
            }
            AliasProt.Remove(page);
            return true;
        }
    }

    /// <summary>Whether the page at addr is a lowered view of the frame that the block at pc copies (Go: lowersOwnFrame).</summary>
    internal bool LowersOwnFrame(ulong addr, ulong pc)
    {
        lock (Mu)
        {
            if (AliasProt is null || !AliasProt.TryGetValue(WinPlatform.BlockRound(addr), out FrameKey key))
            {
                return false;
            }
            if (!Blocks.TryGetValue(WinPlatform.BlockRound(pc), out ExecBlock? blk))
            {
                return false;
            }
            return blk.FrameID(out FrameKey k) && k == key;
        }
    }

    // aliasStillLoweredLocked reports whether the page still maps key as a read-only view.
    internal bool AliasStillLoweredLocked(ulong page, FrameKey key)
    {
        if (!Win.Lookup(page, out ViewInfo? vi, out _) || vi!.Prot != ViewProt.Read)
        {
            return false;
        }
        return vi.Backing is SectionRef sec && sec.File == key.File && sec.FileBase + vi.Off == key.Off;
    }

    /// <summary>Returns the block of an installed copy to data state (Go: dropExecCopy).</summary>
    public Exception? DropExecCopy(CopyEntry e)
    {
        lock (Mu)
        {
            if (Released || !Blocks.TryGetValue(e.Base, out ExecBlock? blk) || blk.Entry != e || blk.State != BlockState.Exec)
            {
                // The block changed or left, so the entry is stale.
                P.Alias.Remove(e);
                return null;
            }
            if (blk.StepSnap is not null)
            {
                // A thread single-steps a store through this copy and drops it at the close.
                blk.Stale = true;
                return null;
            }
            try
            {
                ReturnToDataLocked(blk);
                return null;
            }
            catch (Exception ex)
            {
                return ex;
            }
        }
    }
}

/// <summary>The frame of an exec block (Go: execBlock.frameID).</summary>
public sealed partial class ExecBlock
{
    /// <summary>The key of the frame that the block copies; false for a block without a host file frame.</summary>
    public bool FrameID(out FrameKey key)
    {
        if (SrcSec is null || SrcSec.File == 0)
        {
            key = default;
            return false;
        }
        key = new FrameKey(SrcSec.File, SrcSec.FileBase + SrcOff);
        return true;
    }
}


// Port of pkg/sentry/fsimpl/hostfs orphans.go: the background collector of
// records whose host file is gone, and the sweep of internal files that a
// killed process left behind.

using static Gvx.Sentry.Fsimpl.Hostfs.HostfsErrors;
using HostLock = System.Threading.Lock;

using Gvx.Errors;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The state of the orphan collector (Go: orphanCollector).</summary>
internal sealed class OrphanCollector
{
    public readonly HostLock Mu = new();
    public Thread? Thread;
    public ManualResetEventSlim? Stop;
    public bool Active;
    public bool Broken;
    public bool Walk;
    public List<string> Queue = [];
    public HashSet<RecKey>? Seen;
    public List<RecKey>? Keys;
    public int Pos;
    public List<RecKey>? Dead;
    public HashSet<RecKey>? Pending;
    public bool Second;
    public int DirsPerStep;
    public bool Confirming;

    /// <summary>end: drops the state of the pass. The misses of a first pass stay.</summary>
    public void End()
    {
        Active = false;
        Confirming = false;
        Queue = [];
        Seen = null;
        Keys = null;
        Dead = null;
    }

    /// <summary>skipOrBreak: a permission error skips; any other error invalidates the pass.</summary>
    public void SkipOrBreak(Errno err)
    {
        if (err != Errno.EACCES && err != Errno.EPERM)
        {
            Broken = true;
        }
    }
}

public sealed partial class Workspace
{
    private const int MaxSweepDirs = 1024;
    private const int OrphanStartDelayMs = 30_000;
    private const int OrphanStepIntervalMs = 100;
    private const int OrphanPassIntervalMs = 10 * 60_000;
    private const int OrphanStepDirs = 64;
    private const int OrphanStepRecords = 256;

    internal readonly OrphanCollector Orphans = new();

    private void StartOrphanGC()
    {
        OrphanCollector c = Orphans;
        c.Stop = new ManualResetEventSlim(false);
        ManualResetEventSlim stop = c.Stop;
        c.Thread = new Thread(() => OrphanLoop(stop)) { IsBackground = true, Name = "hostfs-orphans" };
        c.Thread.Start();
    }

    private void StopOrphanGC()
    {
        OrphanCollector c = Orphans;
        if (c.Stop is null)
        {
            return;
        }
        c.Stop.Set();
        c.Thread!.Join();
        c.Stop = null;
        c.Thread = null;
    }

    private void OrphanLoop(ManualResetEventSlim stop)
    {
        int next = OrphanStartDelayMs;
        while (!stop.Wait(next))
        {
            next = OrphanStep() ? OrphanStepIntervalMs : OrphanPassIntervalMs;
        }
    }

    /// <summary>orphanPass: runs a pass to its end, and the confirming pass when one is due.</summary>
    internal void OrphanPass()
    {
        while (OrphanStep())
        {
        }
    }

    /// <summary>orphanStep: one step of the current pass; reports whether more steps are due.</summary>
    internal bool OrphanStep()
    {
        if (_readOnly || _single.Length != 0 || PendingConversion())
        {
            return false;
        }
        OrphanCollector c = Orphans;
        lock (c.Mu)
        {
            if (!c.Active)
            {
                if (Meta.Count() == 0)
                {
                    c.Pending = null;
                    return false;
                }
                Begin(c);
            }
            if (!c.Confirming)
            {
                bool more = false;
                if (c.Walk)
                {
                    more = WalkStep(c);
                }
                if (UseIDPass())
                {
                    more = IdentityStep(c) || more;
                }
                if (more)
                {
                    return true;
                }
                EndSearch(c);
            }
            bool rest = ConfirmStep(c);
            if (!rest)
            {
                c.End();
                rest = c.Pending is not null;
            }
            return rest;
        }
    }

    private bool UseIDPass() => !PathKeys && Caps.ExistsByID;

    private bool PendingConversion()
    {
        lock (_flushMu)
        {
            return _journal.Converted;
        }
    }

    private void Begin(OrphanCollector c)
    {
        c.Active = true;
        c.Broken = false;
        c.Confirming = false;
        c.Second = c.Pending is not null;
        c.Walk = !UseIDPass() || Meta.HasPathRecs();
        c.Queue = [];
        if (c.Walk)
        {
            c.Queue.Add(".");
        }
        c.Seen = [];
        c.Keys = null;
        c.Pos = 0;
        c.Dead = null;
        if (UseIDPass())
        {
            c.Keys = Meta.Keys();
            c.Keys.RemoveAll(k => k.IsPath);
        }
    }

    private bool WalkStep(OrphanCollector c)
    {
        int n = c.DirsPerStep != 0 ? c.DirsPerStep : OrphanStepDirs;
        for (int i = 0; i < n && c.Queue.Count > 0; i++)
        {
            string rel = c.Queue[^1];
            c.Queue.RemoveAt(c.Queue.Count - 1);
            VisitDir(c, rel);
        }
        return c.Queue.Count > 0;
    }

    // visitDir: marks the records that name the entries of rel as alive and queues its subdirectories.
    private void VisitDir(OrphanCollector c, string rel)
    {
        DirPin? pin;
        Mu.RLock();
        try
        {
            if (Closed)
            {
                c.Broken = true;
                c.Queue = [];
                return;
            }
            Errno perr = AcquirePin(rel, out pin);
            if (perr != Errno.NOERRNO)
            {
                c.SkipOrBreak(perr);
                return;
            }
        }
        finally
        {
            Mu.RUnlock();
        }
        try
        {
            RecKey dirKey = DirKeyOf(pin!, rel);
            c.Seen!.Add(dirKey);
            foreach (string name in Meta.KidsOf(dirKey))
            {
                c.Seen.Add(dirKey.WithName(name));
            }
            Errno err = Host.ReadDirAt(pin!.H, out List<HostDirEntry> entries);
            if (err != Errno.NOERRNO)
            {
                c.SkipOrBreak(err);
                return;
            }
            foreach (HostDirEntry e in entries)
            {
                if (e.Kind != HostKind.Regular && e.Kind != HostKind.Dir && e.Kind != HostKind.Symlink)
                {
                    continue;
                }
                if ((rel == "." && IsReservedPath(e.Name)) || IsEphemeralName(e.Name))
                {
                    continue;
                }
                string child = JoinRelPath(rel, e.Name);
                if (e.Kind == HostKind.Dir)
                {
                    c.Queue.Add(child);
                }
                RecKey pk = RecKey.OfPath(child);
                if (Meta.Has(pk))
                {
                    c.Seen.Add(pk);
                }
                if (PathKeys || UseIDPass())
                {
                    continue;
                }
                if (e.Ino != 0 && !Meta.HasIno(e.Ino))
                {
                    continue;
                }
                Errno serr = Host.LstatAt(pin.H, e.Name, out HostInfo info);
                if (serr != Errno.NOERRNO)
                {
                    if (!IsNotExist(serr))
                    {
                        c.SkipOrBreak(serr);
                    }
                    continue;
                }
                RecKey k = KeyOf(child, info);
                if (Meta.Has(k))
                {
                    c.Seen.Add(k);
                }
            }
        }
        finally
        {
            ReleasePin(pin!);
        }
    }

    private bool IdentityStep(OrphanCollector c)
    {
        for (int i = 0; i < OrphanStepRecords && c.Pos < c.Keys!.Count; i++)
        {
            RecKey k = c.Keys[c.Pos++];
            Errno err;
            bool gone;
            Mu.RLock();
            try
            {
                err = RecordGoneByIDLocked(k, out gone);
            }
            finally
            {
                Mu.RUnlock();
            }
            if (err != Errno.NOERRNO)
            {
                c.Broken = true;
            }
            else if (gone)
            {
                (c.Dead ??= []).Add(k);
            }
        }
        return c.Pos < c.Keys!.Count;
    }

    // recordGoneByIDLocked: Linux hosts cannot open a file by identity.
    private Errno RecordGoneByIDLocked(RecKey k, out bool gone)
    {
        gone = false;
        if (!Meta.Has(k))
        {
            return Errno.NOERRNO;
        }
        return ErrHostUnsupported;
    }

    private void EndSearch(OrphanCollector c)
    {
        c.Confirming = true;
        if (c.Broken)
        {
            c.Dead = null;
            c.Pending = null;
            return;
        }
        if (!UseIDPass())
        {
            c.Dead = null;
        }
        if (c.Walk)
        {
            foreach (RecKey k in Meta.Keys())
            {
                if (!c.Seen!.Contains(k) && (k.IsPath || !UseIDPass()))
                {
                    (c.Dead ??= []).Add(k);
                }
            }
        }
        if (c.Second)
        {
            HashSet<RecKey>? pending = c.Pending;
            c.Dead?.RemoveAll(k => pending is null || !pending.Contains(k));
            c.Pending = null;
            return;
        }
        c.Pending = null;
        if (c.Dead is { Count: > 0 })
        {
            c.Pending = [.. c.Dead];
            c.Dead = null;
        }
    }

    private bool ConfirmStep(OrphanCollector c)
    {
        for (int i = 0; i < OrphanStepRecords && c.Dead is { Count: > 0 }; i++)
        {
            RecKey k = c.Dead[^1];
            c.Dead.RemoveAt(c.Dead.Count - 1);
            Mu.Lock();
            try
            {
                if (Closed)
                {
                    c.Dead = null;
                }
                else if (OrphanedLocked(k))
                {
                    Meta.Del(k);
                }
            }
            finally
            {
                Mu.Unlock();
            }
        }
        return c.Dead is { Count: > 0 };
    }

    // orphanedLocked: confirms by the guest path of the record that it lost its host object.
    private bool OrphanedLocked(RecKey k)
    {
        Rec? r = Meta.Get(k);
        if (r is null)
        {
            return false;
        }
        if (k.IsPath)
        {
            return k.Path != "." && EntryGoneLocked(k.Path!);
        }
        string hint = r.Hint;
        if (k.IsName)
        {
            hint = SplitParent(hint).Parent;
        }
        if (r.Hint.Length == 0)
        {
            return true;
        }
        HostInfo info;
        if (hint == ".")
        {
            if (Host.Lstat(".", out info) != Errno.NOERRNO)
            {
                return false;
            }
        }
        else
        {
            if (LocatePathLocked(hint, out HostProbe p) != Errno.NOERRNO)
            {
                return false;
            }
            if (!p.Found)
            {
                return !p.Collided && IsNotExist(p.Err);
            }
            info = p.Info;
        }
        if (!HasIdentity(info) || KeyOf(hint, info).Id == k.Id)
        {
            return false;
        }
        if (k.IsName)
        {
            return true;
        }
        RecOfGone(hint, info, k);
        return Meta.Get(k) is not null;
    }

    // entryGoneLocked: the host proves that the guest path does not exist, twice.
    private bool EntryGoneLocked(string rel)
    {
        Errno err = LocateLocked(rel, out HostProbe p);
        if (err != Errno.NOERRNO || p.Found || p.Collided || !IsNotExist(p.Err))
        {
            return false;
        }
        err = LocatePathLocked(rel, out p);
        return err == Errno.NOERRNO && !p.Found && !p.Collided && IsNotExist(p.Err);
    }

    /// <summary>locatePathLocked: locates rel by a walk from the root, without pins.</summary>
    internal Errno LocatePathLocked(string rel, out HostProbe probe)
    {
        (string parent, string name) = SplitParent(rel);
        string child = JoinRelPath(parent, name);
        Errno statErr = Host.Lstat(child, out HostInfo info);
        if (statErr == Errno.NOERRNO)
        {
            probe = FoundProbe(parent, name, info);
            return Errno.NOERRNO;
        }
        if (IsNotExist(statErr) || statErr == Errno.ENOTDIR)
        {
            probe = new HostProbe { Create = name, Err = IsNotExist(statErr) ? statErr : Errno.ENOENT, Leaf = "", Occupant = "" };
            return Errno.NOERRNO;
        }
        probe = default;
        return statErr;
    }

    /// <summary>
    /// sweepEphemeral: unlinks the internal files that a killed process left
    /// in the root and in the directories that record hints name.
    /// </summary>
    private void SweepEphemeral()
    {
        if (_metaLock is { } lh && MetaLockHandle.TryLockExclusive(lh.Fd, out bool locked) == Errno.NOERRNO && locked)
        {
            SweepStaleMetaTempsLocked();
            MetaLockHandle.Unlock(lh.Fd);
        }
        SweepEphemeralExcept(null);
    }

    private void SweepEphemeralExcept(HashSet<string>? claimed)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (string p in Meta.Paths())
        {
            string parent = SplitParent(p).Parent;
            if (parent != ".")
            {
                seen.Add(parent);
            }
        }
        if (claimed is not null)
        {
            foreach (string rel in claimed)
            {
                string parent = SplitParent(rel).Parent;
                if (parent != ".")
                {
                    seen.Add(parent);
                }
            }
        }
        var dirs = new List<string>(seen);
        dirs.Sort(string.CompareOrdinal);
        if (dirs.Count > MaxSweepDirs)
        {
            dirs.RemoveRange(MaxSweepDirs, dirs.Count - MaxSweepDirs);
        }
        dirs.Insert(0, ".");
        foreach (string dir in dirs)
        {
            int fd;
            bool owned = false;
            if (dir == ".")
            {
                fd = Host.RootFD;
            }
            else
            {
                if (Host.OpenDir(dir, out fd) != Errno.NOERRNO)
                {
                    continue;
                }
                owned = true;
            }
            try
            {
                if (Host.ReadDirAt(fd, out List<HostDirEntry> entries) != Errno.NOERRNO)
                {
                    continue;
                }
                foreach (HostDirEntry e in entries)
                {
                    if (!IsEphemeralName(e.Name))
                    {
                        continue;
                    }
                    if (claimed is not null && claimed.Contains(JoinRelPath(dir, e.Name)))
                    {
                        continue;
                    }
                    if (Host.LstatAt(fd, e.Name, out HostInfo info) != Errno.NOERRNO || info.Kind != HostKind.Regular)
                    {
                        continue;
                    }
                    HostRoot.Ignore(Host.UnlinkAt(fd, e.Name));
                }
            }
            finally
            {
                if (owned)
                {
                    HostRoot.Ignore(HostRoot.CloseDir(fd));
                }
            }
        }
    }
}

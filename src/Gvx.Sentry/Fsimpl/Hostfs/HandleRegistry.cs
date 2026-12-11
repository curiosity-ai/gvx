// Port of pkg/sentry/fsimpl/hostfs handle_registry.go and handle_open.go:
// the open-handle quiesce of GVXIP-001 section 3. NTFS refuses to rename a
// directory while a descendant file has an open handle. The registry knows
// every open regular-file handle. A directory rename closes the handles below
// the directory, renames it, and reopens the handles at the new paths. The
// logic is the same on every host; only a host that sets LocksOpenDirMove
// creates a registry.

using Gvx.Errors;
using HostLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Hostfs;

/// <summary>The host access that a quiesce needs (Go: handleOps).</summary>
internal interface IHandleOps
{
    /// <summary>Writes back the mapped pages that depend on h; a failure becomes the write-back error of the file.</summary>
    void Flush(HostHandle h);

    /// <summary>The host identity of the open descriptor fd.</summary>
    Errno Identify(int fd, out HostID id);

    Errno CloseFile(int fd);

    /// <summary>Opens the workspace-relative path rel with the access mode flags; never creates or truncates.</summary>
    Errno Reopen(string rel, int flags, out int fd);
}

/// <summary>Tracks the open regular-file handles of a workspace (Go: winHandleRegistry).</summary>
internal sealed class HandleRegistry(IHandleOps ops)
{
    /// <summary>errHandleChanged: a reopen found another host file at the path.</summary>
    internal const Errno ErrHandleChanged = (Errno)(GoErr.Base + 0x7400 + 40);

    /// <summary>errHandleBroken: the handle did not reopen. It wraps os.ErrClosed, so the guest sees EIO.</summary>
    internal const Errno ErrHandleBroken = HostfsErrors.ErrClosed;

    internal readonly HostLock Mu = new();
    private readonly HashSet<HostHandle> _handles = [];
    private ulong _nextSeq;
    internal readonly IHandleOps Ops = ops;

    /// <summary>The number of registered handles.</summary>
    internal int Count
    {
        get
        {
            lock (Mu)
            {
                return _handles.Count;
            }
        }
    }

    /// <summary>Reports whether h is registered.</summary>
    internal bool Contains(HostHandle h)
    {
        lock (Mu)
        {
            return _handles.Contains(h);
        }
    }

    /// <summary>add: registers h, which the caller opened at the workspace-relative path rel.</summary>
    public void Add(HostHandle h, string rel)
    {
        lock (Mu)
        {
            _nextSeq++;
            h.Reg = this;
            h.Path = rel;
            h.Seq = _nextSeq;
            _handles.Add(h);
        }
    }

    /// <summary>remove: forgets h.</summary>
    public void Remove(HostHandle h)
    {
        lock (Mu)
        {
            _handles.Remove(h);
        }
    }

    /// <summary>detach: forgets the handles that the path rel names; they keep their open files.</summary>
    public void Detach(string rel)
    {
        lock (Mu)
        {
            _handles.RemoveWhere(h => h.Path == rel);
        }
    }

    /// <summary>moveFile: gives the handles that oldRel names the path newRel.</summary>
    public void MoveFile(string oldRel, string newRel)
    {
        lock (Mu)
        {
            foreach (HostHandle h in _handles)
            {
                if (h.Path == oldRel)
                {
                    h.Path = newRel;
                }
            }
        }
    }

    /// <summary>swapFiles (rename_flags.go): swaps the paths of the open handles of the files aRel and bRel.</summary>
    public void SwapFiles(string aRel, string bRel)
    {
        lock (Mu)
        {
            foreach (HostHandle h in _handles)
            {
                if (h.Path == aRel)
                {
                    h.Path = bRel;
                }
                else if (h.Path == bRel)
                {
                    h.Path = aRel;
                }
            }
        }
    }

    /// <summary>pathOf: the registered path of h.</summary>
    public string PathOf(HostHandle h)
    {
        lock (Mu)
        {
            return h.Path;
        }
    }

    /// <summary>drop: forgets h and records why it cannot serve; the caller holds h.Mu for writing.</summary>
    internal Errno Drop(HostHandle h, Errno cause)
    {
        _ = cause;
        h.Err = ErrHandleBroken;
        Remove(h);
        return h.Err;
    }

    /// <summary>
    /// quiesce: closes the host files of the handles below the directory
    /// oldRel and returns them with their locks held. The caller renames the
    /// directory and then calls Finish exactly once. The caller holds
    /// Workspace.Mu for writing.
    /// </summary>
    public QuiescedTree Quiesce(string oldRel)
    {
        string prefix = oldRel + "/";
        var matched = new List<HostHandle>();
        lock (Mu)
        {
            foreach (HostHandle h in _handles)
            {
                if (h.Path.StartsWith(prefix, StringComparison.Ordinal))
                {
                    matched.Add(h);
                }
            }
        }
        // Lexical path order, then registration order, so two quiesces never wait in a cycle.
        matched.Sort(static (a, b) =>
        {
            int c = string.CompareOrdinal(a.Path, b.Path);
            return c != 0 ? c : a.Seq.CompareTo(b.Seq);
        });
        var q = new QuiescedTree(this, oldRel);
        if (matched.Count == 0)
        {
            return q;
        }
        var flushed = new HashSet<FileData>();
        foreach (HostHandle h in matched)
        {
            FileData? owner = Volatile.Read(ref h.Owner);
            if (owner is not null && flushed.Add(owner))
            {
                Ops.Flush(h);
            }
        }
        foreach (HostHandle h in matched)
        {
            h.Mu.Lock();
            // The last reference can drop, and a competing quiesce can move
            // the handle, between the match and the lock.
            string path = PathOf(h);
            if (h.Dead || h.Err != Errno.NOERRNO || !path.StartsWith(prefix, StringComparison.Ordinal))
            {
                h.Mu.Unlock();
                continue;
            }
            Errno err = Ops.Identify(h.FD, out HostID id);
            HostRoot.Ignore(Ops.CloseFile(h.FD));
            if (err != Errno.NOERRNO)
            {
                Drop(h, err);
                h.Mu.Unlock();
                continue;
            }
            q.Held.Add((h, path, id));
        }
        return q;
    }
}

/// <summary>The handles below one directory that a quiesce closed (Go: quiescedTree).</summary>
internal sealed class QuiescedTree(HandleRegistry r, string oldRel)
{
    internal readonly List<(HostHandle H, string Path, HostID Id)> Held = [];

    /// <summary>
    /// finish: reopens the handles and releases their locks. moved selects
    /// the path newRel; otherwise the handles reopen at the old path. A handle
    /// that does not reopen, or finds another host file, becomes broken. It
    /// returns the first reopen failure.
    /// </summary>
    public Errno Finish(bool moved, string newRel)
    {
        string target = moved ? newRel : oldRel;
        Errno first = Errno.NOERRNO;
        foreach ((HostHandle h, string hp, HostID id) in Held)
        {
            string path = target + hp[oldRel.Length..];
            Errno err = r.Ops.Reopen(path, h.Flags, out int fd);
            if (err == Errno.NOERRNO)
            {
                err = r.Ops.Identify(fd, out HostID got);
                if (err == Errno.NOERRNO && got != id)
                {
                    err = HandleRegistry.ErrHandleChanged;
                }
                if (err != Errno.NOERRNO)
                {
                    HostRoot.Ignore(r.Ops.CloseFile(fd));
                }
            }
            if (err != Errno.NOERRNO)
            {
                Errno d = r.Drop(h, err);
                if (first == Errno.NOERRNO)
                {
                    first = d;
                }
                continue;
            }
            h.SetFD(fd);
            lock (r.Mu)
            {
                h.Path = path;
            }
        }
        for (int i = Held.Count - 1; i >= 0; i--)
        {
            Held[i].H.Mu.Unlock();
        }
        Held.Clear();
        return first;
    }
}

/// <summary>workspaceHandleOps: the registry operations over the host backend of a workspace.</summary>
internal sealed class WorkspaceHandleOps(Workspace w) : IHandleOps
{
    public void Flush(HostHandle h)
    {
        FileData? d = Volatile.Read(ref h.Owner);
        if (d is null)
        {
            return;
        }
        Errno err = d.FlushRange(0, ulong.MaxValue);
        if (err != Errno.NOERRNO)
        {
            d.NoteWritebackErr(err);
        }
    }

    public Errno Identify(int fd, out HostID id)
    {
        Errno err = w.Host.Fstat(fd, out HostInfo info);
        id = info.Id;
        return err;
    }

    public Errno CloseFile(int fd) => HostRoot.CloseFd(fd);

    // reopen: the last component of an unnamed temporary file is a host name already, so it skips the codec.
    public Errno Reopen(string rel, int flags, out int fd)
    {
        fd = -1;
        (string parent, string leaf) = Workspace.SplitParent(rel);
        if (!Workspace.IsEphemeralName(leaf))
        {
            Errno err = w.HostPath(rel, out string hostRel);
            return err != Errno.NOERRNO ? err : w.Host.Open(hostRel, flags & HostRoot.O_ACCMODE, 0, out fd, out _);
        }
        Errno derr = w.HostPath(parent, out string hostDir);
        return derr != Errno.NOERRNO ? derr : w.Host.Open(Workspace.HostChild(hostDir, leaf), flags & HostRoot.O_ACCMODE, 0, out fd, out _);
    }
}

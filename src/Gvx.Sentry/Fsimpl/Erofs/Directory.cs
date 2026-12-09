// Port of pkg/sentry/fsimpl/erofs/directory.go: directory entries, child
// lookup, and directory file descriptions.

using Gvx.Abi;
using Gvx.Errors;
using IDirentVisitor = Gvx.Erofs.IDirentVisitor;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using HostLock = System.Threading.Lock;
using NameComparer = Gvx.Sentry.Fsimpl.Kernfs.NameComparer;

namespace Gvx.Sentry.Fsimpl.Erofs;

internal sealed partial class Inode
{
    private struct DirentCollector : IDirentVisitor
    {
        public List<Dirent> Dirents;
        public long Off;

        public Errno Visit(ReadOnlySpan<byte> name, byte type, ulong nid)
        {
            Dirents.Add(new Dirent
            {
                Name = new ByteString(name),
                Type = Linux.FileTypeToDirentType(type),
                Ino = nid,
                NextOff = Off,
            });
            Off++;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns the directory entries, reading them once (Go getDirents).</summary>
    public Errno GetDirents(out Dirent[]? dirents)
    {
        // Fast path.
        DirMu.RLock();
        dirents = Dirents;
        DirMu.RUnlock();
        if (dirents is not null)
        {
            return Errno.NOERRNO;
        }

        // Slow path.
        DirMu.Lock();
        try
        {
            var v = new DirentCollector { Dirents = [], Off = 1 };
            Errno err = Ino.IterDirents(ref v);
            if (err != Errno.NOERRNO)
            {
                dirents = null;
                return err;
            }

            // "." and ".." should always be present.
            if (v.Dirents.Count < 2)
            {
                dirents = null;
                return Errno.EUCLEAN;
            }

            dirents = [.. v.Dirents];
            Dirents = dirents;
            return Errno.NOERRNO;
        }
        finally
        {
            DirMu.Unlock();
        }
    }

    /// <summary>
    /// Returns the nid of the child with the given name (Go inode.lookup):
    /// a binary search of the cached entries when they are available, else
    /// of the image.
    /// </summary>
    public Errno LookupNid(ReadOnlySpan<byte> name, out ulong nid)
    {
        Dirent[]? dirents = null;

        // Lazily fetch dirents.
        if (DirMu.TryRLock())
        {
            dirents = Dirents;
            DirMu.RUnlock();
        }

        if (dirents is null)
        {
            // The dirents cache is not available immediately; binary search
            // the image directly.
            return Ino.Lookup(name, out nid);
        }

        // The dirents are sorted by name. Find the first one >= name, as
        // Go's sort.Search does.
        int lo = 0, hi = dirents.Length;
        while (lo < hi)
        {
            int h = (int)((uint)(lo + hi) >> 1);
            if (dirents[h].Name.Span.SequenceCompareTo(name) < 0)
            {
                lo = h + 1;
            }
            else
            {
                hi = h;
            }
        }
        if (lo >= dirents.Length || !dirents[lo].Name.Span.SequenceEqual(name))
        {
            nid = 0;
            return Errno.ENOENT;
        }
        nid = dirents[lo].Ino;
        return Errno.NOERRNO;
    }
}

/// <summary>Child lookup of a dentry (Go dentry.lookup).</summary>
internal static class DentryLookup
{
    /// <summary>Returns the child with the given name and a reference on it.</summary>
    public static Errno Lookup(this Dentry d, IContext ctx, ReadOnlySpan<byte> name, out Dentry? child)
    {
        // Fast path, dentry already exists.
        d.DirMu.RLock();
        if (d.ChildMap is { } m && m.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out child))
        {
            // Revival is safe: parent.DirMu serializes against evictions of
            // its children, so a child in ChildMap cannot be destroyed
            // concurrently. See Dentry.IncRef.
            child.IncRef();
            d.DirMu.RUnlock();
            child.CheckCaching(ctx);
            return Errno.NOERRNO;
        }
        d.DirMu.RUnlock();

        // Slow path, create a new dentry.
        d.DirMu.Lock();
        if (d.ChildMap is { } m2 && m2.GetAlternateLookup<ReadOnlySpan<byte>>().TryGetValue(name, out child))
        {
            // Same revival rationale as the fast path.
            child.IncRef();
            d.DirMu.Unlock();
            child.CheckCaching(ctx);
            return Errno.NOERRNO;
        }
        try
        {
            child = null;
            Errno err = d.Inode.LookupNid(name, out ulong nid);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            d.ChildMap ??= new Dictionary<ByteString, Dentry>(NameComparer.Instance);

            err = d.Inode.Fs.NewDentry(nid, out child);
            if (err != Errno.NOERRNO)
            {
                return err;
            }

            d.IncRef(); // The child's reference on its parent.
            child!.Parent = d;
            var bname = new ByteString(name);
            child.Name = bname;
            d.ChildMap[bname] = child;
            return Errno.NOERRNO;
        }
        finally
        {
            d.DirMu.Unlock();
        }
    }
}

/// <summary>A directory file description (Go directoryFD), with the directory defaults.</summary>
internal sealed partial class DirectoryFD(Dentry? d) : ErofsFD(d)
{
    // Mu protects _off.
    private readonly HostLock _mu = new();
    private long _off;

    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        Dentry d = D;
        Errno err = d.Inode.GetDirents(out Dirent[]? dirents);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        d.InotifyWithParent(ctx, Linux.IN_ACCESS, 0, EventType.PathEvent);

        lock (_mu)
        {
            while (_off < dirents!.Length)
            {
                err = cb.Handle(dirents[_off]);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _off++;
            }
            return Errno.NOERRNO;
        }
    }

    public override Errno Seek(IContext ctx, long offset, int whence, out long result)
    {
        result = 0;
        lock (_mu)
        {
            switch (whence)
            {
                case Linux.SEEK_SET:
                    // Use offset as specified.
                    break;
                case Linux.SEEK_CUR:
                    offset += _off;
                    break;
                default:
                    return Errno.EINVAL;
            }
            if (offset < 0)
            {
                return Errno.EINVAL;
            }
            _off = offset;
            result = offset;
            return Errno.NOERRNO;
        }
    }

    // DirectoryFileDescriptionDefaultImpl.
    public override Errno Allocate(IContext ctx, ulong mode, ulong offset, ulong length) => Errno.EISDIR;

    public override Errno PRead(IContext ctx, IOSequence dst, long offset, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno Read(IContext ctx, IOSequence dst, ReadOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno PWrite(IContext ctx, IOSequence src, long offset, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }

    public override Errno Write(IContext ctx, IOSequence src, WriteOptions opts, out long n)
    {
        n = 0;
        return Errno.EISDIR;
    }
}

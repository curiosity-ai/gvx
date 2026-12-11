// Port of pkg/sentry/fsimpl/overlay/directory.go and the fileDescription
// base of overlay.go.

using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using SyncLock = System.Threading.Lock;

namespace Gvx.Sentry.Fsimpl.Overlay;

internal sealed partial class Dentry
{
    private static readonly ByteString s_dot = ByteString.FromString(".");
    private static readonly ByteString s_dotDot = ByteString.FromString("..");

    private static bool IsDotOrDotDot(ByteString name) =>
        name.Span.SequenceEqual(s_dot.Span) || name.Span.SequenceEqual(s_dotDot.Span);

    // The layers top first; Go iterLayers.
    private VirtualDentry[] Layers(out int upperIndex)
    {
        if (IsCopiedUp())
        {
            upperIndex = 0;
            return [UpperVD, .. LowerVDs];
        }
        upperIndex = -1;
        return LowerVDs;
    }

    // Opens a layer directory with the filesystem's credentials.
    private Errno OpenLayerDir(IContext ctx, VirtualDentry layerVD, out FileDescription? fd)
    {
        var pop = new PathOperation { Root = layerVD, Start = layerVD };
        var opts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
        return Fs.Vfsfs.VirtualFilesystem().OpenAt(ctx, Fs.Creds, ref pop, ref opts, out fd);
    }

    /// <summary>
    /// Returns the whiteouts in the directory, mapped to whether they are on
    /// the upper layer, or ENOTEMPTY if a real file exists (Go
    /// collectWhiteoutsForRmdirLocked). Go returns a map; the port keeps the
    /// names in layer order. DirMu is locked; IsDir().
    /// </summary>
    public Errno CollectWhiteoutsForRmdirLocked(IContext ctx, out List<KeyValuePair<ByteString, bool>>? whiteouts)
    {
        VirtualFilesystem vfsObj = Fs.Vfsfs.VirtualFilesystem();
        var result = new List<KeyValuePair<ByteString, bool>>();
        var seen = new HashSet<ByteString>();
        var maybeWhiteouts = new List<ByteString>();
        whiteouts = result;
        VirtualDentry[] layers = Layers(out int upperIndex);
        for (int i = 0; i < layers.Length; i++)
        {
            VirtualDentry layerVD = layers[i];
            bool isUpper = i == upperIndex;
            Errno err = OpenLayerDir(ctx, layerVD, out FileDescription? layerFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                maybeWhiteouts.Clear();
                err = layerFD!.IterDirents(ctx, new IterDirentsCallbackFunc(dirent =>
                {
                    if (IsDotOrDotDot(dirent.Name))
                    {
                        return Errno.NOERRNO;
                    }
                    if (seen.Contains(dirent.Name))
                    {
                        // A previous layer whited this file out.
                        return Errno.NOERRNO;
                    }
                    if (dirent.Type == Linux.DT_CHR)
                    {
                        // Whiteouts do not count against emptiness, but they
                        // cannot be checked while IterDirents holds locks.
                        maybeWhiteouts.Add(dirent.Name);
                        return Errno.NOERRNO;
                    }
                    // A non-whiteout file prevents rmdir.
                    return Errno.ENOTEMPTY;
                }));
            }
            finally
            {
                layerFD!.DecRef(ctx);
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            foreach (ByteString name in maybeWhiteouts)
            {
                var pop = new PathOperation { Root = layerVD, Start = layerVD, Path = Fspath.Path.Parse(name.Span) };
                err = vfsObj.StatAt(ctx, Fs.Creds, ref pop, default, out Statx stat);
                if (err == Errno.ENOENT)
                {
                    continue;
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (Linux.MakeDeviceID((ushort)stat.RdevMajor, stat.RdevMinor) != (uint)Linux.WHITEOUT_DEV)
                {
                    // A real character device.
                    return Errno.ENOTEMPTY;
                }
                if (seen.Add(name))
                {
                    result.Add(new KeyValuePair<ByteString, bool>(name, isUpper));
                }
                else
                {
                    int idx = result.FindIndex(kv => kv.Key == name);
                    result[idx] = new KeyValuePair<ByteString, bool>(name, isUpper);
                }
            }
        }
        return Errno.NOERRNO;
    }

    // Returns the merged dirents (Go getDirents). IsDir().
    public Errno GetDirents(IContext ctx, out List<Dirent>? dirents)
    {
        Fs.RenameMu.RLock();
        try
        {
            DirMu.Lock();
            try
            {
                return GetDirentsLocked(ctx, out dirents);
            }
            finally
            {
                DirMu.Unlock();
            }
        }
        finally
        {
            Fs.RenameMu.RUnlock();
        }
    }

    // RenameMu is locked; DirMu is locked; IsDir().
    public Errno GetDirentsLocked(IContext ctx, out List<Dirent>? result)
    {
        if (Dirents is not null)
        {
            result = Dirents;
            return Errno.NOERRNO;
        }
        result = null;
        Dentry parent = Fstree.ParentOrSelf(this);
        var dirents = new List<Dirent>
        {
            new() { Name = s_dot, Type = Linux.DT_DIR, Ino = Ino, NextOff = 1 },
            new() { Name = s_dotDot, Type = (byte)(parent.Mode >> 12), Ino = parent.Ino, NextOff = 2 },
        };

        // Merge the dirents of every layer.
        VirtualFilesystem vfsObj = Fs.Vfsfs.VirtualFilesystem();
        var prevDirents = new HashSet<ByteString>();
        var maybeWhiteouts = new List<Dirent>();
        VirtualDentry[] layers = Layers(out _);
        foreach (VirtualDentry layerVD in layers)
        {
            Errno err = OpenLayerDir(ctx, layerVD, out FileDescription? layerFD);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                maybeWhiteouts.Clear();
                err = layerFD!.IterDirents(ctx, new IterDirentsCallbackFunc(dirent =>
                {
                    if (IsDotOrDotDot(dirent.Name))
                    {
                        return Errno.NOERRNO;
                    }
                    if (!prevDirents.Add(dirent.Name))
                    {
                        // A file of the same name in a previous layer hides or
                        // merges with this one.
                        return Errno.NOERRNO;
                    }
                    if (dirent.Type == Linux.DT_CHR)
                    {
                        // Whiteouts cannot be checked while IterDirents holds locks.
                        maybeWhiteouts.Add(dirent);
                        return Errno.NOERRNO;
                    }
                    dirent.NextOff = dirents.Count + 1;
                    dirents.Add(dirent);
                    return Errno.NOERRNO;
                }));
            }
            finally
            {
                layerFD!.DecRef(ctx);
            }
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            foreach (Dirent dirent in maybeWhiteouts)
            {
                var pop = new PathOperation { Root = layerVD, Start = layerVD, Path = Fspath.Path.Parse(dirent.Name.Span) };
                err = vfsObj.StatAt(ctx, Fs.Creds, ref pop, default, out Statx stat);
                if (err == Errno.ENOENT)
                {
                    prevDirents.Remove(dirent.Name);
                    continue;
                }
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                if (stat.RdevMajor == 0 && stat.RdevMinor == 0)
                {
                    // A whiteout; no dirent.
                    continue;
                }
                Dirent d = dirent;
                d.NextOff = dirents.Count + 1;
                dirents.Add(d);
            }
        }

        // Cache the dirents for later directory FDs.
        Dirents = dirents;
        result = dirents;
        return Errno.NOERRNO;
    }
}

/// <summary>The base of overlay file descriptions (Go overlay.fileDescription).</summary>
internal abstract partial class OverlayFD : FileDescriptionImpl
{
    public readonly FileDescription Vfsfd = new();

    protected OverlayFD(Dentry d) => InitLocks(d.Locks);

    public Filesystem Filesystem() => (Filesystem)Vfsfd.Mount().Filesystem().Impl();

    public Dentry Dentry() => (Dentry)Vfsfd.Dentry().Impl();

    public override Errno ListXattr(IContext ctx, ulong size, out List<string>? names) =>
        Filesystem().ListXattr(ctx, Dentry(), Auth.CredentialsFromContext(ctx), out names);

    public override Errno GetXattr(IContext ctx, GetXattrOptions opts, out ByteString value) =>
        Filesystem().GetXattr(ctx, Dentry(), Auth.CredentialsFromContext(ctx), opts, out value);

    public override Errno SetXattr(IContext ctx, SetXattrOptions opts)
    {
        Filesystem fs = Filesystem();
        fs.RenameMu.RLock();
        try
        {
            return fs.SetXattrLocked(ctx, Dentry(), Vfsfd.Mount(), Auth.CredentialsFromContext(ctx), opts);
        }
        finally
        {
            fs.RenameMu.RUnlock();
        }
    }

    public override Errno RemoveXattr(IContext ctx, string name)
    {
        Filesystem fs = Filesystem();
        fs.RenameMu.RLock();
        try
        {
            return fs.RemoveXattrLocked(ctx, Dentry(), Vfsfd.Mount(), Auth.CredentialsFromContext(ctx), name);
        }
        finally
        {
            fs.RenameMu.RUnlock();
        }
    }

    public override Errno GetPosixACL(IContext ctx, ACLType t, out PosixACL? acl)
    {
        Filesystem fs = Filesystem();
        fs.RenameMu.RLock();
        try
        {
            return Fsimpl.Overlay.Filesystem.GetPosixACLLocked(Dentry(), t, out acl);
        }
        finally
        {
            fs.RenameMu.RUnlock();
        }
    }

    public override Errno SetPosixACL(IContext ctx, ACLType t, PosixACL? acl, bool clearSGID, out PosixACL? result, out FileMode mode)
    {
        Filesystem fs = Filesystem();
        fs.RenameMu.RLock();
        try
        {
            return fs.SetPosixACLLocked(ctx, Dentry(), Auth.CredentialsFromContext(ctx), Vfsfd.Mount(), t, acl, clearSGID, out result, out mode);
        }
        finally
        {
            fs.RenameMu.RUnlock();
        }
    }
}

/// <summary>An overlay directory description (Go overlay.directoryFD).</summary>
internal sealed partial class DirectoryFD(Dentry d) : OverlayFD(d)
{
    private readonly SyncLock _mu = new();
    private long _off;
    private List<Dirent>? _dirents;

    public override void Release(IContext ctx)
    {
    }

    // UseDentryMetadata routes Stat and SetStat to the filesystem.
    public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
    {
        stat = default;
        return DentryMetadataFileDescriptionImpl.Stat();
    }

    public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();

    // The directory defaults (Go DirectoryFileDescriptionDefaultImpl).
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

    public override Errno IterDirents(IContext ctx, IIterDirentsCallback cb)
    {
        Dentry d = Dentry();
        lock (_mu)
        {
            if (_dirents is null)
            {
                Errno err = d.GetDirents(ctx, out List<Dirent>? ds);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                _dirents = ds;
            }
            while (_off < _dirents!.Count)
            {
                Errno err = cb.Handle(_dirents[(int)_off]);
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
        lock (_mu)
        {
            result = 0;
            switch (whence)
            {
                case Linux.SEEK_SET:
                    if (offset < 0)
                    {
                        return Errno.EINVAL;
                    }
                    if (offset == 0)
                    {
                        // The next IterDirents fetches the dirents again.
                        _dirents = null;
                    }
                    _off = offset;
                    result = _off;
                    return Errno.NOERRNO;
                case Linux.SEEK_CUR:
                    offset += _off;
                    if (offset < 0)
                    {
                        return Errno.EINVAL;
                    }
                    // Keep the dirents, even if offset == 0.
                    _off = offset;
                    result = _off;
                    return Errno.NOERRNO;
                default:
                    return Errno.EINVAL;
            }
        }
    }

    // Syncs the upper layer, if any; the lower layers never change.
    public override Errno Sync(IContext ctx, SyncOptions opts)
    {
        Dentry d = Dentry();
        if (!d.IsCopiedUp())
        {
            return Errno.NOERRNO;
        }
        var pop = new PathOperation { Root = d.UpperVD, Start = d.UpperVD };
        var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
        Errno err = d.Fs.Vfsfs.VirtualFilesystem().OpenAt(ctx, d.Fs.Creds, ref pop, ref oopts, out FileDescription? upperFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        err = opts.DataOnly ? upperFD!.SyncData(ctx) : upperFD!.Sync(ctx);
        upperFD.DecRef(ctx);
        return err;
    }
}

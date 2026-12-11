// Port of pkg/sentry/fsimpl/gofer/lisafs_inode.go: inodes backed by a
// lisafs connection.

using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Lisafs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using LInode = Gvx.Lisafs.Inode;
using LisafsPkg = Gvx.Lisafs.Lisafs;
using LStatx = Gvx.Lisafs.Statx;
using LStatxTimestamp = Gvx.Lisafs.StatxTimestamp;

namespace Gvx.Sentry.Fsimpl.Gofer;

internal sealed partial class Filesystem
{
    /// <summary>Walks from the root inode to the attach point (Go handleAnameLisafs).</summary>
    internal Errno HandleAnameLisafs(LInode rootInode, out LInode result)
    {
        result = default;
        if (Opts.Aname == "/")
        {
            result = rootInode;
            return Errno.NOERRNO;
        }

        // Walk to the attach point from the root inode. aname is absolute.
        ClientFD rootFD = Client!.NewFD(rootInode.ControlFD);
        string[] parts = Opts.Aname.Split('/')[1..];
        var names = new byte[parts.Length][];
        for (int k = 0; k < parts.Length; k++)
        {
            names[k] = Encoding.UTF8.GetBytes(parts[k]);
        }
        Errno err = rootFD.WalkMultiple(names, out byte status, out LInode[] inodes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }

        // Close all intermediate FDs to the attach point.
        rootFD.Close(false);
        int numInodes = inodes.Length;
        for (int k = 0; k < numInodes - 1; k++)
        {
            ClientFD curFD = Client.NewFD(inodes[k].ControlFD);
            curFD.Close(false);
        }

        if (status == LisafsPkg.WalkSuccess)
        {
            result = inodes[numInodes - 1];
            return Errno.NOERRNO;
        }
        if (numInodes > 0)
        {
            ClientFD last = Client.NewFD(inodes[numInodes - 1].ControlFD);
            last.Close(false);
        }
        Log.Warningf($"initClient failed because walk to attach point {GoText.Quote(Opts.Aname)} failed: lisafs.WalkStatus = {status}");
        return Errno.ENOENT;
    }

    /// <summary>
    /// Creates a dentry for the file ino describes, sharing a cached inode if
    /// one exists (Go newLisafsDentry). Takes ownership of ino's control FD.
    /// The dentry has no references and is not cached.
    /// </summary>
    internal Errno NewLisafsDentry(IContext ctx, ref LInode ino, out Dentry? d)
    {
        d = null;
        if ((ino.Stat.Mask & Linux.STATX_TYPE) == 0)
        {
            Log.Warningf($"can't create gofer.inode without file type");
            Client!.CloseFD(ino.ControlFD, false);
            return Errno.EIO;
        }
        uint fileType = ino.Stat.Mode & (uint)Linux.FileTypeMask;
        if (fileType == Linux.ModeRegular && (ino.Stat.Mask & Linux.STATX_SIZE) == 0)
        {
            Log.Warningf($"can't create regular file gofer.dentry without file size");
            Client!.CloseFD(ino.ControlFD, false);
            return Errno.EIO;
        }
        bool isDir = fileType == Linux.ModeDirectory;
        InoKey inoKey = InoKey.FromStatx(ino.Stat);
        Errno err = DevMinorFromKey(inoKey, out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            Client!.CloseFD(ino.ControlFD, false);
            return err;
        }

        // Force new inodes for directories, to avoid hard-linking directories
        // and to handle host bind mounts that alias a directory.
        bool cacheHit = false;
        LInode inoCopy = ino;
        Inode inode = GetOrCreateInode(inoKey, fileType, isDir,
            () =>
            {
                cacheHit = true;
                Client!.CloseFD(inoCopy.ControlFD, false);
            },
            () => NewLisafsInode(inoKey, devMinor, inoCopy, isDir));
        if (cacheHit && !inode.CachedMetadataAuthoritative())
        {
            var li = (LisafsInode)inode;
            lock (li.MetadataMu)
            {
                li.UpdateMetadataFromStatxLocked(ino.Stat);
            }
        }

        var dentry = new Dentry(inode);
        // If this dentry adopted a cached inode with a bound-socket endpoint,
        // hold the extra reference that endpoint-bearing dentries keep.
        if (inode.Endpoint is not null)
        {
            dentry.IncRef();
        }
        lock (SyncMu)
        {
            SyncableDentries.AddLast(dentry.SyncableListEntry);
        }
        d = dentry;
        return Errno.NOERRNO;
    }

    private LisafsInode NewLisafsInode(InoKey inoKey, uint devMinor, in LInode ino, bool isDir)
    {
        var inode = new LisafsInode(this, Client!.NewFD(ino.ControlFD))
        {
            InoKey = inoKey,
            Ino = InoFromKey(inoKey),
            DevMinor = devMinor,
            RdevMajor = ino.Stat.RdevMajor,
            RdevMinor = ino.Stat.RdevMinor,
        };
        inode.Mode = ino.Stat.Mode;
        inode.Uid = Opts.Dfltuid.Value;
        inode.Gid = Opts.Dfltgid.Value;
        inode.BlockSize = (uint)HostArch.PageSize;
        if ((ino.Stat.Mask & Linux.STATX_UID) != 0)
        {
            inode.Uid = Dentry.DentryUID(ino.Stat.UID);
        }
        if ((ino.Stat.Mask & Linux.STATX_GID) != 0)
        {
            inode.Gid = Dentry.DentryGID(ino.Stat.GID);
        }
        if ((ino.Stat.Mask & Linux.STATX_SIZE) != 0)
        {
            inode.Size = ino.Stat.Size;
        }
        if (ino.Stat.Blksize != 0)
        {
            inode.BlockSize = ino.Stat.Blksize;
        }
        inode.Atime = (ino.Stat.Mask & Linux.STATX_ATIME) != 0 ? LisafsInode.DentryTimestamp(ino.Stat.Atime) : NowNanos();
        inode.Mtime = (ino.Stat.Mask & Linux.STATX_MTIME) != 0 ? LisafsInode.DentryTimestamp(ino.Stat.Mtime) : NowNanos();
        // Approximate ctime with mtime if ctime isn't available.
        inode.Ctime = (ino.Stat.Mask & Linux.STATX_CTIME) != 0 ? LisafsInode.DentryTimestamp(ino.Stat.Ctime) : inode.Mtime;
        if ((ino.Stat.Mask & Linux.STATX_BTIME) != 0)
        {
            inode.Btime = LisafsInode.DentryTimestamp(ino.Stat.Btime);
            inode.BtimeValid = true;
        }
        if ((ino.Stat.Mask & Linux.STATX_NLINK) != 0)
        {
            inode.Nlink = ino.Stat.Nlink;
        }
        else
        {
            inode.Nlink = isDir ? 2u : 1u;
        }
        return inode;
    }
}

/// <summary>An inode backed by a lisafs connection (Go lisafsInode).</summary>
internal sealed partial class LisafsInode(Filesystem fs, ClientFD controlFD) : Inode(fs)
{
    // ControlFD performs path-based operations. Immutable, except on restore.
    public ClientFD ControlFD = controlFD;

    // ReadFDLisa reads a regular file or directory; WriteFDLisa writes a
    // regular file. They may be the same FD. Protected by HandleMu.
    public ClientFD ReadFDLisa;
    public ClientFD WriteFDLisa;

    /// <summary>Go dentryTimestamp.</summary>
    public static long DentryTimestamp(LStatxTimestamp t) => t.Sec * 1_000_000_000L + t.Nsec;

    private static SizedString Sized(ByteString s) => new(s.Span.ToArray());

    private static SizedString Sized(string s) => new(s);

    public override bool IsSynthetic() => false;

    public override bool IsReadHandleOk() => ReadFDLisa.Ok();

    public override bool IsWriteHandleOk() => WriteFDLisa.Ok();

    public override Handle ReadHandle() => new(ReadFDLisa, ReadFD);

    public override Handle WriteHandle() => new(WriteFDLisa, WriteFD);

    public override Errno OpenHandle(IContext ctx, uint flags, out Handle h)
    {
        Errno err = ControlFD.OpenAt(flags, out ulong openFD, out int hostFD);
        if (err != Errno.NOERRNO)
        {
            h = Handle.NoHandle;
            return err;
        }
        h = new Handle(ControlFD.Client.NewFD(openFD), hostFD);
        return Errno.NOERRNO;
    }

    public override void UpdateHandles(IContext ctx, Handle h, bool readable, bool writable)
    {
        // Switch to new lisafs FDs. The host FDs are updated separately.
        ulong oldReadFD = LisafsPkg.InvalidFDID;
        if (readable)
        {
            oldReadFD = ReadFDLisa.ID;
            ReadFDLisa = h.FdLisa;
        }
        ulong oldWriteFD = LisafsPkg.InvalidFDID;
        if (writable)
        {
            oldWriteFD = WriteFDLisa.ID;
            WriteFDLisa = h.FdLisa;
        }
        // Close old FDs before making new fids visible.
        if (LisafsPkg.FDIDOk(oldReadFD))
        {
            Fs.Client!.CloseFD(oldReadFD, false);
        }
        if (LisafsPkg.FDIDOk(oldWriteFD) && oldReadFD != oldWriteFD)
        {
            Fs.Client!.CloseFD(oldWriteFD, false);
        }
    }

    public override Errno UpdateMetadataLocked(IContext ctx, Handle h)
    {
        bool handleMuRLocked = false;
        if (!h.FdLisa.Ok())
        {
            // Prefer open FDs to the control FD, and a writable FD over a
            // readable one, since some filesystems update a writable FD's
            // metadata first.
            HandleMu.RLock();
            if (WriteFDLisa.Ok())
            {
                h.FdLisa = WriteFDLisa;
                handleMuRLocked = true;
            }
            else if (ReadFDLisa.Ok())
            {
                h.FdLisa = ReadFDLisa;
                handleMuRLocked = true;
            }
            else
            {
                h.FdLisa = ControlFD;
                HandleMu.RUnlock();
            }
        }

        var stat = default(LStatx);
        Errno err = h.FdLisa.StatTo(ref stat);
        if (handleMuRLocked)
        {
            // HandleMu must be released before UpdateMetadataFromStatxLocked.
            HandleMu.RUnlock();
        }
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        UpdateMetadataFromStatxLocked(stat);
        return Errno.NOERRNO;
    }

    /// <summary>Updates cached metadata from the server (Go updateMetadataFromStatxLocked). MetadataMu is locked.</summary>
    public void UpdateMetadataFromStatxLocked(in LStatx stat)
    {
        if ((stat.Mask & Linux.STATX_TYPE) != 0)
        {
            uint got = stat.Mode & (uint)Linux.FileTypeMask;
            uint want = FileType();
            if (got != want)
            {
                throw new InvalidOperationException($"lisafsInode file type changed from {Convert.ToString(want, 8)} to {Convert.ToString(got, 8)}");
            }
        }
        if ((stat.Mask & Linux.STATX_MODE) != 0)
        {
            Mode = stat.Mode;
        }
        if ((stat.Mask & Linux.STATX_UID) != 0)
        {
            Uid = Dentry.DentryUID(stat.UID);
        }
        if ((stat.Mask & Linux.STATX_GID) != 0)
        {
            Gid = Dentry.DentryGID(stat.GID);
        }
        if (stat.Blksize != 0)
        {
            BlockSize = stat.Blksize;
        }
        // Don't override newer client-defined timestamps with old
        // server-defined ones.
        if ((stat.Mask & Linux.STATX_ATIME) != 0 && AtimeDirty == 0)
        {
            Atime = DentryTimestamp(stat.Atime);
        }
        if ((stat.Mask & Linux.STATX_MTIME) != 0 && MtimeDirty == 0)
        {
            Mtime = DentryTimestamp(stat.Mtime);
        }
        if ((stat.Mask & Linux.STATX_CTIME) != 0)
        {
            Ctime = DentryTimestamp(stat.Ctime);
        }
        if ((stat.Mask & Linux.STATX_BTIME) != 0)
        {
            Btime = DentryTimestamp(stat.Btime);
            BtimeValid = true;
        }
        else
        {
            BtimeValid = false;
        }
        if ((stat.Mask & Linux.STATX_NLINK) != 0)
        {
            Nlink = stat.Nlink;
        }
        if ((stat.Mask & Linux.STATX_SIZE) != 0)
        {
            UpdateSizeLocked(stat.Size);
        }
    }

    public override Errno PrepareSetStat(IContext ctx, ref Gvx.Abi.Statx stat, Dentry d) => Errno.NOERRNO;

    /// <summary>Go chmod over a lisafs control FD.</summary>
    public override Errno Chmod(IContext ctx, ushort mode)
    {
        Errno err = ControlFD.SetStat(Linux.STATX_MODE, mode, 0, 0, 0, default, default, out _, out Errno failureErr);
        return err != Errno.NOERRNO ? err : failureErr;
    }

    /// <summary>Go lisafs ClientFD.SetStat over a linux.Statx.</summary>
    public override Errno SetStatLocked(IContext ctx, ref Gvx.Abi.Statx stat, out uint failureMask, out Errno failureErr) =>
        ControlFD.SetStat(stat.Mask, stat.Mode, stat.UID, stat.GID, stat.Size,
            new Gvx.Lisafs.Timespec { Sec = stat.Atime.Sec, Nsec = stat.Atime.Nsec },
            new Gvx.Lisafs.Timespec { Sec = stat.Mtime.Sec, Nsec = stat.Mtime.Nsec },
            out failureMask, out failureErr);

    public override void DestroyImpl(IContext ctx, Dentry d)
    {
        if (ReadFDLisa.Ok() && ReadFDLisa.ID != WriteFDLisa.ID)
        {
            ReadFDLisa.Close(false);
        }
        if (WriteFDLisa.Ok())
        {
            WriteFDLisa.Close(false);
        }
        if (ControlFD.Ok())
        {
            // Flush the Close RPCs now if the dentry is a deleted regular file
            // (to release its disk space) or the filesystem is shared with
            // external users (who may want to delete files and unmount).
            bool flushClose = Fs.Opts.Interop == InteropMode.InteropModeShared || (d.IsDeleted() && IsRegularFile());
            ControlFD.Close(flushClose);
        }
    }

    public override Errno GetRemoteChild(IContext ctx, ByteString name, out Dentry? child)
    {
        child = null;
        Errno err = ControlFD.Walk(Sized(name), out LInode childInode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Fs.NewLisafsDentry(ctx, ref childInode, out child);
    }

    /// <summary>
    /// Walks as much of rp as possible in one RPC and caches the dentries
    /// (Go getRemoteChildAndWalkPathLocked). Preconditions: Fs.RenameMu is
    /// locked; d.OpMu is locked; !rp.Done(); the component is not "." or "..".
    /// </summary>
    public override Errno GetRemoteChildAndWalkPathLocked(IContext ctx, ResolvingPathGofer rp, ref DropList? ds, Dentry d, out Dentry? ret)
    {
        ret = null;
        // Collect as many path components as possible to walk.
        var names = new List<ByteString>(16);
        rp.GetComponents(name =>
        {
            if (name.Length == 1 && name[0] == '.')
            {
                return true;
            }
            if (name.Length == 2 && name[0] == '.' && name[1] == '.')
            {
                return false;
            }
            names.Add(name);
            return true;
        });
        var rawNames = new byte[names.Count][];
        for (int k = 0; k < names.Count; k++)
        {
            rawNames[k] = names[k].Span.ToArray();
        }
        // Walk as much of the path as possible in one RPC.
        Errno err = ControlFD.WalkMultiple(rawNames, out _, out LInode[] inodes);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (inodes.Length == 0)
        {
            // OpMu is locked, so a new child could not have appeared.
            lock (d.ChildrenMu)
            {
                d.CacheNegativeLookupLocked(names[0]);
            }
            return Errno.ENOENT;
        }

        // Add the walked inodes into the dentry tree.
        Dentry startParent = d;
        Dentry curParent = startParent;
        Errno dentryCreationErr = Errno.NOERRNO;
        for (int k = 0; k < inodes.Length; k++)
        {
            if (dentryCreationErr != Errno.NOERRNO)
            {
                Fs.Client!.CloseFD(inodes[k].ControlFD, false);
                continue;
            }

            if (curParent != startParent)
            {
                curParent.OpMu.RLock();
            }
            Dentry? child;
            curParent.ChildrenMu.Enter();
            try
            {
                // Did we race with another walk + cache operation?
                if (curParent.Children is not null && curParent.Children.TryGetValue(names[k], out child) && child is not null)
                {
                    // We raced. Clean up the new inode and use the cached child.
                    Fs.Client!.CloseFD(inodes[k].ControlFD, false);
                }
                else
                {
                    // Create and cache the new dentry.
                    err = Fs.NewLisafsDentry(ctx, ref inodes[k], out child);
                    if (err != Errno.NOERRNO)
                    {
                        dentryCreationErr = err;
                        continue;
                    }
                    curParent.CacheNewChildLocked(child!, names[k]);
                }
            }
            finally
            {
                curParent.ChildrenMu.Exit();
                if (curParent != startParent)
                {
                    curParent.OpMu.RUnlock();
                }
            }

            // The child has no references, so the caller should check it
            // for caching. curParent gained a reference; check it too, once,
            // since later parents are already in ds.
            if (k == 0)
            {
                DropList.Append(ref ds, curParent);
            }
            DropList.Append(ref ds, child!);
            curParent = child!;
            if (k == 0)
            {
                ret = child;
            }
        }
        return dentryCreationErr;
    }

    // Creates the dentry of a new child, unlinking the child on failure (Go
    // newChildDentry).
    private Errno NewChildDentry(IContext ctx, ref LInode childIno, ByteString childName, out Dentry? child)
    {
        Errno err = Fs.NewLisafsDentry(ctx, ref childIno, out child);
        if (err != Errno.NOERRNO)
        {
            Errno uerr = ControlFD.UnlinkAt(Sized(childName), 0);
            if (uerr != Errno.NOERRNO)
            {
                Log.Warningf($"failed to clean up created child {GoText.Quote(childName.Span)} after newDentry() failed: {uerr.Message()}");
            }
        }
        return err;
    }

    public override Errno Mknod(IContext ctx, ByteString name, Credentials creds, in MknodOptions opts, Dentry d, out Dentry? child)
    {
        child = null;
        if (opts.Endpoint is not IHostBoundEndpoint hbep)
        {
            Errno err = ControlFD.MknodAt(Sized(name), opts.Mode.Value, creds.FilesystemKUID.Value, creds.FilesystemKGID.Value, opts.DevMinor, opts.DevMajor, out LInode childInode);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            return NewChildDentry(ctx, ref childInode, name, out child);
        }

        // This mknod(2) comes from unix bind(2), as opts.Endpoint is set.
        uint sockType = (uint)((IEndpoint)opts.Endpoint).Type();
        Errno berr = ControlFD.BindAt(sockType, Sized(name), opts.Mode.Value, creds.FilesystemKUID.Value, creds.FilesystemKGID.Value, out LInode bindInode, out ClientBoundSocketFD? boundSocketFD);
        if (berr != Errno.NOERRNO)
        {
            return berr;
        }
        berr = hbep.SetBoundSocketFD(ctx, new LisafsBoundSocketFD(boundSocketFD!));
        if (berr != Errno.NOERRNO)
        {
            Errno uerr = ControlFD.UnlinkAt(Sized(name), 0);
            if (uerr != Errno.NOERRNO)
            {
                Log.Warningf($"failed to clean up socket which was created by BindAt RPC: {uerr.Message()}");
            }
            Fs.Client!.CloseFD(bindInode.ControlFD, false);
            return berr;
        }
        berr = NewChildDentry(ctx, ref bindInode, name, out child);
        if (berr != Errno.NOERRNO)
        {
            hbep.ResetBoundSocketFD(ctx);
            return berr;
        }
        // Set the endpoint on the new child and take the corresponding extra
        // dentry reference.
        child!.Inode.Endpoint = opts.Endpoint;
        child.IncRef();
        return Errno.NOERRNO;
    }

    public override Errno Link(IContext ctx, Dentry target, ByteString name, Dentry d, out Dentry? child)
    {
        child = null;
        var t = (LisafsInode)target.Inode;
        Errno err = ControlFD.LinkAt(t.ControlFD.ID, Sized(name), out LInode linkInode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return NewChildDentry(ctx, ref linkInode, name, out child);
    }

    public override Errno Mkdir(IContext ctx, ByteString name, FileMode mode, KUID uid, KGID gid, bool createDentry, Dentry d, out Dentry? child)
    {
        child = null;
        Errno err = ControlFD.MkdirAt(Sized(name), mode.Value, uid.Value, gid.Value, out LInode childDirInode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        if (!createDentry)
        {
            return Errno.NOERRNO;
        }
        return NewChildDentry(ctx, ref childDirInode, name, out child);
    }

    public override Errno Symlink(IContext ctx, ByteString name, ByteString target, Credentials creds, Dentry d, out Dentry? child)
    {
        child = null;
        Errno err = ControlFD.SymlinkAt(Sized(name), Sized(target), creds.FilesystemKUID.Value, creds.FilesystemKGID.Value, out LInode symlinkInode);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return NewChildDentry(ctx, ref symlinkInode, name, out child);
    }

    public override Errno OpenCreate(IContext ctx, ByteString name, uint accessFlags, FileMode mode, KUID uid, KGID gid, bool createDentry, Dentry d, out Dentry? child, out Handle h)
    {
        child = null;
        h = Handle.NoHandle;
        Errno err = ControlFD.OpenCreateAt(Sized(name), accessFlags, mode.Value, uid.Value, gid.Value, out LInode ino, out ulong openFD, out int hostFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var nh = new Handle(Fs.Client!.NewFD(openFD), hostFD);
        if (!createDentry)
        {
            h = nh;
            return Errno.NOERRNO;
        }
        err = Fs.NewLisafsDentry(ctx, ref ino, out child);
        if (err != Errno.NOERRNO)
        {
            nh.Close(ctx);
            return err;
        }
        h = nh;
        return Errno.NOERRNO;
    }

    // The number of bytes of dirents to read per Getdents RPC.
    private const int LisafsGetdentsCount = 64 * 1024;

    public override Errno GetDirentsLocked(IContext ctx, Dentry d, Action<ByteString, InoKey, byte> recordDirent)
    {
        // shouldSeek0 tells the server to seek to 0 before reading entries.
        bool shouldSeek0 = true;
        while (true)
        {
            int count = LisafsGetdentsCount;
            if (shouldSeek0)
            {
                // See lisafs.Getdents64Req.Count.
                count = -count;
                shouldSeek0 = false;
            }
            Errno err = ReadFDLisa.Getdents64(count, out Dirent64[] dirents);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            if (dirents.Length == 0)
            {
                return Errno.NOERRNO;
            }
            foreach (Dirent64 de in dirents)
            {
                byte[] raw = de.Name.Bytes ?? [];
                if ((raw.Length == 1 && raw[0] == '.') || (raw.Length == 2 && raw[0] == '.' && raw[1] == '.'))
                {
                    continue;
                }
                recordDirent(ByteString.FromOwned(raw), new InoKey(de.Ino, de.DevMinor, de.DevMajor), de.Type);
            }
        }
    }

    public override Errno Flush(IContext ctx)
    {
        HandleMu.RLock();
        try
        {
            return FlushFD(WriteFDLisa);
        }
        finally
        {
            HandleMu.RUnlock();
        }
    }

    /// <summary>Go flush: flushes fd if it is open.</summary>
    public static Errno FlushFD(ClientFD fd) => fd.Ok() ? fd.Flush() : Errno.NOERRNO;

    public override Errno AllocateImpl(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        HandleMu.RLock();
        try
        {
            return WriteFDLisa.Allocate(mode, offset, length);
        }
        finally
        {
            HandleMu.RUnlock();
        }
    }

    public override Errno ConnectImpl(IContext ctx, uint sockType, uint euid, uint egid, uint[] groups, Dentry d, out int sockFD) =>
        ControlFD.Connect(sockType, euid, egid, groups, out sockFD);

    public override Errno ReadlinkImpl(IContext ctx, out ByteString target)
    {
        Errno err = ControlFD.ReadLinkAt(out byte[] t);
        target = ByteString.FromOwned(t);
        return err;
    }

    public override Errno Unlink(IContext ctx, ByteString name, uint flags) => ControlFD.UnlinkAt(Sized(name), flags);

    public override Errno Rename(IContext ctx, ByteString oldName, Dentry newParent, ByteString newName, uint flags) =>
        ControlFD.RenameAt(Sized(oldName), ((LisafsInode)newParent.Inode).ControlFD.ID, Sized(newName), flags);

    public override Errno Statfs(IContext ctx, out Statfs statfs)
    {
        statfs = default;
        var s = default(StatFS);
        Errno err = ControlFD.StatFSTo(ref s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        statfs.BlockSize = s.BlockSize;
        statfs.FragmentSize = s.BlockSize;
        statfs.Blocks = s.Blocks;
        statfs.BlocksFree = s.BlocksFree;
        statfs.BlocksAvailable = s.BlocksAvailable;
        statfs.Files = s.Files;
        statfs.FilesFree = s.FilesFree;
        statfs.NameLength = s.NameLength;
        return Errno.NOERRNO;
    }

    public override Errno ListXattrImpl(IContext ctx, ulong size, Dentry d, out List<string>? names)
    {
        names = null;
        Errno err = ControlFD.ListXattr(size, out byte[][] raw);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        names = new List<string>(raw.Length);
        foreach (byte[] n in raw)
        {
            names.Add(Encoding.UTF8.GetString(n));
        }
        return Errno.NOERRNO;
    }

    public override Errno GetXattrImpl(IContext ctx, GetXattrOptions opts, Dentry d, out ByteString value)
    {
        Errno err = ControlFD.GetXattr(Sized(opts.Name), opts.Size, out byte[] v);
        value = err == Errno.NOERRNO ? ByteString.FromOwned(v) : default;
        return err;
    }

    public override Errno SetXattrImpl(IContext ctx, SetXattrOptions opts, Dentry d) =>
        ControlFD.SetXattr(Sized(opts.Name), new SizedString(opts.Value ?? []), opts.Flags);

    public override Errno RemoveXattrImpl(IContext ctx, string name, Dentry d) => ControlFD.RemoveXattr(Sized(name));

    /// <summary>
    /// Stats all dentries of state and updates or invalidates them (Go
    /// doRevalidationLisafs). Preconditions: Fs.RenameMu is locked;
    /// InteropModeShared is in effect.
    /// </summary>
    public override Errno DoRevalidation(IContext ctx, VirtualFilesystem vfsObj, RevalidateState state, ref DropList? ds)
    {
        // Populate state.Names.
        state.Names.Clear();
        if (state.RefreshStart)
        {
            state.Names.Add([]);
        }
        foreach (Dentry d in state.Dentries)
        {
            state.Names.Add(d.Name.Span.ToArray());
        }

        // Lock metadata on all dentries *before* getting their attributes.
        if (state.RefreshStart)
        {
            MetadataMu.Enter();
        }
        foreach (Dentry d in state.Dentries)
        {
            d.Inode.MetadataMu.Enter();
        }
        // The dentries whose MetadataMu has already been unlocked.
        int lastUnlockedDentry = -1;
        try
        {
            // Make the WalkStat RPC.
            Errno err = ControlFD.WalkStat([.. state.Names], out LStatx[] statsArr);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            ReadOnlySpan<LStatx> stats = statsArr;

            if (state.RefreshStart && stats.Length > 0)
            {
                // The first dentry is where the search starts; it cannot be
                // replaced, so just update its attributes.
                UpdateMetadataFromStatxLocked(stats[0]);
                stats = stats[1..];
            }

            for (int k = 0; k < state.Dentries.Count; k++)
            {
                Dentry d = state.Dentries[k];
                bool found = k < stats.Length;

                // Synthetic dentries always fail this comparison.
                if (!found ||
                    d.Inode.InoKey != InoKey.FromStatx(stats[k]) ||
                    ((stats[k].Mask & Linux.STATX_TYPE) != 0 && (uint)(stats[k].Mode & Linux.FileTypeMask) != d.Inode.FileType()))
                {
                    d.Inode.MetadataMu.Exit();
                    lastUnlockedDentry = k;
                    if (!found && d.Inode.IsSynthetic())
                    {
                        // A synthetic file that no remote file has replaced.
                        return Errno.NOERRNO;
                    }
                    // The file at this path has changed or no longer exists.
                    d.Invalidate(ctx, vfsObj, ref ds);
                    return Errno.NOERRNO;
                }

                // The file hasn't changed; just update cached metadata.
                ((LisafsInode)d.Inode).UpdateMetadataFromStatxLocked(stats[k]);
                d.Inode.MetadataMu.Exit();
                lastUnlockedDentry = k;
            }
            return Errno.NOERRNO;
        }
        finally
        {
            // Unlock the remaining dentries.
            for (lastUnlockedDentry++; lastUnlockedDentry < state.Dentries.Count; lastUnlockedDentry++)
            {
                state.Dentries[lastUnlockedDentry].Inode.MetadataMu.Exit();
            }
            if (state.RefreshStart)
            {
                MetadataMu.Exit();
            }
        }
    }
}

// Port of pkg/sentry/fsimpl/gofer/directfs_inode.go and the directfs arms of
// inode_impl.go: inodes backed by host FDs that the sentry uses directly.
//
// Host calls go through Gvx.Interop.Posix. Names arrive as byte strings and
// get a NUL-terminated copy in stack scratch space; a name with a NUL byte
// fails with EINVAL, as Go's unix.BytePtrFromString does. Save and restore
// (Go restoreFile and afterLoad) are not ported; see docs/port/divergences.md.

using System.Buffers;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Lisafs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using FileMode = Gvx.Abi.FileMode;
using HostFsutil = Gvx.Fsutil.Fsutil;
using HostStat = Gvx.Fsutil.Stat;
using HostTimespec = Gvx.Interop.Timespec;
using IDirentHandler = Gvx.Fsutil.IDirentHandler;
using LInode = Gvx.Lisafs.Inode;
using LisafsPkg = Gvx.Lisafs.Lisafs;
using LStatx = Gvx.Lisafs.Statx;
using LStatxTimestamp = Gvx.Lisafs.StatxTimestamp;
using Statx = Gvx.Abi.Statx;

namespace Gvx.Sentry.Fsimpl.Gofer;

public static partial class Gofer
{
    // The host FD of /proc/self/fd, needed by directfs; -1 until set. This is
    // analogous to runsc/gofer/fs/lisafs.go:procSelfFD.
    private static int s_procSelfFD = -1;

    internal static int ProcSelfFD => Volatile.Read(ref s_procSelfFD);

    /// <summary>
    /// Sets the host FD of /proc/self/fd (Go SetProcSelfFD). It must be
    /// called before any filesystem with directfs enabled is created.
    /// </summary>
    public static void SetProcSelfFD(int fd) => Volatile.Write(ref s_procSelfFD, fd);
}

internal sealed partial class Filesystem
{
    /// <summary>
    /// Creates the root dentry of a directfs mount (Go getDirectfsRootDentry).
    /// Takes ownership of rootHostFD and rootControlFD.
    /// </summary>
    internal Errno GetDirectfsRootDentry(IContext ctx, int rootHostFD, ClientFD rootControlFD, out Dentry? root)
    {
        Errno err = NewDirectfsDentry(rootHostFD, out root);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"newDirectfsDentry failed for mount point dentry: {err.Message()}");
            rootControlFD.Close(false);
            return err;
        }
        ((DirectfsInode)root!.Inode).ControlFDLisa = rootControlFD;
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Creates a dentry for the file controlFD refers to, sharing a cached
    /// inode if one exists (Go newDirectfsDentry). Takes ownership of
    /// controlFD. The dentry has no references and is not cached.
    /// </summary>
    internal Errno NewDirectfsDentry(int controlFD, out Dentry? d)
    {
        d = null;
        Errno err = DirectfsInode.StatxFD(controlFD, out LStatx stat);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"failed to stat FD {controlFD}: {err.Message()}");
            Posix.Close(controlFD);
            return err;
        }
        err = DirectfsInode.CheckSupportedFileType(stat.Mode);
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"checkSupportedFileType() failed for controlFD {controlFD} with mode {DirectfsInode.Octal(stat.Mode)}: {err.Message()}");
            Posix.Close(controlFD);
            return err;
        }
        uint fileType = stat.Mode & (uint)Linux.FileTypeMask;
        bool isDir = fileType == Linux.ModeDirectory;
        InoKey inoKey = InoKey.FromStatx(stat);
        err = DevMinorFromKey(inoKey, out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(controlFD);
            return err;
        }

        // Force new inode creation for directory inodes to avoid hard-linking
        // directories, and to handle host bind mounts that alias a directory.
        bool cacheHit = false;
        Inode inode = GetOrCreateInode(inoKey, fileType, isDir,
            () =>
            {
                cacheHit = true;
                Posix.Close(controlFD);
            },
            () => NewDirectfsInode(controlFD, inoKey, devMinor, stat, isDir));
        if (cacheHit && !inode.CachedMetadataAuthoritative())
        {
            var di = (DirectfsInode)inode;
            lock (di.MetadataMu)
            {
                di.UpdateMetadataFromStatxLocked(stat);
            }
        }

        var dentry = new Dentry(inode);
        // If this dentry adopted a cached inode with a bound-socket endpoint,
        // hold the extra reference that endpoint-bearing dentries keep. The
        // bind path takes this reference itself, over a fresh inode.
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

    private DirectfsInode NewDirectfsInode(int controlFD, InoKey inoKey, uint devMinor, in LStatx stat, bool isDir)
    {
        var inode = new DirectfsInode(this, controlFD)
        {
            InoKey = inoKey,
            Ino = InoFromKey(inoKey),
            DevMinor = devMinor,
            RdevMajor = stat.RdevMajor,
            RdevMinor = stat.RdevMinor,
        };
        inode.Mode = stat.Mode;
        inode.Uid = Opts.Dfltuid.Value;
        inode.Gid = Opts.Dfltgid.Value;
        inode.BlockSize = (uint)HostArch.PageSize;
        if ((stat.Mask & Linux.STATX_UID) != 0)
        {
            inode.Uid = stat.UID;
        }
        if ((stat.Mask & Linux.STATX_GID) != 0)
        {
            inode.Gid = stat.GID;
        }
        if ((stat.Mask & Linux.STATX_SIZE) != 0)
        {
            inode.Size = stat.Size;
        }
        if (stat.Blksize != 0)
        {
            inode.BlockSize = stat.Blksize;
        }
        inode.Atime = (stat.Mask & Linux.STATX_ATIME) != 0 ? DirectfsInode.DentryTimestamp(stat.Atime) : NowNanos();
        inode.Mtime = (stat.Mask & Linux.STATX_MTIME) != 0 ? DirectfsInode.DentryTimestamp(stat.Mtime) : NowNanos();
        // Approximate ctime with mtime if ctime isn't available.
        inode.Ctime = (stat.Mask & Linux.STATX_CTIME) != 0 ? DirectfsInode.DentryTimestamp(stat.Ctime) : inode.Mtime;
        if ((stat.Mask & Linux.STATX_BTIME) != 0)
        {
            inode.Btime = DirectfsInode.DentryTimestamp(stat.Btime);
            inode.BtimeValid = true;
        }
        if ((stat.Mask & Linux.STATX_NLINK) != 0)
        {
            inode.Nlink = stat.Nlink;
        }
        else
        {
            inode.Nlink = isDir ? 2u : 1u;
        }
        return inode;
    }
}

/// <summary>
/// A host inode (Go directfsInode). All operations go directly to the host
/// through ControlFD. The gofer is involved only for path-based syscalls on
/// sockets and for xattr syscalls on sockets and symlinks, which reject their
/// O_PATH control FDs.
/// </summary>
internal sealed partial class DirectfsInode(Filesystem fs, int controlFD) : Inode(fs)
{
    // Go hostOpenFlags.
    private static readonly int s_hostOpenFlags = Linux.O_NOFOLLOW | Linux.O_CLOEXEC | Linux.O_NOCTTY;

    // The size of the pooled xattr buffer: max(XATTR_SIZE_MAX, XATTR_LIST_MAX).
    private const int XattrBufSize = 65536;

    // ControlFD is the host FD to this file. It is immutable until
    // destruction, which is synchronized with HandleMu.
    public int ControlFD = controlFD;

    // ControlFDLisa is a lisafs control FD on this dentry, used for
    // path-based syscalls on sockets and for xattr syscalls on sockets and
    // symlinks. For the root dentry it is always set and immutable;
    // otherwise it is protected by HandleMu and immutable once set.
    public ClientFD ControlFDLisa;

    /// <summary>Go dentryTimestampFromUnix.</summary>
    public static long DentryTimestamp(LStatxTimestamp t) => t.Sec * 1_000_000_000L + t.Nsec;

    /// <summary>Go %#o.</summary>
    internal static string Octal(uint v) => "0" + Convert.ToString(v, 8);

    /// <summary>Go checkSupportedFileType.</summary>
    internal static Errno CheckSupportedFileType(uint mode) => (mode & Linux.S_IFMT) switch
    {
        Linux.S_IFREG or Linux.S_IFDIR or Linux.S_IFLNK or Linux.S_IFCHR or Linux.S_IFSOCK or Linux.S_IFIFO => Errno.NOERRNO,
        _ => Errno.EPERM,
    };

    /// <summary>Copies s with a terminating NUL into scratch (or a new array). Fails on an embedded NUL.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static bool CStr(ReadOnlySpan<byte> s, Span<byte> scratch, out ReadOnlySpan<byte> c)
    {
        if (s.Contains((byte)0))
        {
            c = default;
            return false;
        }
        Span<byte> b = s.Length < scratch.Length ? scratch : new byte[s.Length + 1];
        s.CopyTo(b);
        b[s.Length] = 0;
        c = b[..(s.Length + 1)];
        return true;
    }

    // A NUL-terminated copy of a string name, or false on an embedded NUL.
    private static bool CStr(string s, out byte[] c)
    {
        c = Encoding.UTF8.GetBytes(s + "\0");
        return Array.IndexOf(c, (byte)0) == c.Length - 1;
    }

    /// <summary>The decimal text of fd with a terminating NUL (Go strconv.Itoa for magic links).</summary>
    private static ReadOnlySpan<byte> FDName(int fd, Span<byte> scratch)
    {
        fd.TryFormat(scratch, out int n, provider: System.Globalization.CultureInfo.InvariantCulture);
        scratch[n] = 0;
        return scratch[..(n + 1)];
    }

    /// <summary>statx(2) of fd itself (Go unix.Statx with AT_EMPTY_PATH).</summary>
    internal static Errno StatxFD(int fd, out LStatx stat) => StatxAt(fd, "\0"u8, Linux.AT_EMPTY_PATH, out stat);

    // statx(2) with STATX_BASIC_STATS | STATX_BTIME. cname is NUL-terminated.
    // struct statx matches lisafs.Statx in its first 144 bytes.
    private static Errno StatxAt(int dirFD, ReadOnlySpan<byte> cname, int flags, out LStatx stat)
    {
        Span<byte> raw = stackalloc byte[256];
        int r = Posix.Statx(dirFD, cname, flags, Linux.STATX_BASIC_STATS | Linux.STATX_BTIME, raw);
        if (r < 0)
        {
            stat = default;
            return HostErrno.FromResult(r);
        }
        stat = MemoryMarshal.Read<LStatx>(raw);
        return Errno.NOERRNO;
    }

    // Errors of the pkg/fsutil helpers, which pass through syserr.FromHost.
    private static Errno FsutilErr(int r) => Gvx.Syserr.FromHost((int)HostErrno.FromResult(r)).ToError();

    // Go reopenFD: a new host FD for the file hostFD refers to.
    private static Errno ReopenFD(int hostFD, int flags, out int fd)
    {
        // The magic link must be followed.
        flags = (flags | s_hostOpenFlags) & ~Linux.O_NOFOLLOW;
        Span<byte> name = stackalloc byte[16];
        int r = Posix.Openat(Gofer.ProcSelfFD, FDName(hostFD, name), flags, 0);
        fd = r;
        return HostErrno.FromResult(r);
    }

    // Go tryOpen over unix.Openat(dirFD, cname, flags|extraFlags, 0): tries
    // O_RDONLY|O_NONBLOCK (files, directories, FIFOs), then O_PATH (symlinks,
    // sockets).
    private static Errno TryOpen(int dirFD, ReadOnlySpan<byte> cname, int extraFlags, out int hostFD)
    {
        Errno err = Errno.NOERRNO;
        for (int k = 0; k < 2; k++)
        {
            int flag = k == 0 ? Linux.O_RDONLY | Linux.O_NONBLOCK : Linux.O_PATH;
            int r = Posix.Openat(dirFD, cname, flag | s_hostOpenFlags | extraFlags, 0);
            if (r >= 0)
            {
                hostFD = r;
                return Errno.NOERRNO;
            }
            err = HostErrno.FromResult(r);
            if (err == Errno.ENOENT)
            {
                // File doesn't exist, no point in retrying.
                break;
            }
        }
        hostFD = -1;
        return err;
    }

    /// <summary>Go fchown: changes the owners of fd unless both are unset.</summary>
    private static Errno Fchown(int fd, KUID uid, KGID gid)
    {
        // "If the owner or group is specified as -1, then that ID is not
        // changed" - chown(2). Only bother making the syscall if the owner is
        // changing.
        if (!uid.Ok() && !gid.Ok())
        {
            return Errno.NOERRNO;
        }
        int u = uid.Ok() ? (int)uid.Value : -1;
        int g = gid.Ok() ? (int)gid.Value : -1;
        return HostErrno.FromResult(Posix.Fchownat(fd, "\0"u8, u, g, Linux.AT_EMPTY_PATH | Linux.AT_SYMLINK_NOFOLLOW));
    }

    public override bool IsSynthetic() => false;

    public override bool IsReadHandleOk() => ReadFD >= 0;

    public override bool IsWriteHandleOk() => WriteFD >= 0;

    public override Handle ReadHandle() => new(default, ReadFD);

    public override Handle WriteHandle() => new(default, WriteFD);

    public override Errno OpenHandle(IContext ctx, uint flags, out Handle h)
    {
        Errno err = ReopenFD(ControlFD, (int)flags, out int openFD);
        h = err == Errno.NOERRNO ? new Handle(default, openFD) : Handle.NoHandle;
        return err;
    }

    public override void UpdateHandles(IContext ctx, Handle h, bool readable, bool writable)
    {
        // No update needed.
    }

    public override void CloseHostFDs()
    {
        base.CloseHostFDs();
        if (ControlFD >= 0)
        {
            Posix.Close(ControlFD);
            ControlFD = -1;
        }
    }

    /// <summary>
    /// Opens a lisafs control FD on d by walking from the root (Go
    /// ensureLisafsControlFD). Preconditions: Fs.RenameMu is locked.
    /// </summary>
    private Errno EnsureLisafsControlFD(IContext ctx, Dentry d)
    {
        HandleMu.Lock();
        try
        {
            if (ControlFDLisa.Ok())
            {
                return Errno.NOERRNO;
            }

            var names = new List<byte[]>();
            Dentry root = d;
            for (Dentry? p = root.Parent; p is not null; p = root.Parent)
            {
                names.Add(root.Name.Span.ToArray());
                root = p;
            }
            if (!((DirectfsInode)root.Inode).ControlFDLisa.Ok())
            {
                throw new InvalidOperationException("controlFDLisa is not set for mount point dentry");
            }
            if (names.Count == 0)
            {
                return Errno.NOERRNO; // d == root
            }
            names.Reverse();
            int last = names.Count - 1;
            Errno err = ((DirectfsInode)root.Inode).ControlFDLisa.WalkMultiple([.. names], out byte status, out LInode[] inodes);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            try
            {
                switch (status)
                {
                    case LisafsPkg.WalkComponentDoesNotExist:
                        return Errno.ENOENT;
                    case LisafsPkg.WalkComponentSymlink:
                        Log.Warningf($"intermediate path component was a symlink? names = {NamesString(names)}, inodes = {inodes.Length}");
                        return Errno.ELOOP;
                    case LisafsPkg.WalkSuccess:
                        // Verify that the walk found the same file.
                        ref LStatx stat = ref inodes[last].Stat;
                        if (InoKey.FromStatx(stat) != InoKey || (stat.Mode & Linux.S_IFMT) != FileType())
                        {
                            Fs.Client!.CloseFD(inodes[last].ControlFD, true);
                            return Errno.ESTALE;
                        }
                        ControlFDLisa = Fs.Client!.NewFD(inodes[last].ControlFD);
                        return Errno.NOERRNO;
                }
                throw new InvalidOperationException("unreachable");
            }
            finally
            {
                // Close everything except for inodes[last] if it exists.
                for (int k = 0; k < inodes.Length && k < last; k++)
                {
                    bool flush = k == last - 1 || k == inodes.Length - 1;
                    Fs.Client!.CloseFD(inodes[k].ControlFD, flush);
                }
            }
        }
        finally
        {
            HandleMu.Unlock();
        }
    }

    // Go %v of a []string.
    private static string NamesString(List<byte[]> names)
    {
        var sb = new StringBuilder("[");
        for (int k = 0; k < names.Count; k++)
        {
            if (k > 0)
            {
                sb.Append(' ');
            }
            sb.Append(Encoding.UTF8.GetString(names[k]));
        }
        return sb.Append(']').ToString();
    }

    public override Errno UpdateMetadataLocked(IContext ctx, Handle h)
    {
        bool handleMuRLocked = false;
        if (h.Fd < 0)
        {
            // Use open FDs in preference to the control FD, which may be
            // opened with O_PATH. Prefer a writable FD over a readable one,
            // since some filesystems update a writable FD's metadata first.
            HandleMu.RLock();
            if (WriteFD >= 0)
            {
                h.Fd = WriteFD;
                handleMuRLocked = true;
            }
            else if (ReadFD >= 0)
            {
                h.Fd = ReadFD;
                handleMuRLocked = true;
            }
            else
            {
                h.Fd = ControlFD;
                HandleMu.RUnlock();
            }
        }

        Errno err = StatxFD(h.Fd, out LStatx stat);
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

    /// <summary>Updates cached metadata from the host (Go updateMetadataFromStatxLocked). MetadataMu is locked.</summary>
    public void UpdateMetadataFromStatxLocked(in LStatx stat)
    {
        uint got = (uint)(stat.Mode & Linux.S_IFMT);
        uint want = FileType();
        if (got != want)
        {
            ThrowTypeChanged(want, got);
        }
        if ((stat.Mask & Linux.STATX_MODE) != 0)
        {
            Mode = stat.Mode;
        }
        if ((stat.Mask & Linux.STATX_UID) != 0)
        {
            Uid = stat.UID;
        }
        if ((stat.Mask & Linux.STATX_GID) != 0)
        {
            Gid = stat.GID;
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

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void ThrowTypeChanged(uint want, uint got) =>
        throw new InvalidOperationException($"directfsInode file type changed from {Octal(want)} to {Octal(got)}");

    public override Errno Chmod(IContext ctx, ushort mode)
    {
        if (IsSymlink())
        {
            // Linux does not support changing the mode of symlinks. See
            // fs/attr.c:notify_change().
            return Errno.EOPNOTSUPP;
        }
        if (!IsSocket())
        {
            return HostErrno.FromResult(Posix.Fchmod(ControlFD, mode));
        }
        // Sockets use O_PATH control FDs, and fchmod(2) fails with EBADF for
        // them. fchmodat(2) the control FD's magic link instead.
        Span<byte> name = stackalloc byte[16];
        return HostErrno.FromResult(Posix.Fchmodat(Gofer.ProcSelfFD, FDName(ControlFD, name), mode));
    }

    // Go utimensat. Preconditions: HandleMu is locked if this is a regular file.
    private Errno Utimensat(in Statx stat)
    {
        if ((stat.Mask & (Linux.STATX_ATIME | Linux.STATX_MTIME)) == 0)
        {
            return Errno.NOERRNO;
        }

        Span<HostTimespec> utimes = stackalloc HostTimespec[2];
        utimes[0] = new HostTimespec { Sec = 0, Nsec = Linux.UTIME_OMIT };
        utimes[1] = new HostTimespec { Sec = 0, Nsec = Linux.UTIME_OMIT };
        if ((stat.Mask & Linux.STATX_ATIME) != 0)
        {
            utimes[0].Sec = stat.Atime.Sec;
            utimes[0].Nsec = stat.Atime.Nsec;
        }
        if ((stat.Mask & Linux.STATX_MTIME) != 0)
        {
            utimes[1].Sec = stat.Mtime.Sec;
            utimes[1].Nsec = stat.Mtime.Nsec;
        }

        if (!IsSymlink())
        {
            int hostFD = ControlFD;
            if (IsRegularFile())
            {
                // utimensat(2) requires a writable FD for regular files. See
                // its BUGS section. PrepareSetStat acquired a writable FD.
                hostFD = WriteFD;
            }
            // Non-symlinks can operate directly on the FD with a NULL name.
            int r = Posix.Utimensat(hostFD, default, utimes, 0);
            return r < 0 ? FsutilErr(r) : Errno.NOERRNO;
        }

        // Symlinks use O_PATH control FDs, but utimensat(2) rejects O_PATH
        // FDs given without a pathname. Use the control FD's magic link to
        // resolve to the symlink itself.
        Span<byte> name = stackalloc byte[16];
        int r2 = Posix.Utimensat(Gofer.ProcSelfFD, FDName(ControlFD, name), utimes, 0);
        return r2 < 0 ? FsutilErr(r2) : Errno.NOERRNO;
    }

    public override Errno PrepareSetStat(IContext ctx, ref Statx stat, Dentry d)
    {
        if ((stat.Mask & Linux.STATX_SIZE) != 0 ||
            ((stat.Mask & (Linux.STATX_ATIME | Linux.STATX_MTIME)) != 0 && IsRegularFile()))
        {
            // Ensure a writable FD is available; see SetStatLocked.
            return d.EnsureSharedHandle(ctx, false, true, false);
        }
        return Errno.NOERRNO;
    }

    /// <summary>Go directfsInode.setStatLocked. Preconditions: HandleMu is locked.</summary>
    public override Errno SetStatLocked(IContext ctx, ref Statx stat, out uint failureMask, out Errno failureErr)
    {
        failureMask = 0;
        failureErr = Errno.NOERRNO;
        if ((stat.Mask & Linux.STATX_MODE) != 0)
        {
            Errno err = Chmod(ctx, (ushort)(stat.Mode & ~Linux.S_IFMT));
            if (err != Errno.NOERRNO)
            {
                failureMask |= Linux.STATX_MODE;
                failureErr = err;
            }
        }

        if ((stat.Mask & Linux.STATX_SIZE) != 0)
        {
            // ftruncate(2) requires a writable FD.
            Errno err = HostErrno.FromResult(Posix.Ftruncate(WriteFD, (long)stat.Size));
            if (err != Errno.NOERRNO)
            {
                failureMask |= Linux.STATX_SIZE;
                failureErr = err;
            }
        }

        Errno uerr = Utimensat(stat);
        if (uerr != Errno.NOERRNO)
        {
            failureMask |= stat.Mask & (Linux.STATX_ATIME | Linux.STATX_MTIME);
            failureErr = uerr;
        }

        if ((stat.Mask & (Linux.STATX_UID | Linux.STATX_GID)) != 0)
        {
            var uid = new KUID(Auth.NoID);
            if ((stat.Mask & Linux.STATX_UID) != 0)
            {
                uid = new KUID(stat.UID);
            }
            var gid = new KGID(Auth.NoID);
            if ((stat.Mask & Linux.STATX_GID) != 0)
            {
                gid = new KGID(stat.GID);
            }
            Errno err = Fchown(ControlFD, uid, gid);
            if (err != Errno.NOERRNO)
            {
                failureMask |= stat.Mask & (Linux.STATX_UID | Linux.STATX_GID);
                failureErr = err;
            }
        }
        return Errno.NOERRNO;
    }

    /// <summary>Go directfsInode.destroy. Preconditions: HandleMu is locked.</summary>
    public override void DestroyImpl(IContext ctx, Dentry d)
    {
        if (ControlFD >= 0)
        {
            Posix.Close(ControlFD);
            ControlFD = -1;
        }
        if (ControlFDLisa.Ok())
        {
            ControlFDLisa.Close(true);
        }
    }

    /// <summary>Go getHostChild.</summary>
    public override Errno GetRemoteChild(IContext ctx, ByteString name, out Dentry? child)
    {
        child = null;
        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        Errno err = TryOpen(ControlFD, cname, 0, out int childFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return Fs.NewDirectfsDentry(childFD, out child);
    }

    public override Errno GetRemoteChildAndWalkPathLocked(IContext ctx, ResolvingPathGofer rp, ref DropList? ds, Dentry d, out Dentry? child) =>
        // Check for races because OpMu is read locked, which allows concurrent
        // walks to occur.
        Fs.GetRemoteChildLocked(ctx, d, new ByteString(rp.Rp.Component), true, ref ds, out child);

    // Reports whether xattr calls must go through lisafs: sockets and
    // symlinks use O_PATH control FDs, which the f*xattr calls reject with
    // EBADF.
    private bool XattrNeedsLisafs() => FileType() is Linux.S_IFSOCK or Linux.S_IFLNK;

    public override Errno GetXattrImpl(IContext ctx, GetXattrOptions opts, Dentry d, out ByteString value)
    {
        value = default;
        if (XattrNeedsLisafs())
        {
            Errno lerr = EnsureLisafsControlFD(ctx, d);
            if (lerr != Errno.NOERRNO)
            {
                return lerr;
            }
            lerr = ControlFDLisa.GetXattr(new SizedString(opts.Name), opts.Size, out byte[] v);
            value = lerr == Errno.NOERRNO ? ByteString.FromOwned(v) : default;
            return lerr;
        }

        // getxattr(2) with size 0 returns the attribute size, so fetch the
        // whole attribute for the sentry to report it.
        ulong size = opts.Size;
        if (size > Linux.XATTR_SIZE_MAX || size == 0)
        {
            size = Linux.XATTR_SIZE_MAX;
        }
        if (!CStr(opts.Name, out byte[] cname))
        {
            return Errno.EINVAL;
        }
        byte[] buf = ArrayPool<byte>.Shared.Rent(XattrBufSize);
        try
        {
            long n = Posix.Fgetxattr(ControlFD, cname, buf.AsSpan(0, (int)size));
            if (n < 0)
            {
                return HostErrno.FromResult(n);
            }
            value = new ByteString(buf.AsSpan(0, (int)n));
            return Errno.NOERRNO;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    public override Errno SetXattrImpl(IContext ctx, SetXattrOptions opts, Dentry d)
    {
        if (XattrNeedsLisafs())
        {
            Errno lerr = EnsureLisafsControlFD(ctx, d);
            if (lerr != Errno.NOERRNO)
            {
                return lerr;
            }
            return ControlFDLisa.SetXattr(new SizedString(opts.Name), new SizedString(opts.Value ?? []), opts.Flags);
        }
        if (!CStr(opts.Name, out byte[] cname))
        {
            return Errno.EINVAL;
        }
        return HostErrno.FromResult(Posix.Fsetxattr(ControlFD, cname, opts.Value ?? [], (int)opts.Flags));
    }

    public override Errno ListXattrImpl(IContext ctx, ulong size, Dentry d, out List<string>? names)
    {
        names = null;
        if (XattrNeedsLisafs())
        {
            Errno lerr = EnsureLisafsControlFD(ctx, d);
            if (lerr != Errno.NOERRNO)
            {
                return lerr;
            }
            lerr = ControlFDLisa.ListXattr(size, out byte[][] raw);
            if (lerr != Errno.NOERRNO)
            {
                return lerr;
            }
            names = new List<string>(raw.Length);
            foreach (byte[] n in raw)
            {
                names.Add(Encoding.UTF8.GetString(n));
            }
            return Errno.NOERRNO;
        }

        // listxattr(2) with size 0 returns the list size, so fetch the whole
        // list for the sentry to report it.
        if (size > Linux.XATTR_LIST_MAX || size == 0)
        {
            size = Linux.XATTR_LIST_MAX;
        }
        byte[] buf = ArrayPool<byte>.Shared.Rent(XattrBufSize);
        try
        {
            long sz = Posix.Flistxattr(ControlFD, buf.AsSpan(0, (int)size));
            if (sz < 0)
            {
                return HostErrno.FromResult(sz);
            }
            ReadOnlySpan<byte> data = buf.AsSpan(0, (int)sz);
            var list = new List<string>();
            while (data.Length > 0)
            {
                int idx = data.IndexOf((byte)0);
                if (idx < 0)
                {
                    break;
                }
                list.Add(Encoding.UTF8.GetString(data[..idx]));
                data = data[(idx + 1)..];
            }
            names = list;
            return Errno.NOERRNO;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    public override Errno RemoveXattrImpl(IContext ctx, string name, Dentry d)
    {
        if (XattrNeedsLisafs())
        {
            Errno lerr = EnsureLisafsControlFD(ctx, d);
            if (lerr != Errno.NOERRNO)
            {
                return lerr;
            }
            return ControlFDLisa.RemoveXattr(new SizedString(name));
        }
        if (!CStr(name, out byte[] cname))
        {
            return Errno.EINVAL;
        }
        return HostErrno.FromResult(Posix.Fremovexattr(ControlFD, cname));
    }

    // Removes a newly created child after a failure, best effort.
    private void DeleteChild(ReadOnlySpan<byte> cname, ByteString name, int unlinkFlags, Dentry d)
    {
        Errno err = HostErrno.FromResult(Posix.Unlinkat(ControlFD, cname, unlinkFlags));
        if (err != Errno.NOERRNO)
        {
            Log.Warningf($"error unlinking newly created child {GoText.Quote(GoPath.Join(Fstree.DebugPathname(Fs, d), Encoding.UTF8.GetString(name.Span)))} after failure: {err.Message()}");
        }
    }

    /// <summary>
    /// Opens the newly created child, sets its owners, and returns a
    /// disconnected dentry for it (Go getCreatedChild).
    /// </summary>
    private Errno GetCreatedChild(ByteString name, KUID uid, KGID gid, bool isDir, bool createDentry, Dentry d, out Dentry? child)
    {
        child = null;
        int unlinkFlags = 0;
        int extraOpenFlags = 0;
        if (isDir)
        {
            extraOpenFlags |= Linux.O_DIRECTORY;
            unlinkFlags |= Linux.AT_REMOVEDIR;
        }
        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }

        Errno err = TryOpen(ControlFD, cname, extraOpenFlags, out int childFD);
        if (err != Errno.NOERRNO)
        {
            DeleteChild(cname, name, unlinkFlags, d);
            return err;
        }

        err = Fchown(childFD, uid, gid);
        if (err != Errno.NOERRNO)
        {
            DeleteChild(cname, name, unlinkFlags, d);
            Posix.Close(childFD);
            return err;
        }

        if (!createDentry)
        {
            Posix.Close(childFD);
            return Errno.NOERRNO;
        }
        err = Fs.NewDirectfsDentry(childFD, out child);
        if (err != Errno.NOERRNO)
        {
            // NewDirectfsDentry took ownership of childFD.
            DeleteChild(cname, name, unlinkFlags, d);
            return err;
        }
        return Errno.NOERRNO;
    }

    public override Errno Mknod(IContext ctx, ByteString name, Credentials creds, in MknodOptions opts, Dentry d, out Dentry? child)
    {
        child = null;
        if (opts.Endpoint is IHostBoundEndpoint)
        {
            return BindAt(ctx, name, creds, opts, d, out child);
        }

        // Only allow creating regular files or overlayfs whiteouts. Linux's
        // vfs_mknod() exempts whiteouts from the CAP_MKNOD check, so the
        // gofer process needs no CAP_MKNOD. Return EPERM otherwise, as
        // mknod(2) does when the filesystem does not support the node type.
        uint ft = opts.Mode.FileType().Value;
        bool ok = ft == Linux.S_IFREG || (ft == Linux.S_IFCHR && opts.DevMajor == 0 && opts.DevMinor == 0);
        if (!ok)
        {
            return Errno.EPERM;
        }

        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        Errno err = HostErrno.FromResult(Posix.Mknodat(ControlFD, cname, opts.Mode.Value, 0));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return GetCreatedChild(name, creds.FilesystemKUID, creds.FilesystemKGID, false, true, d, out child);
    }

    // Go bindAt. Preconditions: opts.Endpoint is an IHostBoundEndpoint.
    private Errno BindAt(IContext ctx, ByteString name, Credentials creds, in MknodOptions opts, Dentry d, out Dentry? child)
    {
        child = null;
        // There are no filesystems mounted in the sandbox process's mount
        // namespace, so absolute path traversals are impossible. Fall back to
        // lisafs.
        Errno err = EnsureLisafsControlFD(ctx, d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        uint sockType = (uint)((IEndpoint)opts.Endpoint!).Type();
        err = ControlFDLisa.BindAt(sockType, new SizedString(name.Span.ToArray()), opts.Mode.Value, creds.FilesystemKUID.Value, creds.FilesystemKGID.Value, out LInode childInode, out ClientBoundSocketFD? boundSocketFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        Fs.Client!.CloseFD(childInode.ControlFD, true);
        // Update opts.Endpoint so that it is bound.
        var hbep = (IHostBoundEndpoint)opts.Endpoint!;
        err = hbep.SetBoundSocketFD(ctx, new LisafsBoundSocketFD(boundSocketFD!));
        if (err != Errno.NOERRNO)
        {
            Span<byte> scratch = stackalloc byte[256];
            if (CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
            {
                Errno uerr = HostErrno.FromResult(Posix.Unlinkat(ControlFD, cname, 0));
                if (uerr != Errno.NOERRNO)
                {
                    Log.Warningf($"error unlinking newly created socket {GoText.Quote(GoPath.Join(Fstree.DebugPathname(Fs, d), Encoding.UTF8.GetString(name.Span)))} after failure: {uerr.Message()}");
                }
            }
            return err;
        }
        // The socket already has the right owners, so use uid = gid = -1.
        err = GetCreatedChild(name, new KUID(Auth.NoID), new KGID(Auth.NoID), false, true, d, out child);
        if (err != Errno.NOERRNO)
        {
            hbep.ResetBoundSocketFD(ctx);
            return err;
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
        // linkat(targetFD, "", newdirfd, name, AT_EMPTY_PATH) needs
        // CAP_DAC_READ_SEARCH in the root user namespace, which the sandbox
        // lacks. Link the target's magic link instead, which resolves to the
        // target itself even when it is a symlink.
        int targetFD = ((DirectfsInode)target.Inode).ControlFD;
        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        Span<byte> fdName = stackalloc byte[16];
        Errno err = HostErrno.FromResult(Posix.Linkat(Gofer.ProcSelfFD, FDName(targetFD, fdName), ControlFD, cname, Linux.AT_SYMLINK_FOLLOW));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        // A hard link needs no owner change; the file already has the right
        // owner.
        return GetCreatedChild(name, new KUID(Auth.NoID), new KGID(Auth.NoID), false, true, d, out child);
    }

    public override Errno Mkdir(IContext ctx, ByteString name, FileMode mode, KUID uid, KGID gid, bool createDentry, Dentry d, out Dentry? child)
    {
        child = null;
        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        Errno err = HostErrno.FromResult(Posix.Mkdirat(ControlFD, cname, mode.Value));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return GetCreatedChild(name, uid, gid, true, createDentry, d, out child);
    }

    public override Errno Symlink(IContext ctx, ByteString name, ByteString target, Credentials creds, Dentry d, out Dentry? child)
    {
        child = null;
        Span<byte> scratch = stackalloc byte[256];
        Span<byte> tscratch = stackalloc byte[256];
        if (!CStr(target.Span, tscratch, out ReadOnlySpan<byte> ctarget) || !CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        Errno err = HostErrno.FromResult(Posix.Symlinkat(ctarget, ControlFD, cname));
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return GetCreatedChild(name, creds.FilesystemKUID, creds.FilesystemKGID, false, true, d, out child);
    }

    public override Errno OpenCreate(IContext ctx, ByteString name, uint accessFlags, FileMode mode, KUID uid, KGID gid, bool createDentry, Dentry d, out Dentry? child, out Handle h)
    {
        child = null;
        h = Handle.NoHandle;
        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        int createFlags = Linux.O_CREAT | Linux.O_EXCL | (int)accessFlags | s_hostOpenFlags;
        int childHandleFD = Posix.Openat(ControlFD, cname, createFlags, (uint)(mode.Value & ~Linux.FileTypeMask));
        if (childHandleFD < 0)
        {
            return HostErrno.FromResult(childHandleFD);
        }

        Errno err = GetCreatedChild(name, uid, gid, false, createDentry, d, out child);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(childHandleFD);
            return err;
        }
        h = new Handle(default, childHandleFD);
        return Errno.NOERRNO;
    }

    // Passes host dirents to the recorder (the closure of Go getDirentsLocked).
    private struct DirentRecorder : IDirentHandler
    {
        public DirectfsInode I;
        public Dentry D;
        public Action<ByteString, InoKey, byte> Record;

        public readonly void Handle(ulong ino, long off, byte ftype, ReadOnlySpan<byte> name, ushort reclen)
        {
            if (!I.Fs.Opts.VirtualInodeNumbers)
            {
                Record(new ByteString(name), new InoKey(ino, 0, 0), ftype);
                return;
            }
            // Virtual inode numbers also need the device ID, which costs a
            // syscall per dirent.
            Errno err = StatAt(I.ControlFD, name, out HostStat stat);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"Getdent64: skipping file {GoText.Quote(GoPath.Join(Fstree.DebugPathname(I.Fs, D), Encoding.UTF8.GetString(name)))} with failed stat, err: {err.Message()}");
                return;
            }
            Record(new ByteString(name), new InoKey(stat.Ino, Minor(stat.Dev), Major(stat.Dev)), ftype);
        }
    }

    // Go unix.Major and unix.Minor.
    private static uint Major(ulong dev) => (uint)(((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000));

    private static uint Minor(ulong dev) => (uint)((dev & 0xff) | ((dev >> 12) & 0xffffff00));

    // Go fsutil.StatAt: fstatat(2) with AT_SYMLINK_NOFOLLOW.
    private static Errno StatAt(int dirFD, ReadOnlySpan<byte> name, out HostStat stat)
    {
        stat = default;
        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        Span<byte> raw = stackalloc byte[256];
        int r = Posix.Fstatat(dirFD, cname, raw, Linux.AT_SYMLINK_NOFOLLOW);
        if (r < 0)
        {
            return FsutilErr(r);
        }
        stat = HostFsutil.DecodeStat(raw);
        return Errno.NOERRNO;
    }

    public override Errno GetDirentsLocked(IContext ctx, Dentry d, Action<ByteString, InoKey, byte> recordDirent)
    {
        int readFD = ReadFD;
        long r = Posix.Lseek(readFD, 0, 0);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        var rec = new DirentRecorder { I = this, D = d, Record = recordDirent };
        return HostFsutil.ForEachDirent(readFD, ref rec);
    }

    public override Errno Flush(IContext ctx)
    {
        HandleMu.RLock();
        HandleMu.RUnlock();
        // Nothing to do here.
        return Errno.NOERRNO;
    }

    public override Errno AllocateImpl(IContext ctx, ulong mode, ulong offset, ulong length)
    {
        HandleMu.RLock();
        try
        {
            return HostErrno.FromResult(Posix.Fallocate(WriteFD, (int)(uint)mode, (long)offset, (long)length));
        }
        finally
        {
            HandleMu.RUnlock();
        }
    }

    /// <summary>Go directfsInode.connect. Preconditions: Fs.RenameMu is locked.</summary>
    public override Errno ConnectImpl(IContext ctx, uint sockType, uint euid, uint egid, uint[] groups, Dentry d, out int sockFD)
    {
        sockFD = -1;
        // There are no filesystems mounted in the sandbox process's mount
        // namespace, so absolute path traversals are impossible. Fall back to
        // lisafs.
        Errno err = EnsureLisafsControlFD(ctx, d);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        return ControlFDLisa.Connect(sockType, euid, egid, groups, out sockFD);
    }

    public override Errno ReadlinkImpl(IContext ctx, out ByteString target)
    {
        target = default;
        // This is similar to what os.Readlink does.
        for (int linkLen = 128; linkLen < ushort.MaxValue; linkLen *= 2)
        {
            byte[] b = new byte[linkLen];
            long n = Posix.Readlinkat(ControlFD, "\0"u8, b);
            if (n < 0)
            {
                return HostErrno.FromResult(n);
            }
            if (n < linkLen)
            {
                target = new ByteString(b.AsSpan(0, (int)n));
                return Errno.NOERRNO;
            }
        }
        return Errno.ENOMEM;
    }

    public override Errno Unlink(IContext ctx, ByteString name, uint flags)
    {
        Span<byte> scratch = stackalloc byte[256];
        if (!CStr(name.Span, scratch, out ReadOnlySpan<byte> cname))
        {
            return Errno.EINVAL;
        }
        return HostErrno.FromResult(Posix.Unlinkat(ControlFD, cname, (int)flags));
    }

    /// <summary>Go fsutil.RenameAt2 over the control FDs.</summary>
    public override Errno Rename(IContext ctx, ByteString oldName, Dentry newParent, ByteString newName, uint flags)
    {
        scoped Span<byte> o = stackalloc byte[256];
        scoped Span<byte> n = stackalloc byte[256];
        // Empty names pass NULL.
        scoped ReadOnlySpan<byte> co = default;
        scoped ReadOnlySpan<byte> cn = default;
        if ((oldName.Length != 0 && !CStr(oldName.Span, o, out co)) || (newName.Length != 0 && !CStr(newName.Span, n, out cn)))
        {
            return Errno.EINVAL;
        }
        int r = Posix.Renameat2(ControlFD, co, ((DirectfsInode)newParent.Inode).ControlFD, cn, flags);
        return r < 0 ? FsutilErr(r) : Errno.NOERRNO;
    }

    public override Errno Statfs(IContext ctx, out Statfs statfs)
    {
        statfs = default;
        Span<byte> s = stackalloc byte[120];
        int r = Posix.Fstatfs(ControlFD, s);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        // struct statfs on 64-bit Linux: type, bsize, blocks, bfree, bavail,
        // files, ffree (8 bytes each), fsid (8), namelen (8).
        long bsize = MemoryMarshal.Read<long>(s[8..]);
        statfs.BlockSize = bsize;
        statfs.FragmentSize = bsize;
        statfs.Blocks = MemoryMarshal.Read<ulong>(s[16..]);
        statfs.BlocksFree = MemoryMarshal.Read<ulong>(s[24..]);
        statfs.BlocksAvailable = MemoryMarshal.Read<ulong>(s[32..]);
        statfs.Files = MemoryMarshal.Read<ulong>(s[40..]);
        statfs.FilesFree = MemoryMarshal.Read<ulong>(s[48..]);
        statfs.NameLength = MemoryMarshal.Read<ulong>(s[64..]);
        return Errno.NOERRNO;
    }

    /// <summary>
    /// Stats all dentries of state and updates or invalidates them (Go
    /// doRevalidationDirectfs). Preconditions: Fs.RenameMu is locked;
    /// InteropModeShared is in effect.
    /// </summary>
    public override Errno DoRevalidation(IContext ctx, VirtualFilesystem vfsObj, RevalidateState state, ref DropList? ds)
    {
        if (state.RefreshStart)
        {
            UpdateMetadata(ctx);
        }

        DirectfsInode parent = this;
        Span<byte> scratch = stackalloc byte[256];
        foreach (Dentry d in state.Dentries)
        {
            // Lock metadata *before* getting attributes for d.
            d.Inode.MetadataMu.Enter();
            LStatx stat;
            Errno err;
            if (!CStr(d.Name.Span, scratch, out ReadOnlySpan<byte> cname))
            {
                stat = default;
                err = Errno.EINVAL;
            }
            else
            {
                err = StatxAt(parent.ControlFD, cname, Linux.AT_SYMLINK_NOFOLLOW | Linux.AT_NO_AUTOMOUNT, out stat);
            }
            if (err != Errno.NOERRNO && err != Errno.ENOENT)
            {
                d.Inode.MetadataMu.Exit();
                return err;
            }
            bool found = err == Errno.NOERRNO;

            // Synthetic dentries always fail this comparison.
            if (!found ||
                d.Inode.InoKey != InoKey.FromStatx(stat) ||
                (stat.Mode & Linux.S_IFMT) != d.Inode.FileType())
            {
                d.Inode.MetadataMu.Exit();
                if (!found && d.Inode.IsSynthetic())
                {
                    // A synthetic file that no remote file has replaced.
                    return Errno.NOERRNO;
                }
                // The file at this path has changed or no longer exists.
                d.Invalidate(ctx, vfsObj, ref ds);
                return Errno.NOERRNO;
            }

            // The file at this path hasn't changed; just update cached metadata.
            var di = (DirectfsInode)d.Inode;
            di.UpdateMetadataFromStatxLocked(stat);
            d.Inode.MetadataMu.Exit();

            // Advance parent.
            parent = di;
        }
        return Errno.NOERRNO;
    }
}

// Port of runsc/gofer/fs/lisafs.go: the lisafs server implementation that
// gives the sandbox access to host files. Linux only, as in Go.
//
// Names arrive as byte strings; every host call gets a NUL-terminated copy
// in stack scratch space. A name with a NUL byte fails with EINVAL, as Go's
// unix.BytePtrFromString does.

using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Gvx.Errors;
using Gvx.Host;
using Gvx.Interop;
using Gvx.Lisafs;
using AbiLinux = Gvx.Abi.Linux;
using FileMode = Gvx.Abi.FileMode;
using FsutilPkg = Gvx.Fsutil.Fsutil;
using HostTimespec = Gvx.Interop.Timespec;
using LisafsPkg = Gvx.Lisafs.Lisafs;
using RunscInodeNumbers = Gvx.Runsc.InodeNumbers;

namespace Gvx.Runsc.Gofer.Fs;

/// <summary>Configuration options for the fsgofer server (Go: fs.Config).</summary>
public sealed class Config
{
    /// <summary>Whether the gofer can connect to host unix domain sockets.</summary>
    public HostUDS HostUDS;

    /// <summary>Whether the gofer can connect to host FIFOs.</summary>
    public HostFifo HostFifo;

    /// <summary>Whether the gofer can open host character devices.</summary>
    public CharacterDevicePolicy CharDevicePolicy;

    /// <summary>
    /// How the client assigns inode numbers. Getdents64 reports the device
    /// number of every entry only for virtual inode numbers.
    /// </summary>
    public RunscInodeNumbers InodeNumbers;

    /// <summary>Whether Mount donates a host FD to the mount point.</summary>
    public bool DonateMountPointFD;

    /// <summary>The gofer process's real UID.</summary>
    public long RUID;

    /// <summary>The gofer process's effective UID.</summary>
    public long EUID;

    /// <summary>The gofer process's real GID.</summary>
    public long RGID;

    /// <summary>The gofer process's effective GID.</summary>
    public long EGID;

    /// <summary>The gofer process's supplementary groups.</summary>
    public long[] Groups = [];

    /// <summary>
    /// Whether the gofer's user namespace allows setgroups(2) and, with host
    /// unix sockets open, the gofer could drop its own supplementary groups.
    /// </summary>
    public bool CanSetGroups;

    /// <summary>Rejects mounting a directory or symlink root.</summary>
    public bool RejectDirOrSymlinkRoot;
}

/// <summary>Package-level functions of runsc/gofer/fs (Go: package fs).</summary>
public static class Fs
{
    // Go: openFlags.
    internal static readonly int OpenFlags = AbiLinux.O_NOFOLLOW | AbiLinux.O_CLOEXEC | AbiLinux.O_NOCTTY;

    // Go: overflowGID.
    internal const long OverflowGID = 65534;

    private static int s_procSelfFD = -1;

    /// <summary>Opens the /proc/self/fd directory, used to reopen file descriptors (Go: OpenProcSelfFD).</summary>
    public static void OpenProcSelfFD(string path)
    {
        byte[] p = System.Text.Encoding.UTF8.GetBytes(path + "\0");
        int d = Posix.Open(p, AbiLinux.O_RDONLY | AbiLinux.O_DIRECTORY, 0);
        if (d < 0)
        {
            throw new InvalidOperationException($"error opening /proc/self/fd: {HostErrno.FromResult(d).Message()}");
        }
        Volatile.Write(ref s_procSelfFD, d);
    }

    /// <summary>The open /proc/self/fd directory FD, or -1 if it is not open (Go: ProcSelfFD).</summary>
    public static int ProcSelfFD() => Volatile.Read(ref s_procSelfFD);

    /// <summary>The lisafs connection options for fsgofer (Go: ConnectionOpts).</summary>
    public static ConnectionOpts ConnectionOpts(bool readonlyConn) => new()
    {
        Readonly = readonlyConn,
        WalkStatSupported = true,
        SetAttrOnDeleted = true,
        AllocateOnDeleted = true,
        OpenOnDeleted = true,
    };

    /// <summary>A new lisafs connection implementation for fsgofer (Go: NewConnectionImpl).</summary>
    public static IConnectionImpl NewConnectionImpl(Config config) => new ConnectionImpl(config);

    // Used to log rejected fifo, uds, and device operations, one time each.
    internal static int LogRejectedFifoOpenOnce;
    internal static int LogRejectedUdsOpenOnce;
    internal static int LogRejectedUdsCreateOnce;
    internal static int LogRejectedUdsConnectOnce;
    internal static int LogRejectedCharDevOpenOnce;
    internal static int LogRejectedBlockDevOpenOnce;

    internal static bool Once(ref int flag) => Interlocked.Exchange(ref flag, 1) == 0;

    /// <summary>Copies s with a terminating NUL into scratch (or a new array). Fails on an embedded NUL.</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static bool CStr(ReadOnlySpan<byte> s, Span<byte> scratch, out ReadOnlySpan<byte> c)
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

    /// <summary>The decimal text of fd with a terminating NUL (Go: strconv.Itoa for /proc/self/fd paths).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static ReadOnlySpan<byte> FDName(int fd, Span<byte> scratch)
    {
        fd.TryFormat(scratch, out int n, provider: System.Globalization.CultureInfo.InvariantCulture);
        scratch[n] = 0;
        return scratch[..(n + 1)];
    }

    /// <summary>Tries open with different modes (Go: tryOpen).</summary>
    internal static Errno TryOpen(int dirFD, ReadOnlySpan<byte> cname, int extraFlags, out int hostFD)
    {
        // Attempt to open file in the following in order:
        //   1. RDONLY | NONBLOCK: for all files, directories, ro mounts, FIFOs.
        //      Use non-blocking to prevent getting stuck inside open(2) for
        //      FIFOs. This option has no effect on regular files.
        //   2. PATH: for symlinks, sockets.
        Errno err = Errno.NOERRNO;
        hostFD = -1;
        for (int i = 0; i < 2; i++)
        {
            int flag = i == 0 ? AbiLinux.O_RDONLY | AbiLinux.O_NONBLOCK : AbiLinux.O_PATH;
            int r = Posix.Openat(dirFD, cname, flag | OpenFlags | extraFlags, 0);
            if (r >= 0)
            {
                hostFD = r;
                return Errno.NOERRNO;
            }
            err = HostErrno.FromResult(r);
            if (err == Errno.ENOENT)
            {
                // File doesn't exist, no point in retrying.
                hostFD = -1;
                return err;
            }
        }
        hostFD = -1;
        return err;
    }

    /// <summary>Changes the owners of hostFD unless both are unset (Go: fchown).</summary>
    internal static Errno Fchown(int hostFD, uint uid, uint gid)
    {
        // "If the owner or group is specified as -1, then that ID is not
        // changed" - chown(2). Only bother making the syscall if the owner is
        // changing.
        if (uid == LisafsPkg.NoUID && gid == LisafsPkg.NoGID)
        {
            return Errno.NOERRNO;
        }
        int u = uid != LisafsPkg.NoUID ? (int)uid : -1;
        int g = gid != LisafsPkg.NoGID ? (int)gid : -1;
        return HostErrno.FromResult(Posix.Fchownat(hostFD, "\0"u8, u, g, AbiLinux.AT_EMPTY_PATH | AbiLinux.AT_SYMLINK_NOFOLLOW));
    }

    /// <summary>statx(2) of hostFD in lisafs form (Go: fstatTo).</summary>
    internal static Errno FstatTo(int hostFD, out Statx stat)
    {
        Span<byte> raw = stackalloc byte[256];
        int r = Posix.Statx(hostFD, "\0"u8, AbiLinux.AT_EMPTY_PATH, AbiLinux.STATX_BASIC_STATS | AbiLinux.STATX_BTIME, raw);
        if (r < 0)
        {
            stat = default;
            return HostErrno.FromResult(r);
        }
        // struct statx matches lisafs.Statx in its first 144 bytes. The kernel
        // zeroes the padding; Go copies neither attribute field.
        stat = MemoryMarshal.Read<Statx>(raw);
        stat.Attributes = 0;
        stat.AttributesMask = 0;
        return Errno.NOERRNO;
    }

    /// <summary>Go: checkSupportedFileType.</summary>
    internal static Errno CheckSupportedFileType(uint mode) => (mode & AbiLinux.S_IFMT) switch
    {
        AbiLinux.S_IFREG or AbiLinux.S_IFDIR or AbiLinux.S_IFLNK or AbiLinux.S_IFCHR or AbiLinux.S_IFSOCK or AbiLinux.S_IFIFO => Errno.NOERRNO,
        _ => Errno.EPERM,
    };

    /// <summary>Go: isSockTypeSupported.</summary>
    internal static bool IsSockTypeSupported(uint sockType)
    {
        switch (sockType)
        {
            case (uint)AbiLinux.SOCK_STREAM or (uint)AbiLinux.SOCK_DGRAM or (uint)AbiLinux.SOCK_SEQPACKET:
                return true;
            default:
                Log.Debugf($"socket type {sockType} is not supported");
                return false;
        }
    }

    /// <summary>Builds a sockaddr_un for path (Go: unix.SockaddrUnix.sockaddr). Returns its length or -1.</summary>
    internal static int SockaddrUnix(ReadOnlySpan<byte> path, Span<byte> sa)
    {
        int n = path.Length;
        if (n > 108 || (n == 108 && path[0] != '@'))
        {
            return -1;
        }
        sa[..110].Clear();
        BinaryPrimitives.WriteUInt16LittleEndian(sa, 1 /* AF_UNIX */);
        path.CopyTo(sa[2..]);
        int len = 2;
        if (n > 0)
        {
            len += n + 1;
        }
        if (sa[2] == '@' || (sa[2] == 0 && len > 3))
        {
            // Abstract socket names begin with NUL.
            sa[2] = 0;
            len--;
        }
        return len;
    }

    /// <summary>Go: groupsAlreadySet.</summary>
    internal static bool GroupsAlreadySet(long[] want, long[] have)
    {
        if (Array.IndexOf(have, OverflowGID) >= 0)
        {
            return false;
        }
        long[] x = [.. want];
        long[] y = [.. have];
        Array.Sort(x);
        Array.Sort(y);
        return x.Distinct().SequenceEqual(y.Distinct());
    }
}

/// <summary>The lisafs connection implementation of fsgofer (Go: connectionImpl).</summary>
internal sealed class ConnectionImpl(Config config) : IConnectionImpl
{
    /// <summary>The global configuration of the gofer.</summary>
    public readonly Config Config = config;

    public Errno Mount(Connection c, Node mountNode, out ControlFD? fd, out Statx stat, out int hostFD)
    {
        fd = null;
        stat = default;
        hostFD = -1;
        ByteString mountPath = mountNode.FilePath();
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(mountPath, scratch, out var cpath))
        {
            return Errno.EINVAL;
        }
        Errno err = Fs.TryOpen(AbiLinux.AT_FDCWD, cpath, 0, out int rootHostFD);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        bool release = false;
        try
        {
            err = Fs.FstatTo(rootHostFD, out stat);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            err = Fs.CheckSupportedFileType(stat.Mode);
            if (err != Errno.NOERRNO)
            {
                Log.Warningf($"Mount: checkSupportedFileType() failed for file {GoText.Quote(mountPath.Span)} with mode {"0" + Convert.ToString(stat.Mode, 8)}: {err.Message()}");
                stat = default;
                return err;
            }
            if (Config.RejectDirOrSymlinkRoot)
            {
                switch (stat.Mode & AbiLinux.S_IFMT)
                {
                    case AbiLinux.S_IFDIR:
                    case AbiLinux.S_IFLNK:
                        Log.Warningf($"Mount: rejecting directory or symlink root {GoText.Quote(mountPath.Span)} with mode {"0" + Convert.ToString(stat.Mode, 8)}");
                        stat = default;
                        return Errno.EPERM;
                }
            }
            int clientHostFD = -1;
            if (Config.DonateMountPointFD)
            {
                clientHostFD = Posix.Dup(rootHostFD);
                if (clientHostFD < 0)
                {
                    stat = default;
                    return HostErrno.FromResult(clientHostFD);
                }
            }
            release = true;
            var rootFD = new ControlFDLisa(rootHostFD, isMountPoint: true);
            mountNode.IncRef(); // Ref is transferred to ControlFD.
            rootFD.Init(c, mountNode, new FileMode(stat.Mode), rootFD);
            fd = rootFD;
            hostFD = clientHostFD;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!release)
            {
                Posix.Close(rootHostFD);
            }
        }
    }

    public uint MaxMessageSize() => LisafsPkg.MaxMessageSize();

    public MID[] SupportedMessages()
    {
        // Note that Flush is not supported.
        MID[] msgs =
        [
            MID.Mount,
            MID.Channel,
            MID.FStat,
            MID.SetStat,
            MID.Walk,
            MID.WalkStat,
            MID.OpenAt,
            MID.OpenCreateAt,
            MID.Close,
            MID.FSync,
            MID.PWrite,
            MID.PRead,
            MID.MkdirAt,
            MID.MknodAt,
            MID.SymlinkAt,
            MID.LinkAt,
            MID.FStatFS,
            MID.FAllocate,
            MID.ReadLinkAt,
            MID.Connect,
            MID.UnlinkAt,
            MID.RenameAt,
            MID.Getdents64,
            MID.FGetXattr,
            MID.FSetXattr,
            MID.FListXattr,
            MID.FRemoveXattr,
            MID.BindAt,
            MID.Listen,
            MID.Accept,
            MID.ConnectWithCreds,
            MID.RenameAt2,
        ];
        return Config.CanSetGroups ? [.. msgs, MID.ConnectWithGroups] : msgs;
    }
}

/// <summary>The control FD of fsgofer (Go: controlFDLisa).</summary>
internal sealed class ControlFDLisa : ControlFD, IControlFDImpl
{
    /// <summary>The file descriptor for host syscalls.</summary>
    internal int HostFD;

    // A writable FD on the same file as HostFD, or -1. Changes value at most
    // once.
    private int _writableHostFD = -1;

    /// <summary>Whether this FD is the mount point of its connection. Immutable.</summary>
    private readonly bool _isMountPoint;

    internal ControlFDLisa(int hostFD, bool isMountPoint = false)
    {
        HostFD = hostFD;
        _isMountPoint = isMountPoint;
    }

    private ConnectionImpl ConnImpl => (ConnectionImpl)Conn().Impl();

    /// <summary>Finds or makes the child node and its ControlFD.</summary>
    private struct ChildLookup(ByteString name) : IChildrenVisitor
    {
        public Node? Child;

        public void Visit(Node parent)
        {
            Child = parent.LookupChildLocked(name.Span);
            if (Child is null)
            {
                Child = new Node();
                Child.InitLocked(name, parent);
            }
            else
            {
                Child.IncRef();
            }
        }
    }

    /// <summary>Creates a child FD while the server excludes renames (Go: newControlFDLisa).</summary>
    internal static ControlFDLisa NewChild(int hostFD, ControlFDLisa parent, ByteString name, FileMode mode)
    {
        var lookup = new ChildLookup(name);
        parent.Node().WithChildrenMu(ref lookup);
        var child = new ControlFDLisa(hostFD);
        child.Init(parent.Conn(), lookup.Child!, mode, child);
        return child;
    }

    private Errno GetWritableFD(out int fd)
    {
        int w = Volatile.Read(ref _writableHostFD);
        if (w != -1)
        {
            fd = w;
            return Errno.NOERRNO;
        }
        Span<byte> name = stackalloc byte[16];
        int r = Posix.Openat(Fs.ProcSelfFD(), Fs.FDName(HostFD, name), (AbiLinux.O_WRONLY | Fs.OpenFlags) & ~AbiLinux.O_NOFOLLOW, 0);
        if (r < 0)
        {
            fd = -1;
            return HostErrno.FromResult(r);
        }
        int prev = Interlocked.CompareExchange(ref _writableHostFD, r, -1);
        if (prev != -1)
        {
            // Race detected, use the new value and clean this up.
            Posix.Close(r);
            fd = prev;
            return Errno.NOERRNO;
        }
        fd = r;
        return Errno.NOERRNO;
    }

    /// <summary>Opens the parent directory while the server excludes renames (Go: getParentFD).</summary>
    private Errno GetParentFD(out int parent, out ReadOnlySpan<byte> baseName)
    {
        ByteString filePath = Node().FilePath();
        parent = -1;
        baseName = default;
        ReadOnlySpan<byte> p = filePath.Span;
        if (p.SequenceEqual("/"u8))
        {
            Log.Warningf($"getParentFD() call on the root");
            return Errno.EINVAL;
        }
        // FilePath is clean and absolute, so path.Dir and path.Base split at
        // the last slash.
        int slash = p.LastIndexOf((byte)'/');
        ReadOnlySpan<byte> dir = slash == 0 ? "/"u8 : p[..slash];
        baseName = p[(slash + 1)..];
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(dir, scratch, out var cdir))
        {
            return Errno.EINVAL;
        }
        // As a defense-in-depth measure, do not follow symlinks in the
        // parent's path to prevent attackers from redirecting the parent to a
        // different location. openat2(2) fails with EINVAL when O_PATH is
        // combined with flags other than O_CLOEXEC, O_DIRECTORY and
        // O_NOFOLLOW, so OpenFlags (which has O_NOCTTY) can't be used here.
        Span<byte> how = stackalloc byte[24];
        BinaryPrimitives.WriteUInt64LittleEndian(how, (ulong)(AbiLinux.O_PATH | AbiLinux.O_CLOEXEC | AbiLinux.O_NOFOLLOW));
        BinaryPrimitives.WriteUInt64LittleEndian(how[8..], 0);
        BinaryPrimitives.WriteUInt64LittleEndian(how[16..], (ulong)AbiLinux.RESOLVE_NO_SYMLINKS);
        int r = Posix.Openat2(AbiLinux.AT_FDCWD, cdir, how);
        if (r < 0)
        {
            parent = -1;
            return HostErrno.FromResult(r);
        }
        parent = r;
        return Errno.NOERRNO;
    }

    public ControlFD FD() => this;

    public void Close()
    {
        if (HostFD >= 0)
        {
            Posix.Close(HostFD);
            HostFD = -1;
        }
        // No concurrent access is possible so no need to use atomics.
        if (_writableHostFD >= 0)
        {
            Posix.Close(_writableHostFD);
            _writableHostFD = -1;
        }
    }

    public Errno Stat(out Statx stat) => Fs.FstatTo(HostFD, out stat);

    public uint SetStat(in SetStatReq stat, out Errno failureErr)
    {
        uint failureMask = 0;
        failureErr = Errno.NOERRNO;
        if ((stat.Mask & AbiLinux.STATX_MODE) != 0)
        {
            switch (FileType().Value)
            {
                case AbiLinux.S_IFLNK:
                    // Linux does not support changing the mode of symlinks.
                    // See fs/attr.c:notify_change().
                    failureMask |= AbiLinux.STATX_MODE;
                    failureErr = Errno.EOPNOTSUPP;
                    break;
                case AbiLinux.S_IFSOCK:
                {
                    // Sockets use O_PATH host FDs. However, fchmod(2) fails
                    // with EBADF for O_PATH FDs. Try to fchmodat(2) it from
                    // /proc/self/fd.
                    Span<byte> name = stackalloc byte[16];
                    var e = HostErrno.FromResult(Posix.Fchmodat(Fs.ProcSelfFD(), Fs.FDName(HostFD, name), stat.Mode & ~(uint)AbiLinux.S_IFMT));
                    if (e != Errno.NOERRNO)
                    {
                        Log.Warningf($"SetStat fchmod failed on socket {GoText.Quote(Node().FilePath().Span)}, err: {e.Message()}");
                        failureMask |= AbiLinux.STATX_MODE;
                        failureErr = e;
                    }
                    break;
                }
                default:
                {
                    var e = HostErrno.FromResult(Posix.Fchmod(HostFD, stat.Mode & ~(uint)AbiLinux.S_IFMT));
                    if (e != Errno.NOERRNO)
                    {
                        Log.Warningf($"SetStat fchmod failed {GoText.Quote(Node().FilePath().Span)}, err: {e.Message()}");
                        failureMask |= AbiLinux.STATX_MODE;
                        failureErr = e;
                    }
                    break;
                }
            }
        }

        if ((stat.Mask & AbiLinux.STATX_SIZE) != 0)
        {
            // ftruncate(2) requires the FD to be open for writing.
            var e = GetWritableFD(out int writableFD);
            if (e == Errno.NOERRNO)
            {
                e = HostErrno.FromResult(Posix.Ftruncate(writableFD, (long)stat.Size));
            }
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"SetStat ftruncate failed {GoText.Quote(Node().FilePath().Span)}, err: {e.Message()}");
                failureMask |= AbiLinux.STATX_SIZE;
                failureErr = e;
            }
        }

        if ((stat.Mask & (AbiLinux.STATX_ATIME | AbiLinux.STATX_MTIME)) != 0)
        {
            Span<HostTimespec> utimes = stackalloc HostTimespec[2];
            utimes[0] = new HostTimespec { Sec = 0, Nsec = AbiLinux.UTIME_OMIT };
            utimes[1] = new HostTimespec { Sec = 0, Nsec = AbiLinux.UTIME_OMIT };
            if ((stat.Mask & AbiLinux.STATX_ATIME) != 0)
            {
                utimes[0].Sec = stat.Atime.Sec;
                utimes[0].Nsec = stat.Atime.Nsec;
            }
            if ((stat.Mask & AbiLinux.STATX_MTIME) != 0)
            {
                utimes[1].Sec = stat.Mtime.Sec;
                utimes[1].Nsec = stat.Mtime.Nsec;
            }

            if (IsSymlink())
            {
                // utimensat operates different that other syscalls. To operate
                // on a symlink it *requires* AT_SYMLINK_NOFOLLOW with dirFD and
                // a non-empty name. We need the parent FD.
                var e = GetParentFD(out int parent, out var symlinkName);
                if (e == Errno.NOERRNO)
                {
                    e = Utimensat(parent, symlinkName, utimes, AbiLinux.AT_SYMLINK_NOFOLLOW);
                    Posix.Close(parent);
                }
                if (e != Errno.NOERRNO)
                {
                    failureMask |= stat.Mask & (AbiLinux.STATX_ATIME | AbiLinux.STATX_MTIME);
                    failureErr = e;
                }
            }
            else
            {
                int hostFD = HostFD;
                if (IsRegular())
                {
                    // For regular files, utimensat(2) requires the FD to be
                    // open for writing, see BUGS section.
                    var we = GetWritableFD(out int writableFD);
                    if (we == Errno.NOERRNO)
                    {
                        hostFD = writableFD;
                    }
                    else
                    {
                        Log.Warningf($"SetStat getWritableFD failed {GoText.Quote(Node().FilePath().Span)}, err: {we.Message()}");
                    }
                }
                // Directories and regular files can operate directly on the
                // fd using empty name.
                var e = Utimensat(hostFD, default, utimes, 0);
                if (e != Errno.NOERRNO)
                {
                    Log.Warningf($"SetStat utimens failed {GoText.Quote(Node().FilePath().Span)}, err: {e.Message()}");
                    failureMask |= stat.Mask & (AbiLinux.STATX_ATIME | AbiLinux.STATX_MTIME);
                    failureErr = e;
                }
            }
        }

        if ((stat.Mask & (AbiLinux.STATX_UID | AbiLinux.STATX_GID)) != 0)
        {
            // "If the owner or group is specified as -1, then that ID is not
            // changed" - chown(2)
            uint uid = (stat.Mask & AbiLinux.STATX_UID) != 0 ? stat.UID : LisafsPkg.NoUID;
            uint gid = (stat.Mask & AbiLinux.STATX_GID) != 0 ? stat.GID : LisafsPkg.NoGID;
            var e = Fs.Fchown(HostFD, uid, gid);
            if (e != Errno.NOERRNO)
            {
                Log.Warningf($"SetStat fchown failed {GoText.Quote(Node().FilePath().Span)}, err: {e.Message()}");
                failureMask |= stat.Mask & (AbiLinux.STATX_UID | AbiLinux.STATX_GID);
                failureErr = e;
            }
        }
        return failureMask;
    }

    // Go: fsutil.Utimensat, whose errors go through syserr.FromHost. An empty
    // name passes NULL.
    private static Errno Utimensat(int dirFD, ReadOnlySpan<byte> name, ReadOnlySpan<HostTimespec> times, int flags)
    {
        scoped ReadOnlySpan<byte> cname = default;
        Span<byte> scratch = stackalloc byte[256];
        if (!name.IsEmpty && !Fs.CStr(name, scratch, out cname))
        {
            return Errno.EINVAL;
        }
        int r = Posix.Utimensat(dirFD, cname, times, flags);
        return r < 0 ? Gvx.Syserr.FromHost((int)-r).ToError() : Errno.NOERRNO;
    }

    public Errno Walk(ByteString name, out ControlFD? child, out Statx childStat)
    {
        child = null;
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            childStat = default;
            return Errno.EINVAL;
        }
        Errno err = Fs.TryOpen(HostFD, cname, 0, out int childHostFD);
        if (err != Errno.NOERRNO)
        {
            childStat = default;
            return err;
        }
        err = Fs.FstatTo(childHostFD, out childStat);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(childHostFD);
            childStat = default;
            return err;
        }
        err = Fs.CheckSupportedFileType(childStat.Mode);
        if (err != Errno.NOERRNO)
        {
            Posix.Close(childHostFD);
            WarnUnsupported("Walk", name, childStat.Mode, err);
            childStat = default;
            return err;
        }
        child = NewChild(childHostFD, this, name, new FileMode(childStat.Mode));
        return Errno.NOERRNO;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static void WarnUnsupported(string op, ByteString name, ushort mode, Errno err) =>
        Log.Warningf($"{op}: checkSupportedFileType() failed for {GoText.Quote(name.Span)} with mode {"0" + Convert.ToString(mode, 8)}: {err.Message()}");

    public Errno WalkStat(StringArray path, ref StatRecorder recordStat)
    {
        // Note that while performing the walk below, we do not have read
        // concurrency guarantee for any descendants. So files can be
        // created/deleted inside fd while the walk is being performed.
        // However, this should be fine from a security perspective as we are
        // using host FDs to walk and checking that each opened path component
        // is not a symlink.
        int curDirFD = HostFD;
        try
        {
            ReadOnlySpan<byte[]> names = path.Strings ?? [];
            if (names.Length > 0 && names[0].Length == 0)
            {
                // Write stat results for dirFD if the first path component is "".
                var e = Fs.FstatTo(HostFD, out var stat);
                if (e != Errno.NOERRNO)
                {
                    return e;
                }
                recordStat.Record(in stat);
                names = names[1..];
            }

            // Don't attempt walking if parent is a symlink.
            if (IsSymlink())
            {
                return Errno.NOERRNO;
            }
            Span<byte> scratch = stackalloc byte[256];
            foreach (byte[] name in names)
            {
                if (!Fs.CStr(name, scratch, out var cname))
                {
                    return Errno.EINVAL;
                }
                int r = Posix.Openat(curDirFD, cname, AbiLinux.O_PATH | Fs.OpenFlags, 0);
                var e = HostErrno.FromResult(r);
                if (e == Errno.ENOENT)
                {
                    // No more path components exist on the filesystem. Return
                    // the partial walk to the client.
                    break;
                }
                if (e != Errno.NOERRNO)
                {
                    return e;
                }
                if (curDirFD != HostFD)
                {
                    Posix.Close(curDirFD);
                }
                curDirFD = r;

                e = Fs.FstatTo(r, out var stat);
                if (e != Errno.NOERRNO)
                {
                    return e;
                }
                e = Fs.CheckSupportedFileType(stat.Mode);
                if (e != Errno.NOERRNO)
                {
                    WarnUnsupported("WalkStat", ByteString.FromOwned(name), stat.Mode, e);
                    return e;
                }
                recordStat.Record(in stat);

                // Symlinks terminate walk. This client gets the symlink stat
                // result, but will have to invoke Walk again with the resolved
                // path.
                if ((stat.Mode & AbiLinux.S_IFMT) == AbiLinux.S_IFLNK)
                {
                    break;
                }
            }
            return Errno.NOERRNO;
        }
        finally
        {
            if (curDirFD != HostFD)
            {
                Posix.Close(curDirFD);
            }
        }
    }

    public Errno Open(uint flags, out OpenFD? openFD, out int hostFD)
    {
        openFD = null;
        hostFD = -1;
        ushort ftype = FileType().Value;
        var impl = ConnImpl;
        switch (ftype)
        {
            case AbiLinux.S_IFIFO:
                if (!impl.Config.HostFifo.AllowOpen())
                {
                    if (Fs.Once(ref Fs.LogRejectedFifoOpenOnce))
                    {
                        Log.Warningf($"Rejecting attempt to open fifo/pipe from host filesystem: {GoText.Quote(Node().FilePath().Span)}. If you want to allow this, set flag --host-fifo=open");
                    }
                    return Errno.EPERM;
                }
                break;
            case AbiLinux.S_IFSOCK:
                if (!impl.Config.HostUDS.AllowOpen())
                {
                    if (Fs.Once(ref Fs.LogRejectedUdsOpenOnce))
                    {
                        Log.Warningf($"Rejecting attempt to open unix domain socket from host filesystem: {GoText.Quote(Node().FilePath().Span)}. If you want to allow this, set flag --host-uds=open");
                    }
                    return Errno.EPERM;
                }
                break;
            case AbiLinux.S_IFCHR:
                if (!impl.Config.CharDevicePolicy.AllowsPassthrough())
                {
                    if (Fs.Once(ref Fs.LogRejectedCharDevOpenOnce))
                    {
                        Log.Warningf($"Rejecting attempt to open character device from host filesystem: {GoText.Quote(Node().FilePath().Span)}. If you want to allow this, set flag --character-device-policy=prefer-emulated or --character-device-policy=passthrough");
                    }
                    return Errno.EPERM;
                }
                break;
            case AbiLinux.S_IFBLK:
                // This should be unreachable: checkSupportedFileType() rejects
                // block devices at Mount/Walk/WalkStat time, and Mknod cannot
                // create them, so no control FD should refer to one. Check
                // again here for defense in depth. Unlike character devices,
                // there is deliberately no policy that allows opening host
                // block devices.
                if (Fs.Once(ref Fs.LogRejectedBlockDevOpenOnce))
                {
                    Log.Warningf($"Rejecting attempt to open block device from host filesystem: {GoText.Quote(Node().FilePath().Span)}.");
                }
                return Errno.EPERM;
        }
        flags |= (uint)Fs.OpenFlags;
        Span<byte> name = stackalloc byte[16];
        int openHostFD = Posix.Openat(Fs.ProcSelfFD(), Fs.FDName(HostFD, name), (int)flags & ~AbiLinux.O_NOFOLLOW, 0);
        if (openHostFD < 0)
        {
            return HostErrno.FromResult(openHostFD);
        }

        int hostFDToDonate = -1;
        if (ftype == AbiLinux.S_IFREG)
        {
            // Best effort to donate file to the Sentry (for performance only).
            hostFDToDonate = Posix.Dup(openHostFD);
            if (hostFDToDonate < 0)
            {
                hostFDToDonate = -1;
            }
        }
        else if (ftype == AbiLinux.S_IFIFO || ftype == AbiLinux.S_IFCHR || (_isMountPoint && impl.Config.DonateMountPointFD))
        {
            // Pipes and character devices (which only get here when
            // --character-device-policy allows passthrough) can block
            // indefinitely during reads/writes, which is not allowed for gofer
            // operations. Ensure that it donates an FD back to the caller, so
            // it can wait on the FD when reads/writes return EWOULDBLOCK. For
            // mount points, if DonateMountPointFD option is set, an FD must be
            // donated.
            hostFDToDonate = Posix.Dup(openHostFD);
            if (hostFDToDonate < 0)
            {
                // Go returns here without closing openHostFD.
                var e = HostErrno.FromResult(hostFDToDonate);
                hostFD = 0;
                return e;
            }
        }

        openFD = NewOpenFDLisa(openHostFD, flags);
        hostFD = hostFDToDonate;
        return Errno.NOERRNO;
    }

    private OpenFDLisa NewOpenFDLisa(int hostFD, uint flags)
    {
        var fd = new OpenFDLisa(hostFD, ConnImpl.Config.InodeNumbers == RunscInodeNumbers.Virtual);
        fd.Init(this, flags, fd);
        return fd;
    }

    public Errno OpenCreate(FileMode mode, uint uid, uint gid, ByteString name, uint flags, out ControlFD? child, out Statx childStat, out OpenFD? openFD, out int hostFD)
    {
        child = null;
        childStat = default;
        openFD = null;
        hostFD = -1;
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            return Errno.EINVAL;
        }
        int createFlags = AbiLinux.O_CREAT | AbiLinux.O_EXCL | AbiLinux.O_RDONLY | AbiLinux.O_NONBLOCK | Fs.OpenFlags;
        int childHostFD = Posix.Openat(HostFD, cname, createFlags, (uint)(mode.Value & ~AbiLinux.FileTypeMask));
        if (childHostFD < 0)
        {
            return HostErrno.FromResult(childHostFD);
        }

        bool release = false;
        try
        {
            // Set the owners as requested by the client.
            var e = Fs.Fchown(childHostFD, uid, gid);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            // Get stat results.
            e = Fs.FstatTo(childHostFD, out var stat);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            // Now open an FD to the newly created file with the flags
            // requested by the client.
            flags |= (uint)Fs.OpenFlags;
            Span<byte> fdName = stackalloc byte[16];
            int newHostFD = Posix.Openat(Fs.ProcSelfFD(), Fs.FDName(childHostFD, fdName), (int)flags & ~AbiLinux.O_NOFOLLOW, 0);
            if (newHostFD < 0)
            {
                return HostErrno.FromResult(newHostFD);
            }
            release = true;

            var childFD = NewChild(childHostFD, this, name, new FileMode(AbiLinux.ModeRegular));
            var newFD = childFD.NewOpenFDLisa(newHostFD, flags);

            // Donate FD because open(O_CREAT|O_EXCL) always creates a regular
            // file. Since FD donation is a destructive operation, we should
            // duplicate the to-be-donated FD. Eat the error if one occurs, it
            // is better to have an FD without a host FD, than failing the Open
            // attempt.
            int dupFD = Posix.Dup(newFD.HostFD);
            child = childFD;
            childStat = stat;
            openFD = newFD;
            hostFD = dupFD >= 0 ? dupFD : -1;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!release)
            {
                // Best effort attempt to remove the file in case of failure.
                int r = Posix.Unlinkat(HostFD, cname, 0);
                if (r < 0)
                {
                    WarnUnlink("file", name, HostErrno.FromResult(r));
                }
                Posix.Close(childHostFD);
            }
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WarnUnlink(string what, ByteString name, Errno err) =>
        Log.Warningf($"error unlinking {what} {GoText.Quote(GoPath.Join(Node().FilePath().ToString(), name.ToString()))} after failure: {err.Message()}");

    public Errno Mkdir(FileMode mode, uint uid, uint gid, ByteString name, out ControlFD? child, out Statx childStat)
    {
        child = null;
        childStat = default;
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            return Errno.EINVAL;
        }
        int r = Posix.Mkdirat(HostFD, cname, (uint)(mode.Value & ~AbiLinux.FileTypeMask));
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        bool release = false;
        try
        {
            // Open directory to change ownership.
            var e = Fs.TryOpen(HostFD, cname, AbiLinux.O_DIRECTORY, out int childDirFd);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            e = Fs.Fchown(childDirFd, uid, gid);
            if (e != Errno.NOERRNO)
            {
                Posix.Close(childDirFd);
                return e;
            }
            // Get stat results.
            e = Fs.FstatTo(childDirFd, out var stat);
            if (e != Errno.NOERRNO)
            {
                Posix.Close(childDirFd);
                return e;
            }
            release = true;
            child = NewChild(childDirFd, this, name, new FileMode(AbiLinux.ModeDirectory));
            childStat = stat;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!release)
            {
                // Best effort attempt to remove the dir in case of failure.
                int u = Posix.Unlinkat(HostFD, cname, AbiLinux.AT_REMOVEDIR);
                if (u < 0)
                {
                    WarnUnlink("dir", name, HostErrno.FromResult(u));
                }
            }
        }
    }

    public Errno Mknod(FileMode mode, uint uid, uint gid, ByteString name, uint minor, uint major, out ControlFD? child, out Statx childStat)
    {
        child = null;
        childStat = default;
        // Only allow creating regular files or overlayfs whiteouts. Linux's
        // vfs_mknod() exempts whiteouts from the CAP_MKNOD check, so we do not
        // need CAP_MKNOD on the gofer process. This enables using gofer as an
        // overlay upper layer. Return EPERM otherwise; from mknod(2) man page:
        // "EPERM: [...] if the filesystem containing pathname does not support
        // the type of node requested."
        switch (mode.FileType().Value)
        {
            case AbiLinux.S_IFREG:
                break;
            case AbiLinux.S_IFCHR when minor == 0 && major == 0:
                break;
            default:
                return Errno.EPERM;
        }
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            return Errno.EINVAL;
        }
        int r = Posix.Mknodat(HostFD, cname, mode.Value, 0);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        bool release = false;
        try
        {
            // Open file to change ownership.
            var e = Fs.TryOpen(HostFD, cname, 0, out int childFD);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            e = Fs.Fchown(childFD, uid, gid);
            if (e != Errno.NOERRNO)
            {
                Posix.Close(childFD);
                return e;
            }
            // Get stat results.
            e = Fs.FstatTo(childFD, out var stat);
            if (e != Errno.NOERRNO)
            {
                Posix.Close(childFD);
                return e;
            }
            release = true;
            child = NewChild(childFD, this, name, mode);
            childStat = stat;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!release)
            {
                // Best effort attempt to remove the file in case of failure.
                int u = Posix.Unlinkat(HostFD, cname, 0);
                if (u < 0)
                {
                    WarnUnlink("file", name, HostErrno.FromResult(u));
                }
            }
        }
    }

    public Errno Symlink(ByteString name, ByteString target, uint uid, uint gid, out ControlFD? child, out Statx childStat)
    {
        child = null;
        childStat = default;
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(target, stackalloc byte[256], out var ctarget) || !Fs.CStr(name, scratch, out var cname))
        {
            return Errno.EINVAL;
        }
        int r = Posix.Symlinkat(ctarget, HostFD, cname);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        bool release = false;
        try
        {
            // Open symlink to change ownership.
            int symlinkFD = Posix.Openat(HostFD, cname, AbiLinux.O_PATH | Fs.OpenFlags, 0);
            if (symlinkFD < 0)
            {
                return HostErrno.FromResult(symlinkFD);
            }
            var e = Fs.Fchown(symlinkFD, uid, gid);
            if (e != Errno.NOERRNO)
            {
                Posix.Close(symlinkFD);
                return e;
            }
            e = Fs.FstatTo(symlinkFD, out var stat);
            if (e != Errno.NOERRNO)
            {
                Posix.Close(symlinkFD);
                return e;
            }
            release = true;
            child = NewChild(symlinkFD, this, name, new FileMode(AbiLinux.ModeSymlink));
            childStat = stat;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!release)
            {
                // Best effort attempt to remove the symlink in case of failure.
                int u = Posix.Unlinkat(HostFD, cname, 0);
                if (u < 0)
                {
                    WarnUnlink("file", name, HostErrno.FromResult(u));
                }
            }
        }
    }

    public Errno Link(IControlFDImpl dir, ByteString name, out ControlFD? child, out Statx childStat)
    {
        child = null;
        childStat = default;
        // Using linkat(targetFD, "", newdirfd, name, AT_EMPTY_PATH) requires
        // CAP_DAC_READ_SEARCH in the *root* userns. The gofer process has
        // CAP_DAC_READ_SEARCH in its own userns. But sometimes the gofer may be
        // running in a different userns. So we can't use AT_EMPTY_PATH.
        // Fallback to using olddirfd to call linkat(2).
        var e = GetParentFD(out int oldDirFD, out var oldName);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        var dirFD = (ControlFDLisa)dir;
        Span<byte> scratch = stackalloc byte[256];
        Span<byte> oldScratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname) || !Fs.CStr(oldName, oldScratch, out var coldName))
        {
            Posix.Close(oldDirFD);
            return Errno.EINVAL;
        }
        int r = Posix.Linkat(oldDirFD, coldName, dirFD.HostFD, cname, 0);
        Posix.Close(oldDirFD);
        if (r < 0)
        {
            return HostErrno.FromResult(r);
        }
        bool release = false;
        try
        {
            e = Fs.TryOpen(dirFD.HostFD, cname, 0, out int linkFD);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            e = Fs.FstatTo(linkFD, out var linkStat);
            if (e != Errno.NOERRNO)
            {
                // Go leaks linkFD here.
                return e;
            }
            release = true;
            child = NewChild(linkFD, dirFD, name, new FileMode(linkStat.Mode));
            childStat = linkStat;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!release)
            {
                // Best effort attempt to remove the hard link in case of failure.
                int u = Posix.Unlinkat(dirFD.HostFD, cname, 0);
                if (u < 0)
                {
                    dirFD.WarnUnlink("file", name, HostErrno.FromResult(u));
                }
            }
        }
    }

    public Errno StatFS(out StatFS statFS)
    {
        Span<byte> s = stackalloc byte[120];
        int r = Posix.Fstatfs(HostFD, s);
        if (r < 0)
        {
            statFS = default;
            return HostErrno.FromResult(r);
        }
        // struct statfs on 64-bit Linux: type, bsize, blocks, bfree, bavail,
        // files, ffree (8 bytes each), fsid (8), namelen (8).
        statFS = new StatFS
        {
            Type = BinaryPrimitives.ReadUInt64LittleEndian(s),
            BlockSize = BinaryPrimitives.ReadInt64LittleEndian(s[8..]),
            Blocks = BinaryPrimitives.ReadUInt64LittleEndian(s[16..]),
            BlocksFree = BinaryPrimitives.ReadUInt64LittleEndian(s[24..]),
            BlocksAvailable = BinaryPrimitives.ReadUInt64LittleEndian(s[32..]),
            Files = BinaryPrimitives.ReadUInt64LittleEndian(s[40..]),
            FilesFree = BinaryPrimitives.ReadUInt64LittleEndian(s[48..]),
            NameLength = BinaryPrimitives.ReadUInt64LittleEndian(s[64..]),
        };
        return Errno.NOERRNO;
    }

    public Errno Readlink(PayloadGetter getLinkBuf, out ushort n)
    {
        // This is similar to what os.Readlink does.
        for (int linkLen = 128; linkLen < ushort.MaxValue; linkLen *= 2)
        {
            Span<byte> b = getLinkBuf.Get((uint)linkLen);
            long r = Posix.Readlinkat(HostFD, "\0"u8, b);
            if (r < 0)
            {
                n = 0;
                return HostErrno.FromResult(r);
            }
            if (r < linkLen)
            {
                n = (ushort)r;
                return Errno.NOERRNO;
            }
        }
        n = 0;
        return Errno.ENOMEM;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WarnRejectedConnect()
    {
        if (Fs.Once(ref Fs.LogRejectedUdsConnectOnce))
        {
            Log.Warningf($"Rejecting attempt to connect to unix domain socket from host filesystem: {GoText.Quote(Node().FilePath().Span)}. If you want to allow this, set flag --host-uds=open");
        }
    }

    public Errno Connect(uint sockType, out int sockFD)
    {
        sockFD = -1;
        if (!ConnImpl.Config.HostUDS.AllowOpen())
        {
            WarnRejectedConnect();
            return Errno.EPERM;
        }

        // TODO(gvisor.dev/issue/1003): Due to different app vs replacement
        // mappings, the app path may have fit in the sockaddr, but we can't
        // fit hostPath in our sockaddr. We'd need to redirect through a
        // shorter path in order to actually connect to this socket.
        ByteString hostPath = Node().FilePath();
        if (hostPath.Length >= AbiLinux.UnixPathMax)
        {
            return Errno.EINVAL;
        }
        if (!Fs.IsSockTypeSupported(sockType))
        {
            return Errno.ENXIO;
        }
        int sock = Posix.Socket(1 /* AF_UNIX */, (int)sockType, 0);
        if (sock < 0)
        {
            return HostErrno.FromResult(sock);
        }
        Span<byte> sa = stackalloc byte[112];
        int len = Fs.SockaddrUnix(hostPath, sa);
        int r = len < 0 ? -(int)Errno.EINVAL : Posix.ConnectRaw(sock, sa[..len]);
        if (r < 0)
        {
            Posix.Close(sock);
            return HostErrno.FromResult(r);
        }
        sockFD = sock;
        return Errno.NOERRNO;
    }

    public Errno ConnectWithCreds(uint sockType, uint uid, uint gid, out int sockFD)
    {
        sockFD = -1;
        var config = ConnImpl.Config;
        if (!config.HostUDS.AllowOpen())
        {
            WarnRejectedConnect();
            return Errno.EPERM;
        }
        // The calling thread stays the same for the whole call, as Go's
        // runtime.LockOSThread ensures.

        // As per capabilities(7), "If the effective user ID is changed from 0
        // to nonzero, then all capabilities are cleared from the effective
        // set. If the effective user ID is changed from nonzero to 0, then the
        // permitted set is copied to the effective set." Below, we temporarily
        // change the effective UID and GID. So the effective capability set is
        // cleared and restored; the permitted set stays the same. We change
        // GID first, and then UID. Because once the UID is changed,
        // capabilities needed to change GID are dropped.
        bool uidChanged = false, gidChanged = false;
        if (gid != config.EGID)
        {
            int r = Posix.SetregidThread((int)config.RGID, (int)gid);
            if (r < 0)
            {
                Log.Warningf($"Failed to set egid; err: {HostErrno.FromResult(r).Message()}");
            }
            else
            {
                Log.Debugf($"Successfully set egid to {gid}");
                gidChanged = true;
            }
        }
        if (uid != config.EUID)
        {
            int r = Posix.SetreuidThread((int)config.RUID, (int)uid);
            if (r < 0)
            {
                Log.Warningf($"Failed to set euid; err: {HostErrno.FromResult(r).Message()}");
            }
            else
            {
                Log.Debugf($"Successfully set euid to {uid}");
                uidChanged = true;
            }
        }
        try
        {
            return Connect(sockType, out sockFD);
        }
        finally
        {
            if (uidChanged)
            {
                int r = Posix.SetreuidThread((int)config.RUID, (int)config.EUID);
                if (r < 0)
                {
                    throw new InvalidOperationException($"Failed to restore euid; err: {HostErrno.FromResult(r).Message()}");
                }
                Log.Debugf($"Successfully restored euid to {config.EUID}");
            }
            if (gidChanged)
            {
                int r = Posix.SetregidThread((int)config.RGID, (int)config.EGID);
                if (r < 0)
                {
                    throw new InvalidOperationException($"Failed to restore egid; err: {HostErrno.FromResult(r).Message()}");
                }
                Log.Debugf($"Successfully restored egid to {config.EGID}");
            }
        }
    }

    public Errno ConnectWithGroups(uint sockType, uint uid, uint gid, uint[] groups, out int sockFD)
    {
        sockFD = -1;
        var config = ConnImpl.Config;
        if (!config.HostUDS.AllowOpen())
        {
            WarnRejectedConnect();
            return Errno.EPERM;
        }
        long[] gids = new long[groups.Length];
        for (int i = 0; i < groups.Length; i++)
        {
            gids[i] = groups[i];
        }
        if (Fs.GroupsAlreadySet(gids, config.Groups))
        {
            return ConnectWithCreds(sockType, uid, gid, out sockFD);
        }
        // setgroups(2) needs CAP_SETGID in the effective set, which
        // ConnectWithCreds clears while the euid is changed. So the
        // supplementary groups are changed before it.
        return ConnectOnItsOwnThread(groups, sockType, uid, gid, out sockFD);
    }

    /// <summary>
    /// Calls connect on a new thread whose supplementary groups are set to
    /// gids (Go: connectWithGroups). setgroups(2) through syscall(2)
    /// changes only the calling thread. The thread ends with the call, so
    /// its groups die with it. A new .NET thread is never the thread group
    /// leader, so Go's leader check has no counterpart.
    /// </summary>
    private Errno ConnectOnItsOwnThread(uint[] gids, uint sockType, uint uid, uint gid, out int sockFD)
    {
        Errno err = Errno.NOERRNO;
        int sock = -1;
        Exception? panicValue = null;
        var t = new Thread(() =>
        {
            try
            {
                int r = Posix.SetgroupsThread(gids);
                if (r < 0)
                {
                    err = HostErrno.FromResult(r);
                    Log.Warningf($"Failed to set {gids.Length} supplementary groups; err: {err.Message()}");
                    return;
                }
                Log.Debugf($"Successfully set supplementary groups to [{string.Join(" ", gids)}]");
                err = ConnectWithCreds(sockType, uid, gid, out sock);
            }
            catch (Exception e)
            {
                panicValue = e;
            }
        })
        { IsBackground = true, Name = "gofer-connect" };
        t.Start();
        t.Join();
        if (panicValue is not null)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(panicValue);
        }
        sockFD = err == Errno.NOERRNO ? sock : -1;
        return err;
    }

    public Errno BindAt(ByteString name, uint sockType, FileMode mode, uint uid, uint gid, out ControlFD? child, out Statx childStat, out BoundSocketFD? boundSocketFD, out int hostFD)
    {
        child = null;
        childStat = default;
        boundSocketFD = null;
        hostFD = -1;
        if (!ConnImpl.Config.HostUDS.AllowCreate())
        {
            if (Fs.Once(ref Fs.LogRejectedUdsCreateOnce))
            {
                Log.Warningf($"Rejecting attempt to create unix domain socket from host filesystem: {GoText.Quote(name.Span)}. If you want to allow this, set flag --host-uds=create");
            }
            return Errno.EPERM;
        }

        // Because there is no "bindat" syscall in Linux, we must create an
        // absolute path to the socket we are creating. The node path is clean
        // and name is one checked component, so filepath.Join concatenates.
        ReadOnlySpan<byte> dirPath = Node().FilePath().Span;
        byte[] socketPath = dirPath.SequenceEqual("/"u8)
            ? [(byte)'/', .. name.Span]
            : [.. dirPath, (byte)'/', .. name.Span];

        // TODO(gvisor.dev/issue/1003): Due to different app vs replacement
        // mappings, the app path may have fit in the sockaddr, but we can't
        // fit hostPath in our sockaddr. We'd need to redirect through a
        // shorter path in order to actually connect to this socket.
        if (socketPath.Length >= AbiLinux.UnixPathMax)
        {
            Log.Warningf($"BindAt called with name too long: {GoText.Quote(ByteString.FromOwned(socketPath).ToString())} (len={socketPath.Length})");
            return Errno.EINVAL;
        }

        // Only the following types are supported.
        if (!Fs.IsSockTypeSupported(sockType))
        {
            return Errno.ENXIO;
        }
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            return Errno.EINVAL;
        }

        // Create and bind the socket using the sockPath which may be a
        // symlink.
        int sockFD = Posix.Socket(1 /* AF_UNIX */, (int)sockType, 0);
        if (sockFD < 0)
        {
            return HostErrno.FromResult(sockFD);
        }
        bool release = false;
        bool bound = false;
        int sockFileFD = -1;
        try
        {
            // fchmod(2) has to happen *before* the bind(2). sockFD's file mode
            // will be used in creating the filesystem-object in bind(2).
            int r = Posix.Fchmod(sockFD, (uint)(mode.Value & ~AbiLinux.FileTypeMask));
            if (r < 0)
            {
                return HostErrno.FromResult(r);
            }
            Span<byte> sa = stackalloc byte[112];
            int len = Fs.SockaddrUnix(socketPath, sa);
            r = len < 0 ? -(int)Errno.EINVAL : Posix.BindRaw(sockFD, sa[..len]);
            if (r < 0)
            {
                return HostErrno.FromResult(r);
            }
            bound = true;

            var e = Fs.TryOpen(HostFD, cname, 0, out sockFileFD);
            if (e != Errno.NOERRNO)
            {
                sockFileFD = -1;
                return e;
            }
            e = Fs.Fchown(sockFileFD, uid, gid);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            // Stat the socket.
            e = Fs.FstatTo(sockFileFD, out var sockStat);
            if (e != Errno.NOERRNO)
            {
                return e;
            }
            // Create an FD that will be donated to the sandbox.
            int sockFDToDonate = Posix.Dup(sockFD);
            if (sockFDToDonate < 0)
            {
                return HostErrno.FromResult(sockFDToDonate);
            }
            release = true;

            var socketControlFD = NewChild(sockFileFD, this, name, new FileMode(AbiLinux.ModeSocket));
            var bsfd = new BoundSocketFDLisa(sockFD);
            bsfd.Init(socketControlFD, bsfd);
            child = socketControlFD;
            childStat = sockStat;
            boundSocketFD = bsfd;
            hostFD = sockFDToDonate;
            return Errno.NOERRNO;
        }
        finally
        {
            if (!release)
            {
                // Go's cleanups run in reverse order of their addition.
                if (sockFileFD >= 0)
                {
                    Posix.Close(sockFileFD);
                }
                if (bound)
                {
                    Posix.Unlinkat(HostFD, cname, 0);
                }
                Posix.Close(sockFD);
            }
        }
    }

    public Errno Unlink(ByteString name, uint flags)
    {
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            return Errno.EINVAL;
        }
        return HostErrno.FromResult(Posix.Unlinkat(HostFD, cname, (int)flags));
    }

    public Errno RenameAt(ByteString oldName, IControlFDImpl newDir, ByteString newName) =>
        RenameAt2(oldName, newDir, newName, 0);

    // Go: fsutil.RenameAt2, whose errors go through syserr.FromHost.
    public Errno RenameAt2(ByteString oldName, IControlFDImpl newDir, ByteString newName, uint flags)
    {
        Span<byte> o = stackalloc byte[256];
        Span<byte> n = stackalloc byte[256];
        scoped ReadOnlySpan<byte> co = default, cn = default;
        if ((!oldName.IsEmpty && !Fs.CStr(oldName, o, out co)) || (!newName.IsEmpty && !Fs.CStr(newName, n, out cn)))
        {
            return Errno.EINVAL;
        }
        int r = Posix.Renameat2(HostFD, co, ((ControlFDLisa)newDir).HostFD, cn, flags);
        return r < 0 ? Gvx.Syserr.FromHost(-r).ToError() : Errno.NOERRNO;
    }

    public void Renamed()
    {
        // controlFDLisa does not have any state to update on rename.
    }

    // Returns the NUL-terminated host path of this FD's node.
    private byte[] CPath()
    {
        ReadOnlySpan<byte> p = Node().FilePath().Span;
        byte[] b = new byte[p.Length + 1];
        p.CopyTo(b);
        return b;
    }

    public Errno GetXattr(ByteString name, uint size, PayloadGetter getValueBuf, out ushort n)
    {
        n = 0;
        // getxattr(2) called with size 0 should return the attribute size. As
        // a result, we need to return the entire attribute here so that the
        // sentry can return the correct value.
        if (size > AbiLinux.XATTR_SIZE_MAX || size == 0)
        {
            size = AbiLinux.XATTR_SIZE_MAX;
        }
        Span<byte> data = getValueBuf.Get(size);
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            return Errno.EINVAL;
        }
        long r;
        if (IsSocket() || IsSymlink())
        {
            // Sockets and symlinks use O_PATH host FDs. However, fgetxattr(2)
            // fails with EBADF for O_PATH FDs. Use lgetxattr(2) instead.
            r = Posix.Lgetxattr(CPath(), cname, data);
        }
        else
        {
            r = Posix.Fgetxattr(HostFD, cname, data);
        }
        n = (ushort)r;
        return HostErrno.FromResult(r);
    }

    public Errno SetXattr(ByteString name, ByteString value, uint flags)
    {
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            return Errno.EINVAL;
        }
        if (IsSocket() || IsSymlink())
        {
            // Sockets and symlinks use O_PATH host FDs. However, fsetxattr(2)
            // fails with EBADF for O_PATH FDs. Use lsetxattr(2) instead.
            return HostErrno.FromResult(Posix.Lsetxattr(CPath(), cname, value.Span, (int)flags));
        }
        return HostErrno.FromResult(Posix.Fsetxattr(HostFD, cname, value.Span, (int)flags));
    }

    private long ListXattrRaw(Span<byte> data)
    {
        if (IsSocket() || IsSymlink())
        {
            // Sockets and symlinks use O_PATH host FDs. However,
            // flistxattr(2) fails with EBADF for O_PATH FDs. Use llistxattr(2)
            // instead.
            return Posix.Llistxattr(CPath(), data);
        }
        return Posix.Flistxattr(HostFD, data);
    }

    public Errno ListXattr(ulong size, out StringArray names)
    {
        names = default;
        // listxattr(2) called with size 0 should return the list size. As a
        // result, we need to return the entire list here so that the sentry
        // can return the correct value.
        if (size > AbiLinux.XATTR_LIST_MAX || size == 0)
        {
            size = AbiLinux.XATTR_LIST_MAX;
        }
        byte[] buf = ArrayPool<byte>.Shared.Rent(AbiLinux.XATTR_LIST_MAX);
        try
        {
            Span<byte> data = buf.AsSpan(0, (int)size);
            // Go: a nil buffer would ask for the size; size is never 0 here.
            long sz = ListXattrRaw(data);
            if (sz < 0)
            {
                return HostErrno.FromResult(sz);
            }
            data = data[..(int)sz];
            var list = new List<byte[]>();
            while (data.Length > 0)
            {
                int i = data.IndexOf((byte)0);
                if (i < 0)
                {
                    break;
                }
                list.Add(data[..i].ToArray());
                data = data[(i + 1)..];
            }
            // Go returns a nil slice when there are no names.
            names = new StringArray(list.Count == 0 ? null! : [.. list]);
            return Errno.NOERRNO;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buf);
        }
    }

    public Errno RemoveXattr(ByteString name)
    {
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            return Errno.EINVAL;
        }
        if (IsSocket() || IsSymlink())
        {
            // Sockets and symlinks use O_PATH host FDs. However,
            // fremovexattr(2) fails with EBADF for O_PATH FDs. Use
            // lremovexattr(2) instead.
            return HostErrno.FromResult(Posix.Lremovexattr(CPath(), cname));
        }
        return HostErrno.FromResult(Posix.Fremovexattr(HostFD, cname));
    }
}

/// <summary>The open FD of fsgofer (Go: openFDLisa).</summary>
internal sealed class OpenFDLisa(int hostFD, bool virtualInos) : OpenFD, IOpenFDImpl
{
    /// <summary>The host file descriptor for syscalls.</summary>
    internal int HostFD = hostFD;

    // Go reads config.InodeNumbers on every Getdent64 call; it never changes.
    private readonly bool _virtualInos = virtualInos;

    public OpenFD FD() => this;

    public void Close()
    {
        if (HostFD >= 0)
        {
            Posix.Close(HostFD);
            HostFD = -1;
        }
    }

    public Errno Stat(out Statx stat) => Fs.FstatTo(HostFD, out stat);

    public Errno Sync() => HostErrno.FromResult(Posix.Fsync(HostFD));

    /// <summary>Go: rwfd.ReadWriter.WriteAt.</summary>
    public Errno Write(ReadOnlySpan<byte> buf, ulong off, out ulong n)
    {
        long c = 0;
        long o = (long)off;
        Errno err = Errno.NOERRNO;
        while (buf.Length > 0)
        {
            long m = Posix.Pwrite(HostFD, buf, o);
            if (m < 0)
            {
                err = HostErrno.FromResult(m);
                break;
            }
            c += m;
            buf = buf[(int)m..];
            o += m;
        }
        n = (ulong)c;
        return err;
    }

    /// <summary>Go: rwfd.ReadWriter.ReadAt, with io.EOF dropped and any other error discarding the count.</summary>
    public Errno Read(Span<byte> buf, ulong off, out ulong n)
    {
        long c = 0;
        long o = (long)off;
        while (buf.Length > 0)
        {
            long m = Posix.Pread(HostFD, buf, o);
            if (m == 0)
            {
                // io.EOF.
                break;
            }
            if (m < 0)
            {
                n = 0;
                return HostErrno.FromResult(m);
            }
            c += m;
            buf = buf[(int)m..];
            o += m;
        }
        n = (ulong)c;
        return Errno.NOERRNO;
    }

    public Errno Allocate(ulong mode, ulong off, ulong length) =>
        HostErrno.FromResult(Posix.Fallocate(HostFD, (int)(uint)mode, (long)off, (long)length));

    public Errno Flush() => Errno.NOERRNO;

    /// <summary>Records host dirents, statting each one for virtual inode numbers.</summary>
    private ref struct DirentVisitor : Gvx.Fsutil.IDirentHandler
    {
        public DirentRecorder Recorder;
        public int HostFD;
        public bool VirtualInos;
        public int BytesRead;
        public OpenFDLisa Owner;

        public void Handle(ulong ino, long off, byte ftype, ReadOnlySpan<byte> name, ushort reclen)
        {
            var dirent = new Dirent64
            {
                Ino = ino,
                Off = (ulong)off,
                Type = ftype,
                Name = new SizedString(name.ToArray()),
            };
            if (VirtualInos)
            {
                // The client also wants the device ID, which incurs an
                // additional syscall per dirent.
                if (!StatDev(HostFD, name, out ulong dev, out Errno err))
                {
                    Owner.WarnSkip(name, err);
                    return;
                }
                dirent.DevMinor = (uint)((dev & 0xff) | ((dev >> 12) & 0xffffff00));
                dirent.DevMajor = (uint)(((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000));
            }
            Recorder.Record(in dirent);
            BytesRead += reclen;
        }
    }

    // Go: fsutil.StatAt, whose errors go through syserr.FromHost.
    private static bool StatDev(int dirFD, ReadOnlySpan<byte> name, out ulong dev, out Errno err)
    {
        dev = 0;
        Span<byte> scratch = stackalloc byte[256];
        if (!Fs.CStr(name, scratch, out var cname))
        {
            err = Errno.EINVAL;
            return false;
        }
        Span<byte> raw = stackalloc byte[256];
        int r = Posix.Fstatat(dirFD, cname, raw, AbiLinux.AT_SYMLINK_NOFOLLOW);
        if (r < 0)
        {
            err = Gvx.Syserr.FromHost(-r).ToError();
            return false;
        }
        err = Errno.NOERRNO;
        dev = BinaryPrimitives.ReadUInt64LittleEndian(raw);
        return true;
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private void WarnSkip(ReadOnlySpan<byte> name, Errno err) =>
        Log.Warningf($"Getdent64: skipping file {GoText.Quote(GoPath.Join(ControlFD().FD().Node().FilePath().ToString(), System.Text.Encoding.UTF8.GetString(name)))} with failed stat, err: {err.Message()}");

    public Errno Getdent64(uint count, bool seek0, ref DirentRecorder recordDirent)
    {
        if (seek0)
        {
            long r = Posix.Lseek(HostFD, 0, 0);
            if (r < 0)
            {
                return HostErrno.FromResult(r);
            }
        }
        // Go uses an 8 KiB stack array; a pooled array keeps the parsed
        // names from escaping in the visitor.
        byte[] direntsBuf = ArrayPool<byte>.Shared.Rent(8192);
        // The visitor works on a copy of the recorder, which goes back to the
        // caller at the end.
        var v = new DirentVisitor { Recorder = recordDirent, HostFD = HostFD, VirtualInos = _virtualInos, Owner = this };
        try
        {
            return Getdent64Loop(count, direntsBuf, ref v);
        }
        finally
        {
            recordDirent = v.Recorder;
            ArrayPool<byte>.Shared.Return(direntsBuf);
        }
    }

    private static Errno Getdent64Loop(uint count, byte[] direntsBuf, ref DirentVisitor v)
    {
        while (v.BytesRead < (int)count)
        {
            int bufEnd = 8192;
            int remaining = (int)count - v.BytesRead;
            if (remaining < bufEnd)
            {
                bufEnd = remaining;
            }
            long n = Posix.Getdents64(v.HostFD, direntsBuf.AsSpan(0, bufEnd));
            if (n < 0)
            {
                var err = HostErrno.FromResult(n);
                if (err == Errno.EINVAL && bufEnd < FsutilPkg.UnixDirentMaxSize)
                {
                    // getdents64(2) returns EINVAL is returned when the result
                    // buffer is too small. If bufEnd is smaller than the max
                    // size of unix.Dirent, then just break here to return all
                    // dirents collected till now.
                    break;
                }
                return err;
            }
            if (n <= 0)
            {
                break;
            }
            FsutilPkg.ParseDirents(direntsBuf.AsSpan(0, (int)n), ref v);
        }
        return Errno.NOERRNO;
    }

    public void Renamed()
    {
        // openFDLisa does not have any state to update on rename.
    }
}

/// <summary>A host socket the sandbox bound (Go: boundSocketFDLisa).</summary>
internal sealed class BoundSocketFDLisa(int sock) : BoundSocketFD, IBoundSocketFDImpl
{
    private int _sock = sock;

    public BoundSocketFD FD() => this;

    public void Close()
    {
        int s = Interlocked.Exchange(ref _sock, -1);
        if (s >= 0)
        {
            Posix.Close(s);
        }
    }

    public Errno Listen(int backlog) => HostErrno.FromResult(Posix.ListenRaw(Volatile.Read(ref _sock), backlog));

    public Errno Accept(out int fd, out ByteString peerAddr)
    {
        peerAddr = default;
        int nfd = Posix.Accept4(Volatile.Read(ref _sock), AbiLinux.O_NONBLOCK | AbiLinux.O_CLOEXEC);
        if (nfd < 0)
        {
            fd = -1;
            return HostErrno.FromResult(nfd);
        }
        // Return an empty peer address so that we don't leak the actual host
        // address.
        fd = nfd;
        return Errno.NOERRNO;
    }
}

// Port of pkg/sentry/fsimpl/devpts/devpts.go and root_inode_refs.go: a
// filesystem that behaves like Linux devpts.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using FileMode = Gvx.Abi.FileMode;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KInode = Gvx.Sentry.Fsimpl.Kernfs.Inode;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;
using VfsFns = Gvx.Sentry.Vfs.Vfs;

namespace Gvx.Sentry.Fsimpl.Devpts;

/// <summary>Package constants of devpts.</summary>
public static class Devpts
{
    /// <summary>The filesystem name.</summary>
    public const string Name = "devpts";

    // The root mode. Linux never applies the mode option to it
    // (fs/devpts/inode.c:devpts_fill_super).
    internal const ushort RootMode = 0x1ED; // 0755

    // The replica mode without the mode option (DEVPTS_DEFAULT_MODE).
    internal const ushort DefaultReplicaMode = 0x180; // 0600

    // The ptmx mode without the ptmxmode option (DEVPTS_DEFAULT_PTMX_MODE).
    internal const ushort DefaultPtmxMode = 0;

    // Parses an unsigned decimal or octal number of at most 32 bits, as
    // strconv.ParseUint(s, base, 32) does.
    internal static bool ParseUint32(ReadOnlySpan<char> s, int numBase, out uint v)
    {
        v = 0;
        if (s.IsEmpty)
        {
            return false;
        }
        ulong acc = 0;
        foreach (char c in s)
        {
            int d = c - '0';
            if (d < 0 || d >= numBase)
            {
                return false;
            }
            acc = acc * (ulong)numBase + (ulong)d;
            if (acc > uint.MaxValue)
            {
                return false;
            }
        }
        v = (uint)acc;
        return true;
    }

    internal static bool ParseUint32(ReadOnlySpan<byte> s, out uint v)
    {
        v = 0;
        if (s.IsEmpty)
        {
            return false;
        }
        ulong acc = 0;
        foreach (byte c in s)
        {
            int d = c - '0';
            if (d < 0 || d > 9)
            {
                return false;
            }
            acc = acc * 10 + (ulong)d;
            if (acc > uint.MaxValue)
            {
                return false;
            }
        }
        v = (uint)acc;
        return true;
    }
}

/// <summary>The mount options of a devpts filesystem (Go fileSystemOpts).</summary>
internal struct FileSystemOpts
{
    public ushort Mode;
    public ushort PtmxMode;
    public KUID Uid;
    public KGID Gid;

    // Whether the uid and gid options were given. Without them, replicas
    // belong to their creator (fs/devpts/inode.c:devpts_pty_new).
    public bool SetUid;
    public bool SetGid;
}

/// <summary>The devpts filesystem type (Go FilesystemType).</summary>
public sealed partial class FilesystemType : IFilesystemType
{
    private readonly System.Threading.Lock _initMu = new();
    private bool _initDone;
    private Errno _initErr;

    // The filesystem behind every mount without newinstance, and its root.
    private VfsFilesystem? _fs;
    private VfsDentry? _root;

    /// <inheritdoc/>
    public string Name() => Devpts.Name;

    /// <inheritdoc/>
    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out VfsDentry? root)
    {
        fs = null;
        root = null;
        var mopts = VfsFns.GenericParseMountOptions(opts.Data ?? "");
        var fsOpts = new FileSystemOpts
        {
            Mode = Devpts.DefaultReplicaMode,
            PtmxMode = Devpts.DefaultPtmxMode,
            Uid = creds.FilesystemKUID,
            Gid = creds.FilesystemKGID,
        };
        if (mopts.Remove("mode", out string? modeStr))
        {
            if (!Devpts.ParseUint32(modeStr, 8, out uint mode))
            {
                Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: invalid mode: {GoText.Quote(modeStr)}");
                return Errno.EINVAL;
            }
            fsOpts.Mode = (ushort)(mode & 0x1FF);
        }
        if (mopts.Remove("ptmxmode", out modeStr))
        {
            if (!Devpts.ParseUint32(modeStr, 8, out uint mode))
            {
                Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: invalid ptmxmode: {GoText.Quote(modeStr)}");
                return Errno.EINVAL;
            }
            fsOpts.PtmxMode = (ushort)(mode & 0x1FF);
        }
        if (mopts.Remove("uid", out string? uidStr))
        {
            if (!Devpts.ParseUint32(uidStr, 10, out uint uid))
            {
                Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: invalid uid: {GoText.Quote(uidStr)}");
                return Errno.EINVAL;
            }
            KUID kuid = creds.UserNamespace.MapToKUID(new UID(uid));
            if (!kuid.Ok())
            {
                Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: unmapped uid: {uid}");
                return Errno.EINVAL;
            }
            fsOpts.Uid = kuid;
            fsOpts.SetUid = true;
        }
        if (mopts.Remove("gid", out string? gidStr))
        {
            if (!Devpts.ParseUint32(gidStr, 10, out uint gid))
            {
                Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: invalid gid: {GoText.Quote(gidStr)}");
                return Errno.EINVAL;
            }
            KGID kgid = creds.UserNamespace.MapToKGID(new GID(gid));
            if (!kgid.Ok())
            {
                Log.Warningf($"tmpfs.FilesystemType.GetFilesystem: unmapped gid: {gid}");
                return Errno.EINVAL;
            }
            fsOpts.Gid = kgid;
            fsOpts.SetGid = true;
        }
        bool newinstance = mopts.Remove("newinstance");
        if (mopts.Count != 0)
        {
            Log.Warningf($"devpts.FilesystemType.GetFilesystem: unknown options: {mopts.Count}");
            return Errno.EINVAL;
        }

        if (newinstance)
        {
            Errno nerr = NewFilesystem(ctx, vfsObj, creds, fsOpts, out var nfs, out var nroot);
            if (nerr != Errno.NOERRNO)
            {
                return nerr;
            }
            fs = nfs!.VFSFilesystem();
            root = nroot!.VFSDentry();
            return Errno.NOERRNO;
        }

        lock (_initMu)
        {
            if (!_initDone)
            {
                _initDone = true;
                _initErr = NewFilesystem(ctx, vfsObj, creds, fsOpts, out var ifs, out var iroot);
                if (_initErr == Errno.NOERRNO)
                {
                    _fs = ifs!.VFSFilesystem();
                    _root = iroot!.VFSDentry();
                }
            }
        }
        if (_initErr != Errno.NOERRNO)
        {
            return _initErr;
        }
        _fs!.IncRef();
        _root!.IncRef();
        fs = _fs;
        root = _root;
        return Errno.NOERRNO;
    }

    /// <inheritdoc/>
    public void Release(IContext ctx)
    {
        if (_fs is not null)
        {
            _root!.DecRef(ctx);
            _fs.DecRef(ctx);
        }
    }

    // Creates a filesystem with its root directory and ptmx (Go newFilesystem).
    private Errno NewFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, FileSystemOpts opts, out DevptsFilesystem? fs, out KDentry? rootD)
    {
        fs = null;
        rootD = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint devMinor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var nfs = new DevptsFilesystem(devMinor);
        nfs.VFSFilesystem().Init(vfsObj, this, nfs);

        // The root directory is always inode 1. Linux fixes its mode and
        // ownership (devpts_fill_super and inode_init_always).
        var root = new RootInode(opts);
        root.InitAttrsWithIDs(ctx, creds.UserNamespace.MapToKUID(AuthPkg.RootUID), creds.UserNamespace.MapToKGID(AuthPkg.RootGID),
            Linux.UNNAMED_MAJOR, devMinor, 1, new FileMode((ushort)(Linux.ModeDirectory | Devpts.RootMode)));
        root.Children.Init(default);
        root.InitRefs();

        var d = new KDentry();
        d.InitRoot(nfs, root);

        // ptmx is always inode 2 (mknod_ptmx).
        var master = new MasterInode(root);
        master.InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, devMinor, 2, new FileMode((ushort)(Linux.ModeCharacterDevice | opts.PtmxMode)));
        uint links = root.Children.Populate([new KeyValuePair<string, KInode>("ptmx", master)]);
        root.IncLinks(links);
        fs = nfs;
        rootD = d;
        return Errno.NOERRNO;
    }
}

/// <summary>A devpts filesystem (Go filesystem).</summary>
internal sealed partial class DevptsFilesystem(uint devMinor) : KFilesystem
{
    public readonly uint DevMinor = devMinor;

    public override void Release(IContext ctx)
    {
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    public override string MountOptions() => "";
}

/// <summary>The root directory of a devpts mount (Go rootInode).</summary>
internal sealed partial class RootInode : OrderedChildrenInode, ICheckedObject
{
    private AtomicRefCount _refs;
    internal readonly FileLocks Locks = new();

    /// <summary>The ptmx inode. Go declares it but never sets it, and checkpoints save it.</summary>
    internal MasterInode? Master;

    internal readonly System.Threading.Lock Mu = new();

    /// <summary>The mount options. Immutable.</summary>
    internal readonly FileSystemOpts Opts;

    /// <summary>Replica inodes by pty index. Protected by Mu.</summary>
    internal readonly Dictionary<uint, ReplicaInode> Replicas = [];

    /// <summary>Nodes of terminals that devpts does not implement. Protected by Mu.</summary>
    internal readonly Dictionary<uint, ExternalReplica> Externals = [];

    // The next pty index. Protected by Mu.
    private uint _nextIdx;

    public RootInode(FileSystemOpts opts) => Opts = opts;

    public void InitRefs() => _refs.InitRefs(this);

    public override void IncRef() => _refs.IncRef(this);

    public override bool TryIncRef() => _refs.TryIncRef(this);

    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Children.Destroy(ctx);
        }
    }

    public string RefType() => "devpts.rootInode";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;

    public override Errno StatFS(IContext ctx, VfsFilesystem fs, out Statfs statfs)
    {
        statfs = VfsFns.GenericStatFS(Linux.DEVPTS_SUPER_MAGIC);
        return Errno.NOERRNO;
    }

    /// <summary>Creates a terminal and its pts node (Go allocateTerminal).</summary>
    internal Errno AllocateTerminal(IContext ctx, Credentials creds, out Terminal? t)
    {
        t = null;
        lock (Mu)
        {
            Errno err = AllocateIndexLocked(out uint idx);
            if (err != Errno.NOERRNO)
            {
                return err;
            }
            var term = new Terminal(idx, this);
            term.MasterKTTY = TTY.NewTTY(idx, term);
            term.ReplicaKTTY = TTY.NewTTY(idx, term);
            // Job control ioctls on the master apply to the replica
            // (tty_pair_get_tty), so the controlling terminal is the replica.
            term.MasterKTTY.SetDeviceID(Linux.UNIX98_PTY_REPLICA_MAJOR, idx);
            term.ReplicaKTTY.SetDeviceID(Linux.UNIX98_PTY_REPLICA_MAJOR, idx);
            term.Ld = new LineDiscipline(Linux.DefaultReplicaTermios, term);
            var replica = new ReplicaInode(this, term);
            InitReplicaAttrs(ctx, replica, creds, idx);
            Replicas[idx] = replica;
            t = term;
            return Errno.NOERRNO;
        }
    }

    /// <summary>Returns an unused pty index (Go allocateIndexLocked).</summary>
    internal Errno AllocateIndexLocked(out uint idx)
    {
        idx = 0;
        if (_nextIdx == uint.MaxValue)
        {
            return Errno.ENOMEM;
        }
        idx = _nextIdx;
        _nextIdx++;
        if (Replicas.ContainsKey(idx) || Externals.ContainsKey(idx))
        {
            throw new InvalidOperationException($"pty index collision; index {idx} already exists");
        }
        return Errno.NOERRNO;
    }

    /// <summary>Initializes the attributes of the replica with index idx (Go initReplicaAttrs).</summary>
    internal void InitReplicaAttrs(IContext ctx, KInode attrs, Credentials creds, uint idx)
    {
        // The uid and gid options name the owner; without them the creator
        // owns the replica (devpts_pty_new).
        KUID uid = Opts.SetUid ? Opts.Uid : creds.FilesystemKUID;
        KGID gid = Opts.SetGid ? Opts.Gid : creds.FilesystemKGID;
        // Linux uses pty index + 3 as the inode number.
        attrs.InitAttrsWithIDs(ctx, uid, gid, DevMajor(), DevMinor(), idx + 3UL, new FileMode((ushort)(Linux.ModeCharacterDevice | Opts.Mode)));
    }

    /// <summary>Hangs up the replica and removes it when the master closes (Go masterClose).</summary>
    internal void MasterClose(IContext ctx, Terminal t)
    {
        // Linux pty_close calls tty_vhangup(tty->link).
        t.ReplicaKTTY.Hangup(ctx);
        ReplicaInode? ri;
        lock (Mu)
        {
            if (!Replicas.Remove(t.N, out ri))
            {
                throw new InvalidOperationException($"pty with index {t.N} does not exist");
            }
        }
        // Drop the reference taken by AllocateTerminal.
        ri.DecRef(ctx);
    }

    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        opts.Flags &= (uint)(Linux.O_ACCMODE | Linux.O_CREAT | Linux.O_EXCL | Linux.O_TRUNC |
            Linux.O_DIRECTORY | Linux.O_NOFOLLOW | Linux.O_NONBLOCK | Linux.O_NOCTTY);
        Errno err = GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), Children, Locks, opts,
            new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndStaticEntries }, out GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out KInode? inode)
    {
        // A static entry.
        if (Children.Lookup(ctx, name, out inode) == Errno.NOERRNO)
        {
            return Errno.NOERRNO;
        }
        inode = null;
        if (!Devpts.ParseUint32(name, out uint idx))
        {
            return Errno.ENOENT;
        }
        lock (Mu)
        {
            // The reference passes to the dentry.
            if (Replicas.TryGetValue(idx, out var ri))
            {
                ri.IncRef();
                inode = ri;
                return Errno.NOERRNO;
            }
            if (Externals.TryGetValue(idx, out var er))
            {
                er.IncRef();
                inode = er;
                return Errno.NOERRNO;
            }
        }
        return Errno.ENOENT;
    }

    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset)
    {
        lock (Mu)
        {
            TouchAtime(ctx, mnt);
            newOffset = offset;
            if (relOffset >= Replicas.Count + Externals.Count)
            {
                return Errno.NOERRNO;
            }
            var ids = new List<(uint Id, ulong Ino)>(Replicas.Count + Externals.Count);
            foreach (var (id, ri) in Replicas)
            {
                ids.Add((id, ri.Ino()));
            }
            foreach (var (id, er) in Externals)
            {
                ids.Add((id, er.Ino()));
            }
            ids.Sort((a, b) => a.Id.CompareTo(b.Id));
            for (int i = (int)relOffset; i < ids.Count; i++)
            {
                var dirent = new Dirent
                {
                    Name = ByteString.FromString(ids[i].Id.ToString(CultureInfo.InvariantCulture)),
                    Type = Linux.DT_CHR,
                    Ino = ids[i].Ino,
                    NextOff = newOffset + 1,
                };
                Errno err = cb.Handle(dirent);
                if (err != Errno.NOERRNO)
                {
                    return err;
                }
                newOffset++;
            }
            return Errno.NOERRNO;
        }
    }
}

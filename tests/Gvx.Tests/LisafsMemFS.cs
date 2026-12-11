// The in-memory lisafs server fixture. Twin of oracle/lisafs_memfs_test.go;
// the two must stay identical. Results depend only on the request sequence:
// inode numbers and times come from counters, listings are sorted, and host
// FDs are /dev/null descriptors.

using Gvx.Errors;
using Gvx.Interop;
using Gvx.Lisafs;
using AbiLinux = Gvx.Abi.Linux;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Tests;

internal sealed class MemInode
{
    public ulong Ino;
    public ushort Mode;
    public uint Uid, Gid;
    public uint Nlink;
    public uint RdevMajor, RdevMinor;
    public byte[] Data = [];
    public ByteString Target;
    public Dictionary<ByteString, MemInode>? Children;
    public Dictionary<ByteString, ByteString>? Xattrs;
    public long Atime, Mtime, Ctime, Btime;

    public bool IsDir => (Mode & AbiLinux.S_IFMT) == AbiLinux.S_IFDIR;

    public void Resize(ulong size)
    {
        var data = new byte[size];
        Data.AsSpan(0, (int)Math.Min((ulong)Data.Length, size)).CopyTo(data);
        Data = data;
    }
}

internal sealed class MemFS
{
    public readonly Lock Mu = new();
    public ulong NextIno;
    private long _clock;
    public readonly MemInode Root;

    public MemFS() => Root = NewInode(AbiLinux.S_IFDIR | 0x1ed, 0, 0);

    /// <summary>Advances the logical clock. Callers hold Mu.</summary>
    public long Tick() => ++_clock;

    public MemInode NewInode(int mode, uint uid, uint gid)
    {
        NextIno++;
        long t = Tick();
        var i = new MemInode { Ino = NextIno, Mode = (ushort)mode, Uid = uid, Gid = gid, Nlink = 1, Atime = t, Mtime = t, Ctime = t, Btime = t };
        if (i.IsDir)
        {
            i.Children = [];
            i.Nlink = 2;
        }
        return i;
    }

    /// <summary>Populates the tree before serving; path is relative to the root.</summary>
    public MemInode Add(string path, int mode, string data)
    {
        var dir = Root;
        var parts = path.Split('/');
        foreach (var p in parts[..^1])
        {
            dir = dir.Children![ByteString.FromString(p)];
        }
        var i = NewInode(mode, 1000, 1000);
        if ((mode & AbiLinux.S_IFMT) == AbiLinux.S_IFLNK)
        {
            i.Target = ByteString.FromString(data);
        }
        else
        {
            i.Data = System.Text.Encoding.UTF8.GetBytes(data);
        }
        Link(dir, ByteString.FromString(parts[^1]), i);
        return i;
    }

    /// <summary>Inserts i into dir. Callers hold Mu.</summary>
    public void Link(MemInode dir, ByteString name, MemInode i)
    {
        dir.Children![name] = i;
        if (i.IsDir)
        {
            dir.Nlink++;
        }
        long t = Tick();
        dir.Mtime = t;
        dir.Ctime = t;
    }

    public static (uint, uint) Owner(uint uid, uint gid) =>
        (uid == Lisafs.Lisafs.NoUID ? 0 : uid, gid == Lisafs.Lisafs.NoGID ? 0 : gid);

    public static Statx Stat(MemInode i)
    {
        ulong size = (ulong)i.Data.Length;
        switch (i.Mode & AbiLinux.S_IFMT)
        {
            case AbiLinux.S_IFDIR:
                size = (ulong)i.Children!.Count;
                break;
            case AbiLinux.S_IFLNK:
                size = (ulong)i.Target.Length;
                break;
        }
        return new Statx
        {
            Mask = AbiLinux.STATX_BASIC_STATS,
            Blksize = 4096,
            Nlink = i.Nlink,
            UID = i.Uid,
            GID = i.Gid,
            Mode = i.Mode,
            Ino = i.Ino,
            Size = size,
            Blocks = (size + 511) / 512,
            Atime = new StatxTimestamp { Sec = i.Atime },
            Btime = new StatxTimestamp { Sec = i.Btime },
            Ctime = new StatxTimestamp { Sec = i.Ctime },
            Mtime = new StatxTimestamp { Sec = i.Mtime, Nsec = 5 },
            RdevMajor = i.RdevMajor,
            RdevMinor = i.RdevMinor,
            DevMinor = 7,
        };
    }

    public static int DevNull()
    {
        int fd = Posix.Open("/dev/null"u8, 2 | 0x80000 /* O_RDWR | O_CLOEXEC */, 0);
        if (fd < 0)
        {
            throw new InvalidOperationException($"open /dev/null: {fd}");
        }
        return fd;
    }

    /// <summary>The tree both the golden and the benchmark serve.</summary>
    public static MemFS NewServerFS()
    {
        var fs = new MemFS();
        fs.Add("file", AbiLinux.S_IFREG | 0x1a4, "0123456789abcdefghij");
        fs.Add("dir", AbiLinux.S_IFDIR | 0x1ed, "");
        fs.Add("dir/sub", AbiLinux.S_IFDIR | 0x1c0, "");
        fs.Add("dir/f2", AbiLinux.S_IFREG | 0x180, "dir file");
        fs.Add("lnk", AbiLinux.S_IFLNK | 0x1ff, "dir/sub");
        fs.Add("null", AbiLinux.S_IFCHR | 0x1b6, "");
        fs.Root.Children![ByteString.FromString("file")].Xattrs = new()
        {
            [ByteString.FromString("user.a")] = ByteString.FromString("va"),
            [ByteString.FromString("user.b")] = ByteString.FromString("longer value"),
        };
        return fs;
    }
}

internal sealed class MemConnImpl(MemFS fs, uint maxSize, MID[] supported) : IConnectionImpl
{
    public Errno Mount(Connection c, Node mountNode, out ControlFD? fd, out Statx stat, out int hostFD)
    {
        fd = null;
        stat = default;
        hostFD = -1;
        MemInode i;
        lock (fs.Mu)
        {
            i = fs.Root;
            foreach (var p in mountNode.FilePath().ToString().Split('/'))
            {
                if (p.Length == 0)
                {
                    continue;
                }
                if (i.Children is null || !i.Children.TryGetValue(ByteString.FromString(p), out var next))
                {
                    return Errno.ENOENT;
                }
                i = next;
            }
            stat = MemFS.Stat(i);
        }
        var cfd = new MemControlFD(fs, i);
        mountNode.IncRef();
        cfd.Init(c, mountNode, new FileMode(i.Mode), cfd);
        fd = cfd;
        return Errno.NOERRNO;
    }

    public MID[] SupportedMessages() => supported;

    public uint MaxMessageSize() => maxSize;

    /// <summary>Every message the server handles.</summary>
    public static MID[] AllMIDs()
    {
        var ms = new List<MID>();
        for (var m = MID.Mount; m <= MID.ConnectWithGroups; m++)
        {
            ms.Add(m);
        }
        return [.. ms];
    }
}

internal sealed class MemControlFD(MemFS fs, MemInode inode) : ControlFD, IControlFDImpl
{
    public readonly MemFS Fs = fs;
    public readonly MemInode Inode = inode;

    private struct ChildLookup(ByteString name) : IChildrenVisitor
    {
        public Node? Child;

        public void Visit(Node parent)
        {
            Child = parent.LookupChildLocked(name);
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

    /// <summary>Opens a control FD on child i of this FD's node.</summary>
    public MemControlFD NewChild(ByteString name, MemInode i)
    {
        var lookup = new ChildLookup(name);
        Node().WithChildrenMu(ref lookup);
        var child = new MemControlFD(Fs, i);
        child.Init(Conn(), lookup.Child!, new FileMode(i.Mode), child);
        return child;
    }

    public ControlFD FD() => this;

    public void Close()
    {
    }

    public Errno Stat(out Statx stat)
    {
        lock (Fs.Mu)
        {
            stat = MemFS.Stat(Inode);
        }
        return Errno.NOERRNO;
    }

    public uint SetStat(in SetStatReq stat, out Errno failureErr)
    {
        lock (Fs.Mu)
        {
            var i = Inode;
            uint failureMask = 0;
            failureErr = Errno.NOERRNO;
            if ((stat.Mask & AbiLinux.STATX_MODE) != 0)
            {
                i.Mode = (ushort)((i.Mode & AbiLinux.S_IFMT) | (int)(stat.Mode & 0xfff));
            }
            if ((stat.Mask & AbiLinux.STATX_UID) != 0)
            {
                i.Uid = stat.UID;
            }
            if ((stat.Mask & AbiLinux.STATX_GID) != 0)
            {
                i.Gid = stat.GID;
            }
            if ((stat.Mask & AbiLinux.STATX_SIZE) != 0)
            {
                if ((i.Mode & AbiLinux.S_IFMT) != AbiLinux.S_IFREG)
                {
                    failureMask |= AbiLinux.STATX_SIZE;
                    failureErr = Errno.EINVAL;
                }
                else
                {
                    i.Resize(stat.Size);
                    i.Mtime = Fs.Tick();
                }
            }
            if ((stat.Mask & AbiLinux.STATX_ATIME) != 0)
            {
                i.Atime = stat.Atime.Sec;
            }
            if ((stat.Mask & AbiLinux.STATX_MTIME) != 0)
            {
                i.Mtime = stat.Mtime.Sec;
            }
            i.Ctime = Fs.Tick();
            return failureMask;
        }
    }

    public Errno Walk(ByteString name, out ControlFD? child, out Statx childStat)
    {
        MemInode? ci;
        lock (Fs.Mu)
        {
            if (Inode.Children is null || !Inode.Children.TryGetValue(name, out ci))
            {
                child = null;
                childStat = default;
                return Errno.ENOENT;
            }
            childStat = MemFS.Stat(ci);
        }
        child = NewChild(name, ci);
        return Errno.NOERRNO;
    }

    public Errno WalkStat(StringArray path, ref StatRecorder recordStat)
    {
        lock (Fs.Mu)
        {
            var cur = Inode;
            var names = path.Strings ?? [];
            int start = 0;
            if (names.Length > 0 && names[0].Length == 0)
            {
                recordStat.Record(MemFS.Stat(cur));
                start = 1;
            }
            for (int k = start; k < names.Length; k++)
            {
                if (!cur.IsDir)
                {
                    return Errno.ENOTDIR;
                }
                if (!cur.Children!.TryGetValue(ByteString.FromOwned(names[k]), out var child))
                {
                    return Errno.NOERRNO;
                }
                recordStat.Record(MemFS.Stat(child));
                if ((child.Mode & AbiLinux.S_IFMT) == AbiLinux.S_IFLNK)
                {
                    return Errno.NOERRNO;
                }
                cur = child;
            }
            return Errno.NOERRNO;
        }
    }

    public Errno Open(uint flags, out OpenFD? openFD, out int hostFD)
    {
        openFD = null;
        hostFD = -1;
        lock (Fs.Mu)
        {
            switch (Inode.Mode & AbiLinux.S_IFMT)
            {
                case AbiLinux.S_IFSOCK:
                case AbiLinux.S_IFIFO:
                    return Errno.EPERM;
            }
            if ((flags & AbiLinux.O_TRUNC) != 0)
            {
                Inode.Data = [];
                Inode.Mtime = Fs.Tick();
            }
        }
        var o = new MemOpenFD(Fs, Inode);
        o.Init(this, flags, o);
        if ((Inode.Mode & AbiLinux.S_IFMT) == AbiLinux.S_IFCHR)
        {
            hostFD = MemFS.DevNull();
        }
        openFD = o;
        return Errno.NOERRNO;
    }

    /// <summary>Creates a child; the name "panic" throws to test the server's recovery.</summary>
    private Errno Create(ByteString name, int mode, uint uid, uint gid, out MemInode? i)
    {
        if (name.Span.SequenceEqual("panic"u8))
        {
            throw new InvalidOperationException("memfs: create panic");
        }
        lock (Fs.Mu)
        {
            if (Inode.Children!.ContainsKey(name))
            {
                i = null;
                return Errno.EEXIST;
            }
            var (u, g) = MemFS.Owner(uid, gid);
            i = Fs.NewInode(mode, u, g);
            Fs.Link(Inode, name, i);
            return Errno.NOERRNO;
        }
    }

    private void ChildResult(ByteString name, MemInode i, out ControlFD child, out Statx stat)
    {
        lock (Fs.Mu)
        {
            stat = MemFS.Stat(i);
        }
        child = NewChild(name, i);
    }

    public Errno OpenCreate(FileMode mode, uint uid, uint gid, ByteString name, uint flags, out ControlFD? child, out Statx childStat, out OpenFD? openFD, out int hostFD)
    {
        child = null;
        childStat = default;
        openFD = null;
        hostFD = -1;
        var e = Create(name, AbiLinux.S_IFREG | mode.Permissions().Value, uid, gid, out var i);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        ChildResult(name, i!, out var c, out childStat);
        var o = new MemOpenFD(Fs, i!);
        o.Init(c, flags, o);
        child = c;
        openFD = o;
        return Errno.NOERRNO;
    }

    public Errno Mkdir(FileMode mode, uint uid, uint gid, ByteString name, out ControlFD? child, out Statx childStat)
    {
        child = null;
        childStat = default;
        var e = Create(name, AbiLinux.S_IFDIR | mode.Permissions().Value, uid, gid, out var i);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        ChildResult(name, i!, out var c, out childStat);
        child = c;
        return Errno.NOERRNO;
    }

    public Errno Mknod(FileMode mode, uint uid, uint gid, ByteString name, uint minor, uint major, out ControlFD? child, out Statx childStat)
    {
        child = null;
        childStat = default;
        int ftype = mode.FileType().Value;
        if (ftype == 0)
        {
            ftype = AbiLinux.S_IFREG;
        }
        if (ftype == AbiLinux.S_IFDIR || ftype == AbiLinux.S_IFLNK)
        {
            return Errno.EINVAL;
        }
        var e = Create(name, ftype | mode.Permissions().Value, uid, gid, out var i);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        if (ftype == AbiLinux.S_IFCHR || ftype == AbiLinux.S_IFBLK)
        {
            i!.RdevMajor = major;
            i.RdevMinor = minor;
        }
        ChildResult(name, i!, out var c, out childStat);
        child = c;
        return Errno.NOERRNO;
    }

    public Errno Symlink(ByteString name, ByteString target, uint uid, uint gid, out ControlFD? child, out Statx childStat)
    {
        child = null;
        childStat = default;
        var e = Create(name, AbiLinux.S_IFLNK | 0x1ff, uid, gid, out var i);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        i!.Target = target;
        ChildResult(name, i, out var c, out childStat);
        child = c;
        return Errno.NOERRNO;
    }

    public Errno Link(IControlFDImpl dir, ByteString name, out ControlFD? child, out Statx childStat)
    {
        child = null;
        childStat = default;
        var d = (MemControlFD)dir;
        lock (Fs.Mu)
        {
            if (d.Inode.Children!.ContainsKey(name))
            {
                return Errno.EEXIST;
            }
            Inode.Nlink++;
            Inode.Ctime = Fs.Tick();
            Fs.Link(d.Inode, name, Inode);
        }
        d.ChildResult(name, Inode, out var c, out childStat);
        child = c;
        return Errno.NOERRNO;
    }

    public Errno StatFS(out StatFS statFS)
    {
        lock (Fs.Mu)
        {
            statFS = new StatFS { Type = 0x01021994, BlockSize = 4096, Blocks = 1000, BlocksFree = 600, BlocksAvailable = 500, Files = Fs.NextIno + 100, FilesFree = 100, NameLength = 255 };
        }
        return Errno.NOERRNO;
    }

    public Errno Readlink(PayloadGetter getLinkBuf, out ushort n)
    {
        lock (Fs.Mu)
        {
            var buf = getLinkBuf.Get((uint)Inode.Target.Length);
            Inode.Target.Span.CopyTo(buf);
            n = (ushort)Inode.Target.Length;
        }
        return Errno.NOERRNO;
    }

    public Errno Connect(uint sockType, out int sockFD)
    {
        if (sockType != 1 /* SOCK_STREAM */)
        {
            sockFD = -1;
            return Errno.ECONNREFUSED;
        }
        sockFD = MemFS.DevNull();
        return Errno.NOERRNO;
    }

    public Errno ConnectWithCreds(uint sockType, uint uid, uint gid, out int sockFD)
    {
        if (uid == 0)
        {
            sockFD = -1;
            return Errno.EACCES;
        }
        return Connect(sockType, out sockFD);
    }

    public Errno ConnectWithGroups(uint sockType, uint uid, uint gid, uint[] groups, out int sockFD)
    {
        if (groups.Length > 2)
        {
            sockFD = -1;
            return Errno.EINVAL;
        }
        return ConnectWithCreds(sockType, uid, gid, out sockFD);
    }

    public Errno BindAt(ByteString name, uint sockType, FileMode mode, uint uid, uint gid, out ControlFD? child, out Statx childStat, out BoundSocketFD? boundSocketFD, out int hostFD)
    {
        child = null;
        childStat = default;
        boundSocketFD = null;
        hostFD = -1;
        if (sockType != 1 /* SOCK_STREAM */)
        {
            return Errno.EINVAL;
        }
        var e = Create(name, AbiLinux.S_IFSOCK | mode.Permissions().Value, uid, gid, out var i);
        if (e != Errno.NOERRNO)
        {
            return e;
        }
        ChildResult(name, i!, out var c, out childStat);
        var b = new MemBoundSocketFD();
        b.Init(c, b);
        child = c;
        boundSocketFD = b;
        hostFD = MemFS.DevNull();
        return Errno.NOERRNO;
    }

    public Errno Unlink(ByteString name, uint flags)
    {
        lock (Fs.Mu)
        {
            if (!Inode.Children!.TryGetValue(name, out var i))
            {
                return Errno.ENOENT;
            }
            if ((flags & AbiLinux.AT_REMOVEDIR) != 0)
            {
                if (!i.IsDir)
                {
                    return Errno.ENOTDIR;
                }
                if (i.Children!.Count != 0)
                {
                    return Errno.ENOTEMPTY;
                }
                Inode.Nlink--;
            }
            else if (i.IsDir)
            {
                return Errno.EISDIR;
            }
            Inode.Children.Remove(name);
            i.Nlink--;
            long t = Fs.Tick();
            i.Ctime = t;
            Inode.Mtime = t;
            Inode.Ctime = t;
            return Errno.NOERRNO;
        }
    }

    public Errno RenameAt(ByteString oldName, IControlFDImpl newDir, ByteString newName) => RenameAt2(oldName, newDir, newName, 0);

    public Errno RenameAt2(ByteString oldName, IControlFDImpl newDir, ByteString newName, uint flags)
    {
        var nd = ((MemControlFD)newDir).Inode;
        var od = Inode;
        lock (Fs.Mu)
        {
            if (!od.Children!.TryGetValue(oldName, out var src))
            {
                return Errno.ENOENT;
            }
            nd.Children!.TryGetValue(newName, out var dst);
            switch (flags)
            {
                case 0:
                    if (dst is not null && dst.IsDir && dst.Children!.Count != 0)
                    {
                        return Errno.ENOTEMPTY;
                    }
                    od.Children.Remove(oldName);
                    if (dst is not null)
                    {
                        dst.Nlink--;
                    }
                    nd.Children[newName] = src;
                    break;
                case AbiLinux.RENAME_NOREPLACE:
                    if (dst is not null)
                    {
                        return Errno.EEXIST;
                    }
                    od.Children.Remove(oldName);
                    nd.Children[newName] = src;
                    break;
                case AbiLinux.RENAME_EXCHANGE:
                    if (dst is null)
                    {
                        return Errno.ENOENT;
                    }
                    od.Children[oldName] = dst;
                    nd.Children[newName] = src;
                    break;
                default:
                    return Errno.EINVAL;
            }
            long t = Fs.Tick();
            src.Ctime = t;
            od.Mtime = t;
            od.Ctime = t;
            nd.Mtime = t;
            nd.Ctime = t;
            return Errno.NOERRNO;
        }
    }

    public void Renamed()
    {
    }

    public Errno GetXattr(ByteString name, uint size, PayloadGetter getValueBuf, out ushort n)
    {
        n = 0;
        lock (Fs.Mu)
        {
            if (Inode.Xattrs is null || !Inode.Xattrs.TryGetValue(name, out var v))
            {
                return Errno.ENODATA;
            }
            if (size != 0 && (uint)v.Length > size)
            {
                return Errno.ERANGE;
            }
            var buf = getValueBuf.Get((uint)v.Length);
            v.Span.CopyTo(buf);
            n = (ushort)v.Length;
            return Errno.NOERRNO;
        }
    }

    public Errno SetXattr(ByteString name, ByteString value, uint flags)
    {
        lock (Fs.Mu)
        {
            bool ok = Inode.Xattrs is not null && Inode.Xattrs.ContainsKey(name);
            if ((flags & 1 /* XATTR_CREATE */) != 0 && ok)
            {
                return Errno.EEXIST;
            }
            if ((flags & 2 /* XATTR_REPLACE */) != 0 && !ok)
            {
                return Errno.ENODATA;
            }
            Inode.Xattrs ??= [];
            Inode.Xattrs[name] = value;
            Inode.Ctime = Fs.Tick();
            return Errno.NOERRNO;
        }
    }

    public Errno ListXattr(ulong size, out StringArray names)
    {
        lock (Fs.Mu)
        {
            var list = new List<ByteString>();
            ulong total = 0;
            foreach (var n in Inode.Xattrs?.Keys ?? Enumerable.Empty<ByteString>())
            {
                list.Add(n);
                total += (ulong)n.Length + 1;
            }
            list.Sort();
            if (size != 0 && total > size)
            {
                names = default;
                return Errno.ERANGE;
            }
            names = new StringArray([.. list.Select(n => n.Span.ToArray())]);
            return Errno.NOERRNO;
        }
    }

    public Errno RemoveXattr(ByteString name)
    {
        lock (Fs.Mu)
        {
            if (Inode.Xattrs is null || !Inode.Xattrs.Remove(name))
            {
                return Errno.ENODATA;
            }
            Inode.Ctime = Fs.Tick();
            return Errno.NOERRNO;
        }
    }
}

internal sealed class MemOpenFD(MemFS fs, MemInode inode) : OpenFD, IOpenFDImpl
{
    private int _dirPos;

    public OpenFD FD() => this;

    public void Close()
    {
    }

    public Errno Stat(out Statx stat)
    {
        lock (fs.Mu)
        {
            stat = MemFS.Stat(inode);
        }
        return Errno.NOERRNO;
    }

    public Errno Sync() => inode.IsDir ? Errno.EINVAL : Errno.NOERRNO;

    public Errno Write(ReadOnlySpan<byte> buf, ulong off, out ulong n)
    {
        lock (fs.Mu)
        {
            if (off > 1 << 20)
            {
                n = 0;
                return Errno.EFBIG;
            }
            ulong end = off + (ulong)buf.Length;
            if (end > (ulong)inode.Data.Length)
            {
                inode.Resize(end);
            }
            buf.CopyTo(inode.Data.AsSpan((int)off));
            inode.Mtime = fs.Tick();
            n = (ulong)buf.Length;
            return Errno.NOERRNO;
        }
    }

    public Errno Read(Span<byte> buf, ulong off, out ulong n)
    {
        lock (fs.Mu)
        {
            if (off >= (ulong)inode.Data.Length)
            {
                n = 0;
                return Errno.NOERRNO;
            }
            var src = inode.Data.AsSpan((int)off);
            int c = Math.Min(src.Length, buf.Length);
            src[..c].CopyTo(buf);
            n = (ulong)c;
            return Errno.NOERRNO;
        }
    }

    public Errno Allocate(ulong mode, ulong off, ulong length)
    {
        lock (fs.Mu)
        {
            if (mode != 0)
            {
                return Errno.EOPNOTSUPP;
            }
            ulong end = off + length;
            if (end > (ulong)inode.Data.Length)
            {
                inode.Resize(end);
            }
            return Errno.NOERRNO;
        }
    }

    public Errno Flush() => Errno.NOERRNO;

    public Errno Getdent64(uint count, bool seek0, ref DirentRecorder recordDirent)
    {
        lock (fs.Mu)
        {
            if (seek0)
            {
                _dirPos = 0;
            }
            var names = inode.Children!.Keys.ToList();
            names.Sort();
            uint used = 0;
            for (; _dirPos < names.Count; _dirPos++)
            {
                var name = names[_dirPos];
                uint size = (uint)(27 + name.Length);
                if (used + size > count)
                {
                    break;
                }
                used += size;
                var i = inode.Children[name];
                recordDirent.Record(new Dirent64
                {
                    Ino = i.Ino,
                    DevMinor = 7,
                    Off = (ulong)(_dirPos + 1),
                    Type = (byte)(i.Mode >> 12),
                    Name = new SizedString(name.Span.ToArray()),
                });
            }
            return Errno.NOERRNO;
        }
    }

    public void Renamed()
    {
    }
}

internal sealed class MemBoundSocketFD : BoundSocketFD, IBoundSocketFDImpl
{
    private bool _listening;

    public BoundSocketFD FD() => this;

    public Errno Listen(int backlog)
    {
        if (backlog < 0)
        {
            return Errno.EINVAL;
        }
        _listening = true;
        return Errno.NOERRNO;
    }

    public Errno Accept(out int fd, out ByteString peerAddr)
    {
        if (!_listening)
        {
            fd = -1;
            peerAddr = default;
            return Errno.EINVAL;
        }
        fd = MemFS.DevNull();
        peerAddr = ByteString.FromString("peer");
        return Errno.NOERRNO;
    }

    public void Close()
    {
    }
}

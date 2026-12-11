// Twin of oracle/golden_kernfs.go: ktfs, a small filesystem built from
// kernfs building blocks, and KtState, the interpreter that adds kernfs
// commands to VtState. Keep both files in step.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Fsimpl.Kernfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using ITimer = Gvx.Sentry.Ktime.ITimer;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KFilesystem = Gvx.Sentry.Fsimpl.Kernfs.Filesystem;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using KTime = Gvx.Sentry.Ktime.Time;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Tests;

/// <summary>A manual realtime clock (Go ktClock).</summary>
internal sealed class KtClock : IClock
{
    public long NowNs = 1_000_000_000;

    public KTime Now() => KTime.FromNanoseconds(NowNs);

    public ITimer NewTimer(IListener listener) => throw new NotSupportedException("ktClock.NewTimer");
}

internal sealed class KtFSType(KtState kt) : IFilesystemType
{
    public string Name() => "ktfs";

    public void Release(IContext ctx)
    {
    }

    public Errno GetFilesystem(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, string source, GetFilesystemOptions opts, out VfsFilesystem? fs, out Sentry.Vfs.Dentry? root)
    {
        fs = null;
        root = null;
        Errno err = vfsObj.GetAnonBlockDevMinor(out uint minor);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        var kfs = new KtFilesystem(minor, opts.Data ?? "");
        foreach (string o in kfs.Data.Split(','))
        {
            if (o.StartsWith("cache=", StringComparison.Ordinal))
            {
                kfs.MaxCachedDentries = (ulong)VtState.Int(o[6..]);
            }
            else if (o == "noneg")
            {
                kfs.NoNegativeDentries = true;
            }
        }
        kfs.VFSFilesystem().Init(vfsObj, this, kfs);
        Inode r = kfs.NewRoot(ctx, creds);
        var rootD = new KDentry();
        rootD.InitRoot(kfs, r);
        kt.Fss.Add(kfs);
        fs = kfs.VFSFilesystem();
        root = rootD.VFSDentry();
        return Errno.NOERRNO;
    }
}

internal sealed class KtFilesystem(uint devMinor, string data) : KFilesystem
{
    public readonly uint DevMinor = devMinor;
    public readonly string Data = data;
    public readonly List<int> Pids = [];
    public readonly DynamicBytesPoller Poller = new();
    public int Destroyed;
    public int Gens;
    public int Provs;

    public override void Release(IContext ctx)
    {
        VFSFilesystem().VirtualFilesystem().PutAnonBlockDevMinor(DevMinor);
        base.Release(ctx);
    }

    public override string MountOptions() => Data;

    public bool HasPid(int p) => Pids.Contains(p);

    private static void Populate(StaticDirectory dir, string[] names, Inode[] inodes)
    {
        for (int i = 0; i < names.Length; i++)
        {
            dir.IncLinks(dir.Children.Populate(new Dictionary<string, Inode> { [names[i]] = inodes[i] }));
        }
    }

    public DynamicBytesFile NewDBF(IContext ctx, Credentials creds, IDynamicBytesSource? data, ushort perm)
    {
        var f = new DynamicBytesFile();
        f.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), data, new FileMode(perm));
        return f;
    }

    public KtAttrFile NewAttrFile(IContext ctx, Credentials creds, IDynamicBytesSource data, ushort perm)
    {
        var f = new KtAttrFile();
        f.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), data, new FileMode(perm));
        return f;
    }

    private StaticDirectory NewStaticDir(IContext ctx, Credentials creds, ushort perm, SeekEndConfig seekEnd) =>
        StaticDirectory.NewStaticDir(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), new FileMode(perm), null, new GenericDirectoryFDOptions { SeekEnd = seekEnd });

    private StaticSymlink NewSymlink(IContext ctx, Credentials creds, string target) =>
        StaticSymlink.NewStaticSymlink(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), ByteString.FromString(target));

    public KtWDir NewWDir(IContext ctx, Credentials creds, ushort perm)
    {
        var d = new KtWDir(this);
        d.InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), new FileMode((ushort)(Linux.ModeDirectory | perm)));
        d.InitRefs();
        d.Children.Init(new OrderedChildrenOptions { Writable = true });
        return d;
    }

    public Inode NewRoot(IContext ctx, Credentials creds)
    {
        DynamicBytesFile deep = NewDBF(ctx, creds, new StaticData(ByteString.FromString("deep\n")), 0x100 /* 0400 */);
        StaticDirectory sub = NewStaticDir(ctx, creds, 0x1C0 /* 0700 */, SeekEndConfig.SeekEndStaticEntries);
        Populate(sub, ["deep"], [deep]);
        DynamicBytesFile a = NewDBF(ctx, creds, new StaticData(ByteString.FromString("alpha\n")), 0x124 /* 0444 */);
        KtAttrFile b = NewAttrFile(ctx, creds, new KtData("beta\n"u8), 0x1A4 /* 0644 */);
        StaticDirectory stat = NewStaticDir(ctx, creds, 0x1ED /* 0755 */, SeekEndConfig.SeekEndStaticEntries);
        Populate(stat, ["a", "b", "sub"], [a, b, sub]);
        DynamicBytesFile dyn = NewDBF(ctx, creds, new KtGen(this), 0x124);
        DynamicBytesFile poll = NewDBF(ctx, creds, new KtPollData(this), 0x124);
        DynamicBytesFile prov = NewDBF(ctx, creds, null, 0x124);
        prov.SetDataSourceProvider(new KtProv(this));
        StaticSymlink link = NewSymlink(ctx, creds, "static/a");
        StaticSymlink abs = NewSymlink(ctx, creds, "/k/static/sub");
        StaticSymlink loop = NewSymlink(ctx, creds, "loop");
        var magic = new KtMagic(this);
        magic.Init(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), ByteString.FromString("magic-root"));
        KtWDir w = NewWDir(ctx, creds, 0x3FF /* 01777 */);
        StaticSymlink self = NewSymlink(ctx, creds, "1");
        var pids = new KtPidDir(this);
        pids.InitAttrs(ctx, creds, Linux.UNNAMED_MAJOR, DevMinor, NextIno(), new FileMode((ushort)(Linux.ModeDirectory | 0x16D /* 0555 */)));
        pids.InitRefs();
        pids.Children.Init(default);
        pids.IncLinks(pids.Children.Populate(new Dictionary<string, Inode> { ["self"] = self }));
        StaticDirectory root = NewStaticDir(ctx, creds, 0x16D /* 0555 */, SeekEndConfig.SeekEndStaticEntries);
        Populate(root, ["static", "dyn", "poll", "prov", "link", "abs", "loop", "magic", "w", "pids"],
            [stat, dyn, poll, prov, link, abs, loop, magic, w, pids]);
        return root;
    }
}

/// <summary>A writable source; writes append to its content (Go ktData).</summary>
internal sealed class KtData(ReadOnlySpan<byte> initial) : IWritableDynamicBytesSource
{
    private readonly List<byte> _data = [.. initial];

    public Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf)
    {
        System.Buffers.BuffersExtensions.Write(buf, _data.ToArray().AsSpan());
        return Errno.NOERRNO;
    }

    public Errno Write(IContext ctx, FileDescription fd, IOSequence src, long offset, out long n)
    {
        var b = new byte[src.NumBytes];
        Errno err = src.CopyIn(ctx, b, out int c);
        _data.AddRange(b.AsSpan(0, c));
        n = c;
        return err;
    }
}

/// <summary>Counts generations (Go ktGen).</summary>
internal sealed class KtGen(KtFilesystem fs) : IDynamicBytesSource
{
    public Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf)
    {
        fs.Gens++;
        System.Buffers.BuffersExtensions.Write(buf, Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture, $"gen {fs.Gens}\n")));
        return Errno.NOERRNO;
    }
}

/// <summary>Pollable through the filesystem's poller (Go ktPollData).</summary>
internal sealed class KtPollData(KtFilesystem fs) : IPollableDynamicBytesSource
{
    public Errno Generate(IContext ctx, System.Buffers.ArrayBufferWriter<byte> buf)
    {
        System.Buffers.BuffersExtensions.Write(buf, Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture, $"seq {fs.Poller.Seq()}\n")));
        return Errno.NOERRNO;
    }

    public DynamicBytesPoller GetDynamicBytesPoller(IContext ctx) => fs.Poller;
}

/// <summary>Hands out a new source on each open (Go ktProv).</summary>
internal sealed class KtProv(KtFilesystem fs) : IDataSourceProvider
{
    public Errno DataSource(IContext ctx, out IDynamicBytesSource? source)
    {
        fs.Provs++;
        source = new StaticData(ByteString.FromString(string.Create(CultureInfo.InvariantCulture, $"prov {fs.Provs}\n")));
        return Errno.NOERRNO;
    }
}

/// <summary>A DynamicBytesFile whose attributes may change (Go ktAttrFile).</summary>
internal sealed class KtAttrFile : DynamicBytesFile
{
    public override Errno SetStat(IContext ctx, VfsFilesystem fs, Credentials creds, SetStatOptions opts) => SetStatAttrs(ctx, fs, creds, opts);
}

/// <summary>A magic link to the root of its filesystem (Go ktMagic).</summary>
internal sealed class KtMagic(KtFilesystem fs) : StaticSymlink
{
    public override Errno Getlink(IContext ctx, Mount mnt, out VirtualDentry vd, out ByteString target)
    {
        vd = new VirtualDentry(mnt, fs.RootDentry()!.VFSDentry());
        vd.IncRef();
        target = default;
        return Errno.NOERRNO;
    }
}

/// <summary>A writable directory whose dentries stay in the tree (Go ktWDir).</summary>
internal sealed class KtWDir(KtFilesystem fs) : OrderedChildrenInode, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly FileLocks _locks = new();

    public void InitRefs() => _refs.InitRefs(this);

    public long ReadRefs() => _refs.ReadRefs();

    public override void IncRef() => _refs.IncRef(this);

    public override bool TryIncRef() => _refs.TryIncRef(this);

    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Children.Destroy(ctx);
            fs.Destroyed++;
        }
    }

    public override bool Keep() => true;

    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), Children, _locks, opts, new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndZero }, out GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    public override Errno NewFile(IContext ctx, ByteString name, OpenOptions opts, out Inode? inode)
    {
        inode = null;
        KtAttrFile f = fs.NewAttrFile(ctx, Auth.CredentialsFromContext(ctx), new KtData(default), (ushort)(opts.Mode.Value & Linux.PermissionsMask));
        Errno err = Children.Insert(name, f);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        TouchCMtime(ctx);
        inode = f;
        return Errno.NOERRNO;
    }

    public override Errno NewDir(IContext ctx, ByteString name, MkdirOptions opts, out Inode? inode)
    {
        inode = null;
        KtWDir sub = fs.NewWDir(ctx, Auth.CredentialsFromContext(ctx), (ushort)(opts.Mode.Value & Linux.PermissionsMask));
        Errno err = Children.Insert(name, sub);
        if (err != Errno.NOERRNO)
        {
            sub.DecRef(ctx);
            return err;
        }
        IncLinks(1);
        TouchCMtime(ctx);
        inode = sub;
        return Errno.NOERRNO;
    }

    public override Errno NewLink(IContext ctx, ByteString name, Inode target, out Inode? inode)
    {
        inode = null;
        Errno err = Children.Insert(name, target);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        target.IncLinks(1);
        inode = target;
        return Errno.NOERRNO;
    }

    public override Errno NewSymlink(IContext ctx, ByteString name, ByteString target, out Inode? inode)
    {
        inode = null;
        StaticSymlink s = StaticSymlink.NewStaticSymlink(ctx, Auth.CredentialsFromContext(ctx), Linux.UNNAMED_MAJOR, fs.DevMinor, fs.NextIno(), target);
        Errno err = Children.Insert(name, s);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        TouchCMtime(ctx);
        inode = s;
        return Errno.NOERRNO;
    }

    public override Errno NewNode(IContext ctx, ByteString name, MknodOptions opts, out Inode? inode)
    {
        inode = null;
        return Errno.EPERM;
    }

    public override Errno Unlink(IContext ctx, ByteString name, Inode child)
    {
        Errno err = Children.Unlink(ctx, name, child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        child.DecLinks();
        return Errno.NOERRNO;
    }

    public override Errno RmDir(IContext ctx, ByteString name, Inode child)
    {
        Errno err = Children.RmDir(ctx, name, child);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        DecLinks();
        return Errno.NOERRNO;
    }

    public string RefType() => "main.ktWDir";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>A directory with dynamic children like /proc's (Go ktPidDir).</summary>
internal sealed class KtPidDir(KtFilesystem fs) : OrderedChildrenInode, ICheckedObject
{
    private AtomicRefCount _refs;
    private readonly FileLocks _locks = new();

    public void InitRefs() => _refs.InitRefs(this);

    public long ReadRefs() => _refs.ReadRefs();

    public override void IncRef() => _refs.IncRef(this);

    public override bool TryIncRef() => _refs.TryIncRef(this);

    public override void DecRef(IContext ctx)
    {
        if (_refs.DecRef(this))
        {
            Children.Destroy(ctx);
        }
    }

    public override Errno Open(IContext ctx, ResolvingPath rp, KDentry d, OpenOptions opts, out FileDescription? fd)
    {
        fd = null;
        Errno err = GenericDirectoryFD.NewGenericDirectoryFD(rp.Mount(), d, rp.Credentials(), Children, _locks, opts, new GenericDirectoryFDOptions { SeekEnd = SeekEndConfig.SeekEndZero }, out GenericDirectoryFD? gfd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        fd = gfd!.VFSFileDescription();
        return Errno.NOERRNO;
    }

    // PidName parses a canonical decimal name (Go ktPidName).
    private static bool PidName(ReadOnlySpan<byte> name, out int p)
    {
        p = 0;
        if (name.Length == 0 || name.Length > 9 || (name[0] == '0' && name.Length > 1))
        {
            return false;
        }
        foreach (byte c in name)
        {
            if (c < '0' || c > '9')
            {
                return false;
            }
            p = (p * 10) + (c - '0');
        }
        return true;
    }

    public override Errno Lookup(IContext ctx, ReadOnlySpan<byte> name, out Inode? inode)
    {
        if (PidName(name, out int p) && fs.HasPid(p))
        {
            var f = new KtPidFile(fs, p);
            f.Init(ctx, Auth.CredentialsFromContext(ctx), Linux.UNNAMED_MAJOR, fs.DevMinor, (ulong)(1000 + p), new StaticData(ByteString.FromString(string.Create(CultureInfo.InvariantCulture, $"pid {p}\n"))), new FileMode(0x124 /* 0444 */));
            inode = f;
            return Errno.NOERRNO;
        }
        return Children.Lookup(ctx, name, out inode);
    }

    public override Errno IterDirents(IContext ctx, Mount mnt, IIterDirentsCallback cb, long offset, long relOffset, out long newOffset)
    {
        for (long i = relOffset; i < fs.Pids.Count; i++)
        {
            if (i < 0)
            {
                continue;
            }
            int p = fs.Pids[(int)i];
            Errno err = cb.Handle(new Dirent { Name = ByteString.FromString(p.ToString(CultureInfo.InvariantCulture)), Type = Linux.DT_REG, Ino = (ulong)(1000 + p), NextOff = offset + 1 });
            if (err != Errno.NOERRNO)
            {
                newOffset = offset;
                return err;
            }
            offset++;
        }
        newOffset = offset;
        return Errno.NOERRNO;
    }

    public string RefType() => "main.ktPidDir";

    public string LeakMessage() => AtomicRefCount.LeakMessage(this, _refs.ReadRefs());

    public bool LogRefs() => false;
}

/// <summary>Valid while its pid exists (Go ktPidFile).</summary>
internal sealed class KtPidFile(KtFilesystem fs, int pid) : DynamicBytesFile
{
    public override bool Valid(IContext ctx, KDentry parent, ReadOnlySpan<byte> name) => fs.HasPid(pid);
}

/// <summary>The kernfs command interpreter (Go ktState).</summary>
internal sealed class KtState
{
    public VtState Vt = null!;
    public KtClock Clock = null!;
    public List<KtFilesystem> Fss = [];

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    private static long ReadInodeRefs(Inode i) => i switch
    {
        StaticDirectory sd => sd.ReadRefs(),
        SyntheticDirectory sy => sy.ReadRefs(),
        KtWDir w => w.ReadRefs(),
        KtPidDir p => p.ReadRefs(),
        _ => long.MinValue,
    };

    private static void DumpDentry(StringBuilder b, KDentry d, string name)
    {
        b.Append(name).Append('{').Append(Volatile.Read(ref d.RefsField).ToString(CultureInfo.InvariantCulture));
        long ir = ReadInodeRefs(d.Inode());
        if (ir != long.MinValue)
        {
            b.Append(" i").Append(ir.ToString(CultureInfo.InvariantCulture));
        }
        if (d.Cached)
        {
            b.Append(" c");
        }
        if (d.IsDeleted())
        {
            b.Append(" x");
        }
        if (d.VFSDentry().IsDead())
        {
            b.Append(" dead");
        }
        b.Append('}');
        if (d.Children is null || d.Children.Count == 0)
        {
            return;
        }
        var names = d.Children.Keys.ToList();
        names.Sort((x, y) => x.CompareTo(y));
        b.Append('[');
        for (int i = 0; i < names.Count; i++)
        {
            if (i > 0)
            {
                b.Append(' ');
            }
            DumpDentry(b, d.Children[names[i]], names[i].ToString());
        }
        b.Append(']');
    }

    private static string Dump(KtFilesystem fs)
    {
        var b = new StringBuilder();
        b.Append(Inv($"cached={fs.CachedDentriesLen} lru=["));
        bool first = true;
        for (KDentry? d = fs.CachedDentries.Front(); d is not null; d = d.LruNext)
        {
            if (!first)
            {
                b.Append(' ');
            }
            first = false;
            b.Append(d.FSLocalPath().ToString());
        }
        b.Append(Inv($"] destroyed={fs.Destroyed} tree="));
        DumpDentry(b, fs.RootDentry()!, "/");
        return b.ToString();
    }

    /// <summary>Describes a kernfs VirtualDentry for VtState.VdString (Go ktVdString).</summary>
    public static string? VdString(VirtualDentry vd, string p)
    {
        if (vd.Dentry.Impl() is not KDentry kd)
        {
            return null;
        }
        kd.Inode().Stat(Context.Background(), vd.Mount.Filesystem(), default, out Statx stat);
        return Inv($"mnt={vd.Mount.ID} kino={stat.Ino} path={p}");
    }

    private static StatxTimestamp Time(string s) =>
        s == "now" ? new StatxTimestamp { Nsec = Linux.UTIME_NOW } : Linux.NsecToStatxTimestamp(VtState.Int(s));

    private Errno Walk(string i, string p, out KDentry? d)
    {
        KtFilesystem fs = Fss[(int)VtState.Int(i)];
        return fs.RootDentry()!.WalkDentryTree(Vt.Ctx, Vt.VfsObj, Fspath.Path.Parse(Encoding.UTF8.GetBytes(VtState.PathArg(p))), out d);
    }

    public string Run(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        switch (f[0])
        {
            case "newkt":
                Vt = new VtState();
                Vt.Reset();
                Clock = new KtClock();
                Fss = [];
                Vt.Ctx = Context.WithValue(Vt.Ctx, KtimeFns.CtxRealtimeClock, Clock);
                Vt.VfsObj.MustRegisterFilesystemType("ktfs", new KtFSType(this), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                return "ok";
            case "tick":
                Clock.NowNs += VtState.Int(f[1]);
                return "ok";
            case "kdump":
                return Dump(Fss[(int)VtState.Int(f[1])]);
            case "kevict":
                Fss[(int)VtState.Int(f[1])].EvictCachedDentries(Vt.Ctx);
                return "ok";
            case "kpid":
            {
                KtFilesystem fs = Fss[(int)VtState.Int(f[1])];
                int p = (int)VtState.Int(f[3]);
                if (f[2] == "add")
                {
                    fs.Pids.Add(p);
                    fs.Pids.Sort();
                }
                else
                {
                    fs.Pids.Remove(p);
                }
                return "ok";
            }
            case "kpoll":
                Fss[(int)VtState.Int(f[1])].Poller.Notify();
                return "ok";
            case "kpath":
            {
                Errno err = Walk(f[1], f[2], out KDentry? d);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                try
                {
                    return "ok " + d!.FSLocalPath().ToString();
                }
                finally
                {
                    d!.DecRef(Vt.Ctx);
                }
            }
            case "kinval":
            {
                Errno err = Walk(f[1], f[2], out KDentry? d);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                d!.Invalidate(Vt.Ctx);
                d.DecRef(Vt.Ctx);
                return "ok";
            }
            case "kinvchild":
            {
                Errno err = Walk(f[1], f[2], out KDentry? d);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                d!.InvalidateChild(Vt.Ctx, Encoding.UTF8.GetBytes(f[3]));
                d.DecRef(Vt.Ctx);
                return "ok";
            }
            case "kremove":
            {
                var root = (StaticDirectory)Fss[(int)VtState.Int(f[1])].RootDentry()!.Inode();
                return VtState.Err(root.Children.RemoveStatic(Vt.Ctx, ByteString.FromString(f[2])));
            }
            case "ktimes":
            {
                PathOperation pop = Vt.Pop(VtState.Bytes(f[1]), true, f.AsSpan(2));
                Errno err = Vt.VfsObj.StatAt(Vt.Ctx, Vt.Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx stat);
                if (err != Errno.NOERRNO)
                {
                    return VtState.Err(err);
                }
                return Inv($"ok atime={stat.Atime.ToNsec()} mtime={stat.Mtime.ToNsec()} ctime={stat.Ctime.ToNsec()} blksize={stat.Blksize} mask={stat.Mask:x}");
            }
            case "kutime":
            {
                PathOperation pop = Vt.Pop(VtState.Bytes(f[1]), true, f.AsSpan(4));
                var opts = new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_ATIME | Linux.STATX_MTIME, Atime = Time(f[2]), Mtime = Time(f[3]) } };
                return VtState.Err(Vt.VfsObj.SetStatAt(Vt.Ctx, Vt.Creds, ref pop, opts));
            }
            case "ksetmask":
            {
                PathOperation pop = Vt.Pop(VtState.Bytes(f[1]), true, f.AsSpan(3));
                var opts = new SetStatOptions { Stat = new Statx { Mask = (uint)VtState.Hex(f[2]) } };
                return VtState.Err(Vt.VfsObj.SetStatAt(Vt.Ctx, Vt.Creds, ref pop, opts));
            }
            case "ksize":
            {
                PathOperation pop = Vt.Pop(VtState.Bytes(f[1]), true, f.AsSpan(3));
                var opts = new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_SIZE, Size = (ulong)VtState.Int(f[2]) } };
                return VtState.Err(Vt.VfsObj.SetStatAt(Vt.Ctx, Vt.Creds, ref pop, opts));
            }
        }
        return Vt.Run(line);
    }
}

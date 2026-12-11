// Twin of oracle/golden_sentryfs.go: SfState adds eventfd, nsfs, sockfs,
// dev, and inet commands to VtState. Keep both files in step.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Refs;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Dev;
using Gvx.Sentry.Fsimpl.Eventfd;
using SentryEventfd = Gvx.Sentry.Fsimpl.Eventfd.Eventfd;
using Gvx.Sentry.Fsimpl.Nsfs;
using Gvx.Sentry.Fsimpl.Sockfs;
using Gvx.Sentry.Inet;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using FileMode = Gvx.Abi.FileMode;
using InetNamespace = Gvx.Sentry.Inet.Namespace;
using KDentry = Gvx.Sentry.Fsimpl.Kernfs.Dentry;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using NsfsInode = Gvx.Sentry.Fsimpl.Nsfs.Inode;
using SysErr = Gvx.Syserr.Error;
using VfsDentry = Gvx.Sentry.Vfs.Dentry;
using VfsFilesystem = Gvx.Sentry.Vfs.Filesystem;

namespace Gvx.Tests;

/// <summary>The interpreter of oracle/golden_sentryfs.go (Go sfState).</summary>
internal sealed class SfState
{
    public VtState Vt = null!;
    private Mount? _nsfsMnt;
    private Mount? _sockMnt;
    private Dictionary<string, NsfsInode> _inodes = [];
    private Dictionary<string, VfsDentry> _sockDs = [];
    private Dictionary<string, Entry> _entries = [];
    private readonly List<string> _log = [];
    private readonly Lock _logMu = new();

    private Dictionary<string, InetNamespace> _inets = [];
    private List<IStack> _stacks = [];
    private int _nextStk;
    private Dictionary<int, (Action Pause, Action Resume, Action Restore)> _cbs = [];
    private Dictionary<string, SfSock> _socks = [];
    private Dictionary<string, SfNlSock> _nlsocks = [];

    /// <summary>The inet namespace a script named name.</summary>
    public InetNamespace InetNs(string name) => _inets[name];

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    private static string B(bool b) => b ? "true" : "false";

    private static string X(EventMask m) => ((ulong)m).ToString("x", CultureInfo.InvariantCulture);

    public void Logf(string s)
    {
        lock (_logMu)
        {
            _log.Add(s);
        }
    }

    /// <summary>Returns the log entries since the last flush, sorted.</summary>
    public string FlushLog()
    {
        string[] l;
        lock (_logMu)
        {
            l = [.. _log];
            _log.Clear();
        }
        Array.Sort(l, StringComparer.Ordinal);
        return "[" + string.Join(' ', l) + "]";
    }

    private sealed class SfListener(SfState sf, string name) : IEventListener
    {
        public void NotifyEvent(EventMask mask) => sf.Logf(name + ":" + X(mask));
    }

    private sealed class SfNamespace(SfState sf, string name, string typ, UserNamespace userNS) : INamespace
    {
        public string Type() => typ;

        public void Destroy(IContext ctx) => sf.Logf("destroy:" + name);

        public UserNamespace UserNamespace() => userNS;
    }

    private sealed class SfNsfsGetter(SfState sf) : INamespaceInodeGetter
    {
        public ITryRefCounter GetNamespaceInode(IContext ctx, INamespace ns)
        {
            NsfsInode i = Nsfs.NewInode(ctx, sf._nsfsMnt!, ns);
            sf._inodes["mntns"] = i;
            return i;
        }
    }

    private sealed class SfSockFD : FileDescriptionImpl
    {
        public readonly FileDescription Vfsfd = new();

        public override void Release(IContext ctx)
        {
        }

        public override Errno Stat(IContext ctx, StatOptions opts, out Statx stat)
        {
            stat = default;
            return DentryMetadataFileDescriptionImpl.Stat();
        }

        public override Errno SetStat(IContext ctx, SetStatOptions opts) => DentryMetadataFileDescriptionImpl.SetStat();
    }

    private sealed class SfDevice : IDevice
    {
        public Errno Open(IContext ctx, Mount mnt, VfsDentry d, OpenOptions opts, out FileDescription? fd)
        {
            fd = null;
            return Errno.ENXIO;
        }
    }

    internal sealed class SfSock(SfState? sf, string name) : ITryRefCounter
    {
        public readonly SfState? Sf = sf;
        public readonly string Name = name;
        public long Refs = 1;

        public void IncRef() => Refs++;

        public bool TryIncRef()
        {
            if (Refs <= 0)
            {
                return false;
            }
            Refs++;
            return true;
        }

        public void DecRef(IContext ctx) => Refs--;
    }

    private sealed class SfBoundEP(SfState sf, string name) : IBoundEndpoint
    {
        public SysErr? BidirectionalConnect(IContext ctx, IConnectingEndpoint ep, Action<IReceiver, ISender> returnConnect) => throw new NotSupportedException();

        public SysErr? UnidirectionalConnect(IContext ctx, out ISender? sender) => throw new NotSupportedException();

        public bool Passcred() => false;

        public void Release(IContext ctx) => sf.Logf("release:" + name);
    }

    internal sealed class SfNlSock(SfState sf, string name, int proto, ulong groups) : INetlinkSocket
    {
        public int Protocol() => proto;

        public ulong Groups() => groups;

        public void HandleInterfaceChangeEvent(IContext ctx, int idx, Interface i) => sf.Logf(Inv($"{name}:change:{idx}:{i.Name}"));

        public void HandleInterfaceDeleteEvent(IContext ctx, int idx, Interface i) => sf.Logf(Inv($"{name}:delete:{idx}:{i.Name}"));

        public void HandleAddressEvent(IContext ctx, int idx, Interface i, InterfaceAddr a, bool added) =>
            sf.Logf(Inv($"{name}:addr:{idx}:{a.Family}:{B(added)}"));

        public void HandleRouteEvent(IContext ctx, Route rt, bool added, ushort nlFlags) =>
            sf.Logf(Inv($"{name}:route:{rt.Family}:{B(added)}:{nlFlags:x}"));
    }

    // SfStack and its subclasses mirror sfStack's kinds: plain, pub, cb, full.
    internal class SfStack(SfState sf, int id, INetworkStackCreator? creator) : TestStack
    {
        public readonly SfState Sf = sf;
        public readonly int Id = id;

        public override void Pause() => Sf.Logf(Inv($"s{Id}.pause"));

        public override void Resume() => Sf.Logf(Inv($"s{Id}.resume"));

        public override void Restore() => Sf.Logf(Inv($"s{Id}.restore"));

        public override void Destroy() => Sf.Logf(Inv($"s{Id}.destroy"));

        public override void ResetConfig()
        {
            Sf.Logf(Inv($"s{Id}.reset"));
            base.ResetConfig();
        }

        public override INetworkStackCreator? RestoreNetworkNamespaceCreator() => creator;
    }

    internal class SfPubStack(SfState sf, int id, INetworkStackCreator? creator) : SfStack(sf, id, creator), IInterfaceEventPublisher
    {
        public void AddInterfaceEventSubscriber(IInterfaceEventSubscriber sub) => Sf.Logf(Inv($"s{Id}.subscribe"));
    }

    internal class SfCbStack(SfState sf, int id, INetworkStackCreator? creator) : SfPubStack(sf, id, creator), IChildStackCallbackSetter
    {
        public void SetChildStackCallbacks(Action pause, Action resume, Action restore)
        {
            Sf.Logf(Inv($"s{Id}.callbacks"));
            Sf._cbs[Id] = (pause, resume, restore);
        }
    }

    internal sealed class SfFullStack(SfState sf, int id, INetworkStackCreator? creator) : SfCbStack(sf, id, creator), IStackConfigReplacer, IChildStackRestorer, IInterfaceEventSubscriberEnsurer
    {
        public void ReplaceConfig(IStack other) => Sf.Logf(Inv($"s{Id}.replace:{StackName(other)}"));

        public void RestoreChildStack(IStack? rootStack) => Sf.Logf(Inv($"s{Id}.restorechild:{StackName(rootStack)}"));

        public void EnsureInterfaceEventSubscriber(IInterfaceEventSubscriber sub) => Sf.Logf(Inv($"s{Id}.ensure"));
    }

    private static string StackName(IStack? s) => s switch
    {
        null => "nil",
        SfStack ss => Inv($"s{ss.Id}"),
        TestStack => "test",
        _ => "?",
    };

    private IStack? NewStack(string kind)
    {
        if (kind == "none")
        {
            return null;
        }
        INetworkStackCreator? creator = null;
        int plus = kind.IndexOf('+', StringComparison.Ordinal);
        if (plus >= 0)
        {
            creator = NewCreator(kind[(plus + 1)..]);
            kind = kind[..plus];
        }
        int id = _nextStk++;
        IStack s = kind switch
        {
            "plain" => new SfStack(this, id, creator),
            "pub" => new SfPubStack(this, id, creator),
            "cb" => new SfCbStack(this, id, creator),
            "full" => new SfFullStack(this, id, creator),
            _ => throw new InvalidDataException("bad stack kind " + kind),
        };
        _stacks.Add(s);
        return s;
    }

    private class SfCreator(SfState sf, string kind) : INetworkStackCreator
    {
        public readonly SfState Sf = sf;
        public readonly string Kind = kind;

        public Errno CreateStack(out IStack? stack)
        {
            Sf.Logf("create:" + Kind);
            stack = Sf.NewStack(Kind);
            return Errno.NOERRNO;
        }
    }

    private sealed class SfRestoreCreator(SfState sf, string kind) : SfCreator(sf, kind), IRestoreNetworkStackCreator
    {
        public Errno CreateStackForRestore(out IStack? stack)
        {
            Sf.Logf("createrestore:" + Kind);
            stack = Sf.NewStack(Kind);
            return Errno.NOERRNO;
        }
    }

    private INetworkStackCreator? NewCreator(string s) => s switch
    {
        "none" => null,
        _ when s[0] == 'c' => new SfCreator(this, s[1..]),
        _ when s[0] == 'r' => new SfRestoreCreator(this, s[1..]),
        _ => throw new InvalidDataException("bad creator " + s),
    };

    private static string CreatorName(INetworkStackCreator? c) => c switch
    {
        null => "nil",
        SfRestoreCreator r => "r" + r.Kind,
        SfCreator k => "c" + k.Kind,
        _ => c.GetType().Name,
    };

    private static string InetInfo(InetNamespace n) =>
        $"type={n.Type()} root={B(n.IsRoot())} stack={StackName(n.Stack())} creator={CreatorName(n.Creator())}";

    private Errno VdOf(string p, out VirtualDentry vd)
    {
        PathOperation pop = Vt.Pop(VtState.Bytes(p), true, default);
        return Vt.VfsObj.GetDentryAt(Vt.Ctx, Vt.Creds, ref pop, default, out vd);
    }

    /// <summary>sfErr: errors print as errno numbers, Go errors as their messages.</summary>
    private static string Err(Errno e) => VtState.Err(e);

    private static string ErrOf(Action a)
    {
        try
        {
            a();
            return "ok";
        }
        catch (VfsException e)
        {
            return "error: " + e.Message;
        }
    }

    private sealed class DirentNames : IIterDirentsCallback
    {
        public readonly List<string> Names = [];

        public Errno Handle(Dirent d)
        {
            string n = d.Name.ToString();
            if (n != "." && n != "..")
            {
                Names.Add(n);
            }
            return Errno.NOERRNO;
        }
    }

    private void Dump(VirtualDentry vd, string prefix, List<string> outp)
    {
        IContext ctx = Vt.Ctx;
        var pop = new PathOperation { Root = vd, Start = vd };
        var oopts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
        Errno err = Vt.VfsObj.OpenAt(ctx, Vt.Creds, ref pop, ref oopts, out FileDescription? fd);
        if (err != Errno.NOERRNO)
        {
            outp.Add(prefix + ":" + Err(err));
            return;
        }
        var cb = new DirentNames();
        fd!.IterDirents(ctx, cb);
        fd.DecRef(ctx);
        cb.Names.Sort(StringComparer.Ordinal);
        foreach (string n in cb.Names)
        {
            byte[] nb = Encoding.UTF8.GetBytes(n);
            pop = new PathOperation { Root = vd, Start = vd, Path = Fspath.Path.Parse(nb) };
            err = Vt.VfsObj.StatAt(ctx, Vt.Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx stat);
            if (err != Errno.NOERRNO)
            {
                outp.Add(prefix + n + ":" + Err(err));
                continue;
            }
            string e = Inv($"{prefix}{n}:{Convert.ToString(stat.Mode, 8)}:{stat.UID}:{stat.GID}");
            uint ft = (uint)stat.Mode & Linux.FileTypeMask;
            if (ft == Linux.ModeSymlink)
            {
                pop = new PathOperation { Root = vd, Start = vd, Path = Fspath.Path.Parse(nb) };
                err = Vt.VfsObj.ReadlinkAt(ctx, Vt.Creds, ref pop, out ByteString t);
                outp.Add(e + "->" + (err == Errno.NOERRNO ? t.ToString() : Err(err)));
            }
            else if (ft == Linux.ModeDirectory)
            {
                outp.Add(e);
                pop = new PathOperation { Root = vd, Start = vd, Path = Fspath.Path.Parse(nb) };
                err = Vt.VfsObj.GetDentryAt(ctx, Vt.Creds, ref pop, default, out VirtualDentry sub);
                if (err != Errno.NOERRNO)
                {
                    outp.Add(prefix + n + "/:" + Err(err));
                    continue;
                }
                Dump(sub, prefix + n + "/", outp);
                sub.DecRef(ctx);
            }
            else
            {
                outp.Add(e);
            }
        }
    }

    private static uint? OptUint32(ReadOnlySpan<string> toks, string key)
    {
        foreach (string t in toks)
        {
            if (t.StartsWith(key + "=", StringComparison.Ordinal))
            {
                return (uint)VtState.Int(t[(key.Length + 1)..]);
            }
        }
        return null;
    }

    private static bool Has(ReadOnlySpan<string> toks, string t)
    {
        foreach (string x in toks)
        {
            if (x == t)
            {
                return true;
            }
        }
        return false;
    }

    private void Reset()
    {
        Vt = new VtState();
        Vt.Reset();
        Vt.Ctx = Context.WithValue(Vt.Ctx, KtimeFns.CtxRealtimeClock, new KtClock());
        _nsfsMnt = null;
        _sockMnt = null;
        _inodes = [];
        _sockDs = [];
        _entries = [];
        lock (_logMu)
        {
            _log.Clear();
        }
        _inets = [];
        _stacks = [];
        _nextStk = 0;
        _cbs = [];
        _socks = [];
        _nlsocks = [];
    }

    private static ulong U64(ReadOnlySpan<byte> b) => BinaryPrimitives.ReadUInt64LittleEndian(b);

    public string Run(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (f[0] == "newsf")
        {
            Reset();
            return "ok";
        }
        VtState st = Vt;
        IContext ctx = st.Ctx;
        Errno err;
        FileDescription? fd;
        switch (f[0])
        {
            // Waiter entries.
            case "watch":
            {
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                var e = new Entry(new SfListener(this, f[2]), (EventMask)VtState.Hex(f[3]));
                _entries[f[2]] = e;
                return Err(fd.EventRegister(e));
            }
            case "unwatch":
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                fd.EventUnregister(_entries[f[2]]);
                _entries.Remove(f[2]);
                return "ok";
            case "log":
                return "ok " + FlushLog();

            // eventfd.
            case "efd":
            {
                uint flags = (uint)Linux.O_RDWR;
                bool sem = Has(f.AsSpan(3), "sem");
                if (Has(f.AsSpan(3), "nonblock"))
                {
                    flags |= (uint)Linux.O_NONBLOCK;
                }
                if (Has(f.AsSpan(3), "rdonly"))
                {
                    flags = (uint)Linux.O_RDONLY;
                }
                err = SentryEventfd.New(ctx, st.VfsObj, VtState.Hex(f[2]), sem, flags, out FileDescription? nfd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                st._fds[f[1]] = nfd!;
                return Inv($"ok flags={VtState.Amd64OpenFlags(nfd!.StatusFlags()):x} {st.VdString(nfd.VirtualDentry())}");
            }
            case "efromhost":
            {
                int hflags = Linux.EFD_NONBLOCK;
                uint flags = (uint)Linux.O_RDWR;
                if (Has(f.AsSpan(3), "sem"))
                {
                    hflags |= Linux.EFD_SEMAPHORE;
                    flags |= (uint)Linux.EFD_SEMAPHORE;
                }
                int hfd = Interop.Posix.Eventfd((uint)VtState.Hex(f[2]), hflags);
                if (hfd < 0)
                {
                    return Err(Host.HostErrno.FromResult(hfd));
                }
                err = SentryEventfd.NewFromHost(ctx, st.VfsObj, hfd, flags, out FileDescription? nfd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                st._fds[f[1]] = nfd!;
                return Inv($"ok flags={VtState.Amd64OpenFlags(nfd!.StatusFlags()):x} r={B(nfd.IsReadable())} w={B(nfd.IsWritable())}");
            }
            case "esignal":
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                return Err(((EventFileDescription)fd.Impl()).Signal(VtState.Hex(f[2])));
            case "ewrite":
            {
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                byte[] buf = new byte[8];
                BinaryPrimitives.WriteUInt64LittleEndian(buf, VtState.Hex(f[2]));
                err = fd.Write(ctx, IOSequence.OfBytes(buf), default, out long n);
                return Inv($"{Err(err)} n={n}");
            }
            case "ewriten":
            {
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                err = fd.Write(ctx, IOSequence.OfBytes(new byte[VtState.Int(f[2])]), default, out long n);
                return Inv($"{Err(err)} n={n}");
            }
            case "eread":
            {
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                long size = f.Length > 2 ? VtState.Int(f[2]) : 8;
                byte[] buf = new byte[size];
                err = fd.Read(ctx, IOSequence.OfBytes(buf), default, out long n);
                if (n == 8)
                {
                    return Inv($"{Err(err)} n={n} val={U64(buf):x}");
                }
                return Inv($"{Err(err)} n={n}");
            }
            case "ehost":
            {
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                var efd = (EventFileDescription)fd.Impl();
                err = efd.HostFD(out int h);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                err = efd.HostFD(out int h2);
                return $"{Err(err)} valid={B(h >= 0)} same={B(h == h2)}";
            }

            // nsfs.
            case "nsfs":
            {
                err = Nsfs.NewFilesystem(st.VfsObj, out VfsFilesystem? fs);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                _nsfsMnt = st.VfsObj.NewDisconnectedMount(fs!, null, new MountOptions { Internal = true });
                fs!.DecRef(ctx);
                return Inv($"ok mnt={_nsfsMnt.ID}");
            }
            case "nsnew":
            {
                var ns = new SfNamespace(this, f[1], f[2], st._rootCreds.UserNamespace);
                NsfsInode i = Nsfs.NewInode(ctx, _nsfsMnt!, ns);
                _inodes[f[1]] = i;
                return $"ok {i.Name()} mode={Convert.ToString(i.Mode().Value, 8)}";
            }
            case "nsinfo":
            {
                if (!_inodes.TryGetValue(f[1], out NsfsInode? i))
                {
                    return "noinode";
                }
                err = i.Stat(ctx, _nsfsMnt!.Filesystem(), default, out Statx stat);
                return Inv($"{Err(err)} name={i.Name()} refs={i.ReadRefs()} keep={B(i.Keep())} ns={i.Namespace().Type()} {VtState.StatString(stat)}");
            }
            case "nsref":
            {
                if (!_inodes.TryGetValue(f[1], out NsfsInode? i))
                {
                    return "noinode";
                }
                if (f[2] == "inc")
                {
                    i.IncRef();
                }
                else
                {
                    i.DecRef(ctx);
                }
                return Inv($"ok refs={i.ReadRefs()} {FlushLog()}");
            }
            case "nsopen":
            {
                if (!_inodes.TryGetValue(f[2], out NsfsInode? i))
                {
                    return "noinode";
                }
                uint flags = VtState.ParseOpenFlags(f[3], out _);
                VirtualDentry vd = i.VirtualDentry();
                var pop = new PathOperation { Root = vd, Start = vd };
                var oopts = new OpenOptions { Flags = flags };
                err = st.VfsObj.OpenAt(ctx, st.Creds, ref pop, ref oopts, out FileDescription? nfd);
                vd.DecRef(ctx);
                if (err != Errno.NOERRNO)
                {
                    return Inv($"{Err(err)} refs={i.ReadRefs()}");
                }
                st._fds[f[1]] = nfd!;
                return Inv($"ok refs={i.ReadRefs()} {st.VdString(nfd!.VirtualDentry())}");
            }
            case "nsstat":
            {
                if (!_inodes.TryGetValue(f[1], out NsfsInode? i))
                {
                    return "noinode";
                }
                VirtualDentry vd = i.VirtualDentry();
                try
                {
                    var pop = new PathOperation { Root = vd, Start = vd };
                    err = st.VfsObj.StatAt(ctx, st.Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS | Linux.STATX_MNT_ID }, out Statx stat);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    pop = new PathOperation { Root = vd, Start = vd };
                    err = st.VfsObj.StatFSAt(ctx, st.Creds, ref pop, out Statfs sfs);
                    return Inv($"{Err(err)} {VtState.StatString(stat)} fstype={sfs.Type:x} path={st.VdString(vd)}");
                }
                finally
                {
                    vd.DecRef(ctx);
                }
            }
            case "nschmod":
            {
                if (!_inodes.TryGetValue(f[1], out NsfsInode? i))
                {
                    return "noinode";
                }
                VirtualDentry vd = i.VirtualDentry();
                try
                {
                    var pop = new PathOperation { Root = vd, Start = vd };
                    var opts = new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_MODE, Mode = (ushort)Convert.ToUInt32(f[2], 8) } };
                    return Err(st.VfsObj.SetStatAt(ctx, st.Creds, ref pop, opts));
                }
                finally
                {
                    vd.DecRef(ctx);
                }
            }
            case "nsioctl":
            {
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                var args = new SyscallArguments();
                args[1] = new SyscallArgument(VtState.Hex(f[2]));
                err = fd.Ioctl(ctx, new BytesIO(new byte[8]), 16, args, out ulong r);
                return Inv($"{Err(err)} r={r:x}");
            }
            case "nsdentry":
            {
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                if (fd.Mount().Filesystem().Impl() is not INamespaceFilesystem nsf)
                {
                    return "ok notnsfs";
                }
                INamespace? ns = nsf.DentryNamespace(fd.Dentry());
                return ns is null ? "ok nil" : "ok " + ns.Type();
            }
            case "nsmntns":
            {
                err = st.VfsObj.NewMountNamespace(ctx, st.Creds, "nsroot", "vtfs", new MountOptions(), new SfNsfsGetter(this), out MountNamespace? mntns);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                NsfsInode i = _inodes["mntns"];
                VirtualDentry root = mntns!.Root(ctx);
                try
                {
                    return Inv($"ok {i.Name()} refs={i.ReadRefs()} root={st.VdString(root)}");
                }
                finally
                {
                    root.DecRef(ctx);
                }
            }

            // sockfs.
            case "sockfs":
            {
                err = Sockfs.NewFilesystem(st.VfsObj, out VfsFilesystem? fs);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                _sockMnt = st.VfsObj.NewDisconnectedMount(fs!, null, new MountOptions { Internal = true });
                fs!.DecRef(ctx);
                return Inv($"ok mnt={_sockMnt.ID}");
            }
            case "sockd":
            {
                VfsDentry d = Sockfs.NewDentry(ctx, _sockMnt!);
                _sockDs[f[1]] = d;
                return "ok " + st.VdString(new VirtualDentry(_sockMnt!, d));
            }
            case "sockfd":
            {
                VfsDentry d = _sockDs[f[2]];
                var s = new SfSockFD();
                err = s.Vfsfd.Init(s, (uint)Linux.O_RDWR, st.Creds, _sockMnt!, d, new FileDescriptionOptions { UseDentryMetadata = true });
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                st._fds[f[1]] = s.Vfsfd;
                return "ok " + st.VdString(s.Vfsfd.VirtualDentry());
            }
            case "sockput":
                _sockDs[f[1]].DecRef(ctx);
                return "ok";
            case "sockrefs":
                return Inv($"ok {Volatile.Read(ref ((KDentry)_sockDs[f[1]].Impl()).RefsField)}");
            case "sockopen":
            {
                var vd = new VirtualDentry(_sockMnt!, _sockDs[f[1]]);
                var pop = new PathOperation { Root = vd, Start = vd };
                var oopts = new OpenOptions { Flags = (uint)Linux.O_RDWR };
                return Err(st.VfsObj.OpenAt(ctx, st.Creds, ref pop, ref oopts, out _));
            }
            case "sockstat":
            {
                var vd = new VirtualDentry(_sockMnt!, _sockDs[f[1]]);
                var pop = new PathOperation { Root = vd, Start = vd };
                err = st.VfsObj.StatAt(ctx, st.Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS | Linux.STATX_MNT_ID }, out Statx stat);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                pop = new PathOperation { Root = vd, Start = vd };
                err = st.VfsObj.StatFSAt(ctx, st.Creds, ref pop, out Statfs sfs);
                return Inv($"{Err(err)} {VtState.StatString(stat)} fstype={sfs.Type:x} namelen={sfs.NameLength}");
            }
            case "sockpath":
            {
                var vd = new VirtualDentry(_sockMnt!, _sockDs[f[1]]);
                err = st.VfsObj.PathnameWithDeleted(ctx, st.Roots[st.Cur], vd, out ByteString p);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                err = st.VfsObj.PathnameForGetcwd(ctx, st.Roots[st.Cur], vd, out ByteString p2);
                return $"ok {p} getcwd={Err(err)} {p2}";
            }

            // dev.
            case "devinit":
                st.VfsObj.MustRegisterFilesystemType("tmpfs", new VtFSType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
                st.VfsObj.MustRegisterFilesystemType(Dev.Name, new Sentry.Fsimpl.Dev.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
                return "ok";
            case "devreg":
            {
                DeviceKind kind = f[1] == "block" ? DeviceKind.BlockDevice : DeviceKind.CharDevice;
                string path = f[4] == "-" ? "" : f[4];
                st.VfsObj.RegisterDevice(kind, (uint)VtState.Int(f[2]), (uint)VtState.Int(f[3]), new SfDevice(),
                    new RegisterDeviceOptions { Pathname = path, FilePerms = (ushort)Convert.ToUInt32(f[5], 8) });
                return "ok";
            }
            case "devmount":
            {
                var opts = new MountOptions();
                if (OptUint32(f.AsSpan(3), "shm") is uint m)
                {
                    opts.GetFilesystemOptions.InternalData = new InternalData { ShmMode = (ushort)m };
                }
                PathOperation pop = st.Pop(VtState.Bytes(f[2]), true, default);
                try
                {
                    return Err(st.VfsObj.MountAt(ctx, st.Creds, f[1], ref pop, Dev.Name, opts, out _));
                }
                catch (VfsException e)
                {
                    return "error: " + e.Message;
                }
            }
            case "devfile":
            {
                err = VdOf(f[1], out VirtualDentry root);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                try
                {
                    var mode = new FileMode((ushort)Convert.ToUInt32(f[5], 8));
                    return ErrOf(() => Dev.CreateDeviceFile(ctx, st.VfsObj, st.Creds, root, VtState.PathArg(f[2]), (uint)VtState.Int(f[3]), (uint)VtState.Int(f[4]), mode,
                        OptUint32(f.AsSpan(6), "uid"), OptUint32(f.AsSpan(6), "gid")));
                }
                finally
                {
                    root.DecRef(ctx);
                }
            }
            case "tree":
            {
                err = VdOf(f[1], out VirtualDentry vd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                var outp = new List<string>();
                Dump(vd, "", outp);
                vd.DecRef(ctx);
                return "ok " + string.Join(' ', outp);
            }

            // inet.
            case "inetroot":
            {
                InetNamespace n = InetNamespace.NewRootNamespace(NewStack(f[2]), NewCreator(f[3]), st._rootCreds.UserNamespace);
                _inets[f[1]] = n;
                return "ok " + InetInfo(n) + " " + FlushLog();
            }
            case "inetchild":
            {
                InetNamespace parent = _inets[f[2]];
                InetNamespace n = Has(f.AsSpan(3), "newuser")
                    ? InetNamespace.NewNamespace(parent, UserNamespace.NewRootUserNamespace())
                    : parent.NewNetworkNamespace(null);
                _inets[f[1]] = n;
                return $"ok {InetInfo(n)} sameuser={B(ReferenceEquals(n.UserNamespace(), parent.UserNamespace()))} {FlushLog()}";
            }
            case "inetinfo":
                return "ok " + InetInfo(_inets[f[1]]);
            case "inetdestroy":
                _inets[f[1]].Destroy(ctx);
                return "ok " + FlushLog();
            case "inetpause":
                _inets[f[1]].PauseChildStacks();
                return "ok " + FlushLog();
            case "inetresume":
                _inets[f[1]].ResumeChildStacks();
                return "ok " + FlushLog();
            case "inetrestorechildren":
                _inets[f[1]].RestoreChildStacks();
                return "ok " + FlushLog();
            case "inetrestoreroot":
            {
                InetNamespace n = _inets[f[1]];
                IStack? s = f[2] == "same" ? n.Stack() : NewStack(f[2]);
                n.RestoreRootStack(s);
                return "ok " + InetInfo(n) + " " + FlushLog();
            }
            case "inetresetstack":
                _inets[f[1]].ResetStack();
                return "ok " + InetInfo(_inets[f[1]]);
            case "inetcb":
            {
                if (!_cbs.TryGetValue((int)VtState.Int(f[1]), out var cbs))
                {
                    return "nocb";
                }
                (f[2] switch { "pause" => cbs.Pause, "resume" => cbs.Resume, _ => cbs.Restore })();
                return "ok " + FlushLog();
            }
            case "inetcap":
            {
                InetNamespace n = _inets[f[1]];
                Credentials creds = f[3] == "user" ? st._userCreds : st._rootCreds;
                return "ok " + B(creds.HasCapabilityIn((Capability)VtState.Int(f[2]), n.UserNamespace()));
            }
            case "inetinode":
            {
                InetNamespace n = _inets[f[1]];
                NsfsInode i = Nsfs.NewInode(ctx, _nsfsMnt!, n);
                n.SetInode(i);
                _inodes[f[1]] = i;
                n.IncRef();
                long r1 = i.ReadRefs();
                n.DecRef(ctx);
                return Inv($"ok {i.Name()} refs={r1}/{i.ReadRefs()} same={B(ReferenceEquals(n.GetInode(), i))}");
            }
            case "sock":
                _socks[f[1]] = new SfSock(this, f[1]);
                return "ok";
            case "sockdec":
            {
                SfSock s = _socks[f[1]];
                s.DecRef(ctx);
                return Inv($"ok refs={s.Refs}");
            }
            case "abind":
            {
                InetNamespace n = _inets[f[1]];
                string path = VtState.PathArg(f[2]);
                if (path.Length != 0)
                {
                    path = "\0" + path;
                }
                SfSock s = _socks[f[3]];
                SysErr? serr = n.AbstractSockets().Bind(ctx, ByteString.FromString(path), new SfBoundEP(this, f[3]), s, out ByteString p);
                if (serr is not null)
                {
                    return Inv($"err={(uint)serr.ToLinux()} {serr}");
                }
                if (f[2] == "''")
                {
                    // The autobind name is random; check its form.
                    ReadOnlySpan<byte> ps = p.Span;
                    bool ok = ps.Length == 6 && ps[0] == 0;
                    foreach (byte c in ps[1..])
                    {
                        ok = ok && "0123456789abcdef"u8.Contains(c);
                    }
                    if (ok)
                    {
                        _socks[f[3] + ".auto"] = new SfSock(null, Encoding.UTF8.GetString(ps[1..]));
                    }
                    return "ok auto=" + B(ok);
                }
                return "ok " + GoText.Quote(p.Span);
            }
            case "aget":
            {
                InetNamespace n = _inets[f[1]];
                string name = _socks.TryGetValue(f[2] + ".auto", out SfSock? a) ? a.Name : f[2];
                IBoundEndpoint? ep = n.AbstractSockets().BoundEndpointOf(ByteString.FromString(name));
                if (ep is null)
                {
                    return "ok nil";
                }
                var refsBefore = new List<string>();
                foreach (string k in _socks.Keys.Order(StringComparer.Ordinal))
                {
                    SfSock s = _socks[k];
                    if (s.Sf is not null)
                    {
                        refsBefore.Add(Inv($"{k}={s.Refs}"));
                    }
                }
                ep.Release(ctx);
                return $"ok found refs=[{string.Join(' ', refsBefore)}] {FlushLog()}";
            }
            case "arm":
            {
                InetNamespace n = _inets[f[1]];
                string name = _socks.TryGetValue(f[2] + ".auto", out SfSock? a) ? a.Name : f[2];
                try
                {
                    n.AbstractSockets().Remove(ByteString.FromString(name), _socks[f[3]]);
                    return "ok";
                }
                catch (InvalidOperationException e)
                {
                    return "panic: " + e.Message;
                }
            }
            case "nlsock":
                _nlsocks[f[1]] = new SfNlSock(this, f[1], (int)VtState.Int(f[2]), VtState.Hex(f[3]));
                return "ok";
            case "mcadd":
            case "mcrm":
            {
                McastTable t = _inets[f[1]].NetlinkMcastTable();
                SfNlSock s = _nlsocks[f[2]];
                bool add = f[0] == "mcadd";
                t.WithTableLocked(() =>
                {
                    if (add)
                    {
                        t.AddSocket(s);
                    }
                    else
                    {
                        t.RemoveSocket(s);
                    }
                });
                return "ok";
            }
            case "mcev":
            {
                McastTable t = _inets[f[1]].NetlinkMcastTable();
                var iface = new Interface { Name = "eth0" };
                switch (f[2])
                {
                    case "change":
                        t.OnInterfaceChangeEvent(ctx, 2, iface);
                        break;
                    case "delete":
                        t.OnInterfaceDeleteEvent(ctx, 2, iface);
                        break;
                    case "addr":
                        t.OnAddressEvent(ctx, 2, iface, new InterfaceAddr { Family = (byte)VtState.Int(f[3]) }, f[4] == "add");
                        break;
                    case "route":
                        t.OnRouteEvent(ctx, new Route { Family = (byte)VtState.Int(f[3]) }, f[4] == "add", (ushort)VtState.Hex(f[5]));
                        break;
                }
                return "ok " + FlushLog();
            }
            case "origin":
            {
                IContext c = ctx;
                if (f.Length > 1)
                {
                    c = Inet.WithNetlinkOrigin(ctx, new NetlinkOrigin { PortID = (int)VtState.Int(f[1]), Seq = (uint)VtState.Int(f[2]) });
                }
                NetlinkOrigin o = Inet.NetlinkOriginFromContext(c);
                return Inv($"ok port={o.PortID} seq={o.Seq}");
            }
            case "ctxstack":
                return $"ok stack={B(Inet.StackFromContext(ctx) is not null)} byfd={B(Inet.NamespaceByFDFromContext(ctx) is not null)}";
            case "ts":
                return RunTestStack(f);
        }
        return st.Run(line);
    }

    private static string Addrs(InterfaceAddr[] addrs) =>
        "[" + string.Join(' ', addrs.Select(a => Inv($"{a.Family}/{a.PrefixLen}/{a.Flags}/{Convert.ToHexStringLower(a.Addr ?? [])}"))) + "]";

    private static string ErrBool(Errno e) => e == Errno.NOERRNO ? "ok" : "fail";

    private string RunTestStack(string[] f)
    {
        IContext ctx = Vt.Ctx;
        if (f[1] == "new")
        {
            _stacks.Add(TestStack.NewTestStack());
            return "ok";
        }
        var s = (TestStack)_stacks[^1];
        switch (f[1])
        {
            case "iface":
                s.InterfacesMap[(int)VtState.Int(f[2])] = new Interface { Name = f[3], MTU = (uint)VtState.Int(f[4]) };
                return "ok";
            case "ifaces":
                return "ok " + string.Join(' ', s.InterfaceIDs().Select(id => Inv($"{id}:{s.Interfaces()[id].Name}:{s.Interfaces()[id].MTU}")));
            case "rmiface":
                return ErrBool(s.RemoveInterface(ctx, (int)VtState.Int(f[2])));
            case "addaddr":
                return ErrBool(s.AddInterfaceAddr(ctx, (int)VtState.Int(f[2]), new InterfaceAddr { Family = (byte)VtState.Int(f[3]), PrefixLen = (byte)VtState.Int(f[4]), Addr = Encoding.UTF8.GetBytes(f[5]) }));
            case "rmaddr":
                return ErrBool(s.RemoveInterfaceAddr(ctx, (int)VtState.Int(f[2]), new InterfaceAddr { Family = (byte)VtState.Int(f[3]), PrefixLen = (byte)VtState.Int(f[4]), Addr = Encoding.UTF8.GetBytes(f[5]) }));
            case "addrs":
            {
                Dictionary<int, InterfaceAddr[]> a = s.InterfaceAddrs();
                return "ok " + string.Join(' ', a.Keys.Order().Select(id => Inv($"{id}={Addrs(a[id])}")));
            }
            case "knobs":
            {
                var proto = (Tcpip.NetworkProtocolNumber)2048;
                s.SetTCPReceiveBufferSize(new TCPBufferSize { Min = 1, Default = 2, Max = 3 });
                s.SetTCPSendBufferSize(new TCPBufferSize { Min = 4, Default = 5, Max = 6 });
                s.SetTCPSACKEnabled(true);
                s.SetTCPRecovery(TCPLossRecovery.TCP_RACK_STATIC_REO_WND | TCPLossRecovery.TCP_RACK_NO_DUPTHRESH);
                s.SetIPv6KeepAddrOnDown(true);
                s.SetForwarding(proto, true);
                s.SetAllowExternalLoopbackTraffic(proto, true);
                s.SetPortRange(1, 2);
                s.SetRemoveConf(true);
                s.TCPReceiveBufferSize(out TCPBufferSize r);
                s.TCPSendBufferSize(out TCPBufferSize w);
                s.TCPSACKEnabled(out bool sack);
                s.TCPRecovery(out TCPLossRecovery rec);
                s.GetAllowExternalLoopbackTraffic(proto, out bool loop);
                (ushort lo, ushort hi) = s.PortRange();
                string stats = s.Statistics(null, "x") == Errno.NOERRNO ? "<nil>" : "err";
                return Inv($"ok r={{{r.Min} {r.Default} {r.Max}}} w={{{w.Min} {w.Default} {w.Max}}} sack={B(sack)} rec={(int)rec} keep={B(s.IPv6KeepAddrOnDown())} fwd={B(s.IPForwarding)} loop={B(loop)} ports={lo}-{hi} v6={B(s.SupportsIPv6())} rmconf={B(s.GetRemoveConf())} stats={stats} route={s.RouteTable().Length} new={B(ReferenceEquals(s.NewRoute(ctx, null!), Syserr.ErrNotPermitted))} rm={B(s.RemoveRoute(ctx, null!) is null)}");
            }
            case "reset":
                s.ResetConfig();
                return Inv($"ok ifaces={s.Interfaces().Count} addrs={s.InterfaceAddrs().Count} routes={s.RouteTable().Length}");
        }
        throw new InvalidDataException("unknown ts command " + f[1]);
    }
}

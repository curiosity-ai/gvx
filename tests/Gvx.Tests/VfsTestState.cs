// The command interpreter of oracle/golden_vfs.go (vtState.run), shared by
// VfsGoldenTests and the vfs benchmarks.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using FileMode = Gvx.Abi.FileMode;
using LockType = Gvx.Sentry.Fsimpl.LockType;

namespace Gvx.Tests;

/// <summary>The nsfs inode of a mount namespace in the scripts (Go vtNsRefs).</summary>
internal sealed class VtNsRefs(INamespace ns) : Refs.ITryRefCounter
{
    private long _n = 1;

    public void IncRef() => Interlocked.Increment(ref _n);

    public bool TryIncRef()
    {
        Interlocked.Increment(ref _n);
        return true;
    }

    public void DecRef(IContext ctx)
    {
        if (Interlocked.Decrement(ref _n) == 0)
        {
            ns.Destroy(ctx);
        }
    }
}

internal sealed class VtNsfs : INamespaceInodeGetter
{
    public static readonly VtNsfs Instance = new();

    public Refs.ITryRefCounter GetNamespaceInode(IContext ctx, INamespace ns) => new VtNsRefs(ns);
}

/// <summary>The context of the scripts (Go vtCtx).</summary>
internal sealed class VtCtx(VtState st) : ContextWrapper(Context.Background())
{
    private static readonly object s_creds = Auth.CtxCredentials;
    private static readonly object s_uid = Sentry.UniqueId.UniqueId.CtxGlobalUniqueID;
    private static readonly object s_cookie = Sentry.UniqueId.UniqueId.CtxInotifyCookie;

    public override object? Value(object key)
    {
        if (Equals(key, s_creds))
        {
            return st.Creds;
        }
        if (Equals(key, Vfs.CtxMountNamespace))
        {
            MountNamespace ns = st.Nss[st.Cur];
            ns.IncRef();
            return ns;
        }
        if (Equals(key, Vfs.CtxRoot))
        {
            VirtualDentry r = st.Roots[st.Cur];
            r.IncRef();
            return r;
        }
        if (Equals(key, s_uid))
        {
            return ++st.Uid;
        }
        if (Equals(key, s_cookie))
        {
            return ++st.Cookie;
        }
        if (ReferenceEquals(key, Limits.CtxLimits))
        {
            return st.LimitSet;
        }
        return Parent.Value(key);
    }
}

/// <summary>The interpreter state (Go vtState).</summary>
internal sealed class VtState
{
    public VirtualFilesystem VfsObj = null!;
    public Credentials Creds = null!;
    internal Credentials _rootCreds = null!;
    internal Credentials _userCreds = null!;
    public List<MountNamespace> Nss = [];
    public List<VirtualDentry> Roots = [];
    public int Cur;
    private VirtualDentry _cwd;

    /// <summary>The working directory.</summary>
    public VirtualDentry Cwd => _cwd;
    internal Dictionary<string, FileDescription> _fds = [];
    public ulong Uid;
    public uint Cookie;
    public LimitSet LimitSet = null!;
    public IContext Ctx = null!;

    private sealed class NoFD : Exception;

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    public static string Err(Errno e) => e switch
    {
        Errno.NOERRNO => "ok",
        GoErr.EOF => "EOF",
        _ => Inv($"err={(uint)e}"),
    };

    private static string B(bool b) => b ? "true" : "false";

    private static uint Oct(string s) => Convert.ToUInt32(s, 8);

    internal static ulong Hex(string s) => ulong.Parse(s.StartsWith("0x", StringComparison.Ordinal) ? s[2..] : s, NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    internal static long Int(string s) => long.Parse(s, CultureInfo.InvariantCulture);

    internal static string PathArg(string s) => s == "''" ? "" : s;

    private static readonly Dictionary<string, uint> s_openFlags = new()
    {
        ["rdonly"] = (uint)Linux.O_RDONLY, ["wronly"] = (uint)Linux.O_WRONLY, ["rdwr"] = (uint)Linux.O_RDWR, ["creat"] = (uint)Linux.O_CREAT, ["excl"] = (uint)Linux.O_EXCL,
        ["trunc"] = (uint)Linux.O_TRUNC, ["directory"] = (uint)Linux.O_DIRECTORY, ["nofollow"] = (uint)Linux.O_NOFOLLOW, ["path"] = (uint)Linux.O_PATH,
        ["append"] = (uint)Linux.O_APPEND, ["tmpfile"] = (uint)Linux.O_TMPFILE, ["cloexec"] = (uint)Linux.O_CLOEXEC, ["nonblock"] = (uint)Linux.O_NONBLOCK,
        ["direct"] = (uint)Linux.O_DIRECT, ["noatime"] = (uint)Linux.O_NOATIME, ["sync"] = (uint)Linux.O_SYNC,
    };

    /// <summary>
    /// Returns open flags in linux/amd64 numbering. The file system goldens
    /// come from linux/amd64, and linux/arm64 numbers O_DIRECTORY,
    /// O_NOFOLLOW, O_DIRECT, and O_LARGEFILE differently. The mapping is a
    /// bit permutation, so every bit is still compared.
    /// </summary>
    internal static uint Amd64OpenFlags(uint f)
    {
        if (!Gvx.Abi.Arch.IsArm64)
        {
            return f;
        }
        const uint moved = Linux.Arm64.O_DIRECTORY | Linux.Arm64.O_NOFOLLOW | Linux.Arm64.O_DIRECT | Linux.Arm64.O_LARGEFILE;
        uint o = f & ~moved;
        o |= (f & Linux.Arm64.O_DIRECTORY) != 0 ? Linux.Amd64.O_DIRECTORY : 0u;
        o |= (f & Linux.Arm64.O_NOFOLLOW) != 0 ? Linux.Amd64.O_NOFOLLOW : 0u;
        o |= (f & Linux.Arm64.O_DIRECT) != 0 ? Linux.Amd64.O_DIRECT : 0u;
        o |= (f & Linux.Arm64.O_LARGEFILE) != 0 ? Linux.Amd64.O_LARGEFILE : 0u;
        return o;
    }

    internal static uint ParseOpenFlags(string s, out bool exec)
    {
        uint f = 0;
        exec = false;
        foreach (string n in s.Split('|'))
        {
            if (n == "exec")
            {
                exec = true;
                continue;
            }
            f |= s_openFlags[n];
        }
        return f;
    }

    // Pop builds a PathOperation; path bytes must outlive it.
    internal PathOperation Pop(byte[] p, bool follow, ReadOnlySpan<string> toks)
    {
        var pop = new PathOperation { Root = Roots[Cur], Path = Fspath.Path.Parse(p), FollowFinalSymlink = follow };
        foreach (string t in toks)
        {
            switch (t)
            {
                case "nofollow":
                    pop.FollowFinalSymlink = false;
                    break;
                case "follow":
                    pop.FollowFinalSymlink = true;
                    break;
                case "beneath":
                    pop.ResolveFlags |= Linux.RESOLVE_BENEATH;
                    break;
                case "inroot":
                    pop.ResolveFlags |= Linux.RESOLVE_IN_ROOT;
                    break;
                case "nosym":
                    pop.ResolveFlags |= Linux.RESOLVE_NO_SYMLINKS;
                    break;
                case "noxdev":
                    pop.ResolveFlags |= Linux.RESOLVE_NO_XDEV;
                    break;
                case "nomagic":
                    pop.ResolveFlags |= Linux.RESOLVE_NO_MAGICLINKS;
                    break;
            }
        }
        pop.Start = pop.Path.Absolute && (pop.ResolveFlags & Linux.RESOLVE_IN_ROOT) == 0 ? pop.Root : _cwd;
        return pop;
    }

    internal static byte[] Bytes(string s) => Encoding.UTF8.GetBytes(PathArg(s));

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

    public void Reset()
    {
        VfsObj = new VirtualFilesystem();
        _fds = [];
        UserNamespace ns = UserNamespace.NewRootUserNamespace();
        _rootCreds = Credentials.NewRootCredentials(ns);
        _userCreds = Credentials.NewUserCredentials(new KUID(1000), new KGID(1000), [], null, ns);
        Creds = _rootCreds;
        Uid = 0;
        Cookie = 0;
        LimitSet = new LimitSet();
        LimitSet.SetUnchecked(LimitType.FileSize, new Limit(64, 64));
        Ctx = new VtCtx(this);
        VfsObj.Init(Ctx);
        VfsObj.MustRegisterFilesystemType("vtfs", new VtFSType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
        Errno err = VfsObj.NewMountNamespace(Ctx, Creds, "rootfs", "vtfs", new MountOptions(), VtNsfs.Instance, out MountNamespace? mntns);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException(err.Message());
        }
        Nss = [mntns!];
        Roots = [default];
        Cur = 0;
        Roots[0] = mntns!.Root(Ctx);
        _cwd = Roots[0];
    }

    internal static string StatString(in Statx s) =>
        Inv($"ino={s.Ino} mode={Convert.ToString(s.Mode, 8)} nlink={s.Nlink} uid={s.UID} gid={s.GID} size={s.Size} mnt={s.MntID} dev={s.DevMajor}:{s.DevMinor} attr={s.Attributes:x}/{s.AttributesMask:x} mask={s.Mask:x}");

    internal string VdString(VirtualDentry vd)
    {
        Errno err = VfsObj.PathnameWithDeleted(Ctx, Roots[Cur], vd, out ByteString p);
        string ps = err == Errno.NOERRNO ? p.ToString() : Err(err);
        if (vd.Mount.Filesystem().Impl() is not VtFilesystem)
        {
            if (KtState.VdString(vd, ps) is { } ks)
            {
                return ks;
            }
            return Inv($"mnt={vd.Mount.ID} anon path={ps}");
        }
        Statx stat = default;
        ((VtDentry)vd.Dentry.Impl()).Inode.StatTo(ref stat);
        return Inv($"mnt={vd.Mount.ID} ino={stat.Ino} path={ps}");
    }

    /// <summary>Port of vtCanonMountinfo.</summary>
    public static string CanonMountinfo(string raw)
    {
        var ms = new List<(string Id, string Parent, List<string> Others, List<string> Tags, string Mp, int Depth)>();
        var byId = new Dictionary<string, int>();
        foreach (string line in raw.TrimEnd('\n').Split('\n'))
        {
            if (line.Length == 0)
            {
                continue;
            }
            string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var tags = new List<string>();
            int i = 6;
            for (; f[i] != "-"; i++)
            {
                tags.Add(f[i]);
            }
            var rest = new List<string> { f[2], f[3], f[5] };
            rest.AddRange(f[(i + 1)..]);
            byId[f[0]] = ms.Count;
            ms.Add((f[0], f[1], rest, tags, f[4], 0));
        }
        for (int k = 0; k < ms.Count; k++)
        {
            var m = ms[k];
            var p = m;
            int depth = 0;
            while (p.Parent != p.Id && byId.TryGetValue(p.Parent, out int qi))
            {
                depth++;
                p = ms[qi];
            }
            ms[k] = m with { Depth = depth };
        }
        var sorted = ms.OrderBy(m => m.Mp, StringComparer.Ordinal).ThenBy(m => m.Depth).ToList();
        var idx = new Dictionary<string, int>();
        for (int k = 0; k < sorted.Count; k++)
        {
            idx[sorted[k].Id] = k;
        }
        var groups = new Dictionary<string, int>();
        var outLines = new List<string>();
        for (int k = 0; k < sorted.Count; k++)
        {
            var m = sorted[k];
            var tags = new List<string>();
            foreach (string t in m.Tags)
            {
                int colon = t.IndexOf(':', StringComparison.Ordinal);
                string key = t[..colon], v = t[(colon + 1)..];
                if (!groups.TryGetValue(v, out int g))
                {
                    g = groups.Count + 1;
                    groups[v] = g;
                }
                tags.Add(Inv($"{key}:g{g}"));
            }
            string parent = m.Parent != m.Id && idx.TryGetValue(m.Parent, out int pi) ? pi.ToString(CultureInfo.InvariantCulture) : "-";
            outLines.Add(Inv($"{k} {parent} {m.Mp} [{string.Join(',', tags)}] {string.Join(' ', m.Others)}"));
        }
        return string.Join(" ; ", outLines);
    }

    private static string HexBytes(ReadOnlySpan<byte> b) => b.IsEmpty ? "-" : Convert.ToHexStringLower(b);

    /// <summary>Returns the file description named name by a script.</summary>
    public FileDescription FdOf(string name) => Fd(name);

    private FileDescription Fd(string name) => _fds.TryGetValue(name, out FileDescription? fd) ? fd : throw new NoFD();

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

    public string Run(string line)
    {
        try
        {
            return RunInner(line);
        }
        catch (NoFD)
        {
            return "nofd";
        }
    }

    private string RunInner(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        IContext ctx = Ctx;
        Errno err;
        switch (f[0])
        {
            case "newvfs":
                Reset();
                return "ok";
            case "as":
                Creds = f[1] == "root" ? _rootCreds : _userCreds;
                return "ok";
            case "newns":
            case "newuserns":
            {
                UserNamespace uns = f[0] == "newuserns" ? UserNamespace.NewRootUserNamespace() : Nss[Cur].Owner;
                VirtualDentry root = Roots[Cur], cwd = _cwd;
                root.IncRef();
                cwd.IncRef();
                err = VfsObj.CloneMountNamespace(ctx, uns, Nss[Cur], ref root, ref cwd, VtNsfs.Instance, out MountNamespace? ns);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                Nss.Add(ns!);
                Roots.Add(root);
                Cur = Nss.Count - 1;
                _cwd = cwd;
                return Inv($"ok ns={Cur}");
            }
            case "usens":
                Cur = (int)Int(f[1]);
                _cwd = Roots[Cur];
                return "ok";
            case "cd":
            {
                var pop = Pop(Bytes(f[1]), true, f.AsSpan(2));
                err = VfsObj.GetDentryAt(ctx, Creds, ref pop, new GetDentryOptions { CheckSearchable = true }, out VirtualDentry vd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                _cwd = vd;
                return "ok " + VdString(vd);
            }
            case "stat":
            {
                var pop = Pop(Bytes(f[1]), true, f.AsSpan(2));
                err = VfsObj.StatAt(ctx, Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS | Linux.STATX_MNT_ID }, out Statx stat);
                return err != Errno.NOERRNO ? Err(err) : "ok " + StatString(stat);
            }
            case "get":
            {
                var pop = Pop(Bytes(f[1]), true, f.AsSpan(2));
                err = VfsObj.GetDentryAt(ctx, Creds, ref pop, new GetDentryOptions { CheckSearchable = Has(f.AsSpan(2), "search") }, out VirtualDentry vd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                try
                {
                    return "ok " + VdString(vd);
                }
                finally
                {
                    vd.DecRef(ctx);
                }
            }
            case "access":
            {
                var pop = Pop(Bytes(f[1]), true, f.AsSpan(3));
                return Err(VfsObj.AccessAt(ctx, Creds, (AccessTypes)Int(f[2]), ref pop));
            }
            case "statfs":
            {
                var pop = Pop(Bytes(f[1]), true, f.AsSpan(2));
                err = VfsObj.StatFSAt(ctx, Creds, ref pop, out Statfs s);
                return err != Errno.NOERRNO ? Err(err) : Inv($"ok type={s.Type:x} flags={s.Flags:x} namelen={s.NameLength}");
            }
            case "drain":
            {
                var pop = Pop(Bytes(f[1]), true, f.AsSpan(2));
                return Err(VfsObj.DrainDentryCache(ctx, Creds, ref pop));
            }
            case "readlink":
            {
                var pop = Pop(Bytes(f[1]), false, f.AsSpan(2));
                err = VfsObj.ReadlinkAt(ctx, Creds, ref pop, out ByteString t);
                return err != Errno.NOERRNO ? Err(err) : "ok " + t.ToString();
            }
            case "mkdir":
            {
                var pop = Pop(Bytes(f[1]), false, f.AsSpan(3));
                var opts = new MkdirOptions { Mode = new FileMode((ushort)Oct(f[2])) };
                return Err(VfsObj.MkdirAt(ctx, Creds, ref pop, ref opts));
            }
            case "mknod":
            {
                var pop = Pop(Bytes(f[1]), false, f.AsSpan(3));
                return Err(VfsObj.MknodAt(ctx, Creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)Oct(f[2])) }));
            }
            case "symlink":
            {
                var pop = Pop(Bytes(f[2]), false, f.AsSpan(3));
                return Err(VfsObj.SymlinkAt(ctx, Creds, ref pop, new ByteString(Bytes(f[1]))));
            }
            case "link":
            {
                var oldpop = Pop(Bytes(f[1]), false, f.AsSpan(3));
                var newpop = Pop(Bytes(f[2]), false, f.AsSpan(3));
                return Err(VfsObj.LinkAt(ctx, Creds, ref oldpop, ref newpop));
            }
            case "unlink":
            {
                var pop = Pop(Bytes(f[1]), false, f.AsSpan(2));
                return Err(VfsObj.UnlinkAt(ctx, Creds, ref pop));
            }
            case "rmdir":
            {
                var pop = Pop(Bytes(f[1]), false, f.AsSpan(2));
                return Err(VfsObj.RmdirAt(ctx, Creds, ref pop));
            }
            case "rename":
            {
                uint flags = Has(f.AsSpan(3), "noreplace") ? (uint)Linux.RENAME_NOREPLACE : 0;
                if (Has(f.AsSpan(3), "exchange"))
                {
                    flags |= Linux.RENAME_EXCHANGE;
                }
                if (Has(f.AsSpan(3), "whiteout"))
                {
                    flags |= Linux.RENAME_WHITEOUT;
                }
                var oldpop = Pop(Bytes(f[1]), false, f.AsSpan(3));
                var newpop = Pop(Bytes(f[2]), false, f.AsSpan(3));
                return Err(VfsObj.RenameAt(ctx, Creds, ref oldpop, ref newpop, new RenameOptions { Flags = flags }));
            }
            case "chmod":
            {
                var pop = Pop(Bytes(f[1]), true, f.AsSpan(3));
                return Err(VfsObj.SetStatAt(ctx, Creds, ref pop, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_MODE, Mode = (ushort)Oct(f[2]) } }));
            }
            case "chown":
            {
                var pop = Pop(Bytes(f[1]), true, f.AsSpan(4));
                return Err(VfsObj.SetStatAt(ctx, Creds, ref pop, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_UID | Linux.STATX_GID, UID = (uint)Int(f[2]), GID = (uint)Int(f[3]) } }));
            }
            case "xattr":
            {
                byte[] p = Bytes(f[1]);
                var pop = Pop(p, true, f.AsSpan(2));
                Errno e1 = VfsObj.GetXattrAt(ctx, Creds, ref pop, new GetXattrOptions { Name = "user.a", Size = 64 }, out _);
                pop = Pop(p, true, f.AsSpan(2));
                Errno e2 = VfsObj.ListXattrAt(ctx, Creds, ref pop, 64, out List<string>? names);
                pop = Pop(p, true, f.AsSpan(2));
                Errno e3 = VfsObj.SetXattrAt(ctx, Creds, ref pop, new SetXattrOptions { Name = "user.a", Value = "v"u8.ToArray() });
                pop = Pop(p, true, f.AsSpan(2));
                Errno e4 = VfsObj.RemoveXattrAt(ctx, Creds, ref pop, "user.a");
                pop = Pop(p, true, f.AsSpan(2));
                Errno e5 = VfsObj.GetPosixACLAt(ctx, Creds, ref pop, ACLType.AccessACL, out PosixACL? acl);
                pop = Pop(p, true, f.AsSpan(2));
                Errno e6 = VfsObj.BoundEndpointAt(ctx, Creds, ref pop, default, out _);
                return Inv($"get={Err(e1)} list={Err(e2)}/{names?.Count ?? 0} set={Err(e3)} rm={Err(e4)} acl={Err(e5)}/{B(acl is null)} bep={Err(e6)}");
            }
            case "pathname":
            {
                var pop = Pop(Bytes(f[1]), false, f.AsSpan(2));
                err = VfsObj.GetDentryAt(ctx, Creds, ref pop, default, out VirtualDentry vd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                try
                {
                    return Pathnames(vd);
                }
                finally
                {
                    vd.DecRef(ctx);
                }
            }
            case "mkdirall":
                try
                {
                    var o = new MkdirOptions { Mode = new FileMode(0x1ED /* 0755 */) };
                    return Err(VfsObj.MkdirAllAt(ctx, PathArg(f[1]), Roots[Cur], Creds, ref o, Has(f.AsSpan(2), "mustbedir")));
                }
                catch (VfsException e)
                {
                    return "error: " + e.Message;
                }
            case "synthmp":
                return ErrOf(() => VfsObj.MakeSyntheticMountpoint(ctx, PathArg(f[1]), Roots[Cur], Creds));
            case "open":
            {
                uint flags = ParseOpenFlags(f[3], out bool exec);
                var opts = new OpenOptions { Flags = flags, Mode = new FileMode((ushort)Oct(f[4])), FileExec = exec };
                var pop = Pop(Bytes(f[2]), true, f.AsSpan(5));
                err = VfsObj.OpenAt(ctx, Creds, ref pop, ref opts, out FileDescription? nfd);
                if (err != Errno.NOERRNO)
                {
                    return Inv($"{Err(err)} follow={B(pop.FollowFinalSymlink)}");
                }
                _fds[f[1]] = nfd!;
                return Inv($"ok created={B(nfd!.IsCreated())} r={B(nfd.IsReadable())} w={B(nfd.IsWritable())} flags={Amd64OpenFlags(nfd.StatusFlags()):x} {VdString(nfd.VirtualDentry())}");
            }
            case "close":
                Fd(f[1]).DecRef(ctx);
                _fds.Remove(f[1]);
                return "ok";
            case "read":
            case "pread":
            {
                FileDescription file = Fd(f[1]);
                byte[] buf;
                long n;
                if (f[0] == "read")
                {
                    buf = new byte[Int(f[2])];
                    err = file.Read(ctx, IOSequence.OfBytes(buf), default, out n);
                }
                else
                {
                    buf = new byte[Int(f[3])];
                    err = file.PRead(ctx, IOSequence.OfBytes(buf), Int(f[2]), default, out n);
                }
                return Inv($"{Err(err)} n={n} data={HexBytes(buf.AsSpan(0, (int)n))}");
            }
            case "readfull":
            {
                var buf = new byte[Int(f[3])];
                err = Fd(f[1]).ReadFull(ctx, IOSequence.OfBytes(buf), Int(f[2]), out long n);
                string es = err == GoErr.UnexpectedEOF ? "error: unexpected EOF" : Err(err);
                return Inv($"{es} n={n} data={HexBytes(buf.AsSpan(0, (int)n))}");
            }
            case "write":
            case "pwrite":
            {
                FileDescription file = Fd(f[1]);
                long n;
                if (f[0] == "write")
                {
                    err = file.Write(ctx, IOSequence.OfBytes(Encoding.UTF8.GetBytes(f[2])), default, out n);
                }
                else
                {
                    err = file.PWrite(ctx, IOSequence.OfBytes(Encoding.UTF8.GetBytes(f[3])), Int(f[2]), default, out n);
                }
                return Inv($"{Err(err)} n={n}");
            }
            case "seek":
                err = Fd(f[1]).Seek(ctx, Int(f[2]), (int)Int(f[3]), out long off);
                return Inv($"{Err(err)} off={off}");
            case "fstat":
            {
                err = Fd(f[1]).Stat(ctx, new StatOptions { Mask = Linux.STATX_BASIC_STATS | Linux.STATX_MNT_ID }, out Statx stat);
                return err != Errno.NOERRNO ? Err(err) : "ok " + StatString(stat);
            }
            case "fstatfs":
                err = Fd(f[1]).StatFS(ctx, out Statfs sfs);
                return Inv($"{Err(err)} type={sfs.Type:x}");
            case "fchmod":
                return Err(Fd(f[1]).SetStat(ctx, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_MODE, Mode = (ushort)Oct(f[2]) } }));
            case "dirents":
            {
                var ents = new List<string>();
                int limit = f.Length > 2 ? (int)Int(f[2]) : -1;
                err = Fd(f[1]).IterDirents(ctx, new IterDirentsCallbackFunc(d =>
                {
                    ents.Add(Inv($"{d.Name}:{d.Type}:{d.Ino}:{d.NextOff}"));
                    return ents.Count == limit ? Errno.EINVAL : Errno.NOERRNO;
                }));
                return $"{Err(err)} {string.Join(',', ents)}";
            }
            case "setfl":
            {
                uint flags = ParseOpenFlags(f[2], out _);
                err = Fd(f[1]).SetStatusFlags(ctx, Creds, flags);
                return Inv($"{Err(err)} flags={Amd64OpenFlags(Fd(f[1]).StatusFlags()):x}");
            }
            case "fdops":
            {
                FileDescription file = Fd(f[1]);
                Errno e1 = file.Allocate(ctx, 0, 0, 10);
                Errno e2 = file.Sync(ctx);
                Errno e3 = file.SyncData(ctx);
                Errno e4 = file.ListXattr(ctx, 64, out _);
                Errno e5 = file.GetXattr(ctx, new GetXattrOptions { Name = "user.a" }, out _);
                Errno e6 = file.SetXattr(ctx, new SetXattrOptions { Name = "user.a", Value = [] });
                Errno e7 = file.RemoveXattr(ctx, "user.a");
                var args = new SyscallArguments();
                args[1] = new SyscallArgument(Hex(f[2]));
                Errno e8 = file.Ioctl(ctx, new BytesIO(new byte[8]), 16, args, out _);
                Errno e9 = file.GetPosixACL(ctx, ACLType.AccessACL, out PosixACL? acl);
                Errno e10 = file.SyncFS(ctx);
                return Inv($"alloc={Err(e1)} sync={Err(e2)} syncdata={Err(e3)} list={Err(e4)} get={Err(e5)} set={Err(e6)} rm={Err(e7)} ioctl={Err(e8)} acl={Err(e9)}/{B(acl is null)} syncfs={Err(e10)} epollable={B(file.Epollable())} locks={B(file.SupportsLocks())} dev={file.DeviceID()} ino={file.InodeID()}");
            }
            case "mappedname":
                return Fd(f[1]).MappedName(ctx);
            case "lockp":
            case "testp":
            case "unlockp":
            {
                FileDescription file = Fd(f[1]);
                object uid = Int(f[2]);
                err = file.ComputeLockRange(ctx, (ulong)Int(f[^2]), (ulong)Int(f[^1]), Linux.SEEK_SET, out var r);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                switch (f[0])
                {
                    case "lockp":
                        return Err(file.LockPOSIX(ctx, uid, (int)Int(f[2]), (LockType)Int(f[3]), r, false));
                    case "unlockp":
                        return Err(file.UnlockPOSIX(ctx, uid, r));
                    default:
                        err = file.TestPOSIX(ctx, uid, (LockType)Int(f[3]), r, out Flock fl);
                        return Inv($"{Err(err)} type={fl.Type} pid={fl.PID} start={fl.Start} len={fl.Len}");
                }
            }
            case "flock":
                return Err(Fd(f[1]).LockBSD(ctx, (int)Int(f[2]), (LockType)Int(f[3]), false));
            case "funlock":
                return Err(Fd(f[1]).UnlockBSD(ctx));
            case "numfiles":
                return Inv($"ok {VfsObj.NumFiles()}");
            case "mount":
            {
                var opts = new MountOptions();
                string fsType = "vtfs";
                foreach (string t in f.AsSpan(3))
                {
                    switch (t)
                    {
                        case "ro":
                            opts.ReadOnly = true;
                            break;
                        case "noexec":
                            opts.Flags.NoExec = true;
                            break;
                        case "nosuid":
                            opts.Flags.NoSUID = true;
                            break;
                        case "nodev":
                            opts.Flags.NoDev = true;
                            break;
                        case "noatime":
                            opts.Flags.NoATime = true;
                            break;
                        default:
                            if (t.StartsWith("data=", StringComparison.Ordinal))
                            {
                                opts.GetFilesystemOptions.Data = t[5..];
                            }
                            else if (t.StartsWith("type=", StringComparison.Ordinal))
                            {
                                fsType = t[5..];
                            }
                            break;
                    }
                }
                var pop = Pop(Bytes(f[2]), true, default);
                return Err(VfsObj.MountAt(ctx, Creds, f[1], ref pop, fsType, opts, out _));
            }
            case "bind":
            {
                var src = Pop(Bytes(f[1]), true, default);
                var dst = Pop(Bytes(f[2]), true, default);
                return Err(VfsObj.BindAt(ctx, Creds, ref src, ref dst, Has(f.AsSpan(3), "rec")));
            }
            case "umount":
            {
                uint flags = 0;
                if (Has(f.AsSpan(2), "detach"))
                {
                    flags |= Linux.MNT_DETACH;
                }
                if (Has(f.AsSpan(2), "force"))
                {
                    flags |= Linux.MNT_FORCE;
                }
                if (Has(f.AsSpan(2), "bad"))
                {
                    flags |= 0x100;
                }
                var pop = Pop(Bytes(f[1]), true, default);
                return Err(VfsObj.UmountAt(ctx, Creds, ref pop, new UmountOptions { Flags = flags }));
            }
            case "prop":
            {
                uint flag = 0;
                foreach (string t in f[2].Split('|'))
                {
                    flag |= t switch
                    {
                        "shared" => Linux.MS_SHARED,
                        "private" => Linux.MS_PRIVATE,
                        "slave" => Linux.MS_SLAVE,
                        "unbindable" => Linux.MS_UNBINDABLE,
                        "rec" => Linux.MS_REC,
                        _ => 0u,
                    };
                }
                var pop = Pop(Bytes(f[1]), true, default);
                return Err(VfsObj.SetMountPropagationAt(ctx, Creds, ref pop, flag));
            }
            case "move":
            {
                var src = Pop(Bytes(f[1]), true, default);
                var dst = Pop(Bytes(f[2]), true, default);
                return Err(VfsObj.MoveMountAt(ctx, Creds, Nss[Cur], ref src, ref dst));
            }
            case "remount":
            {
                var opts = new MountOptions();
                foreach (string t in f.AsSpan(2))
                {
                    switch (t)
                    {
                        case "ro":
                            opts.ReadOnly = true;
                            break;
                        case "noexec":
                            opts.Flags.NoExec = true;
                            break;
                        case "nosuid":
                            opts.Flags.NoSUID = true;
                            break;
                    }
                }
                var pop = Pop(Bytes(f[1]), true, default);
                return Err(VfsObj.RemountAt(ctx, Creds, ref pop, opts));
            }
            case "pivot":
            {
                var np = Pop(Bytes(f[1]), true, default);
                var po = Pop(Bytes(f[2]), true, default);
                err = VfsObj.PivotRoot(ctx, Creds, ref np, ref po, out VirtualDentry newRoot, out _);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                Roots[Cur] = newRoot;
                _cwd = newRoot;
                return "ok";
            }
            case "mountmax":
                VfsObj.MountMax = (int)Int(f[1]);
                return "ok";
            case "mountinfo":
            case "rawinfo":
            case "rawmounts":
            {
                var sb = new StringBuilder();
                err = f[0] == "rawmounts" ? VfsObj.GenerateProcMounts(ctx, Roots[Cur], sb) : VfsObj.GenerateProcMountInfo(ctx, Roots[Cur], sb);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                return f[0] == "mountinfo" ? CanonMountinfo(sb.ToString()) : sb.ToString().TrimEnd('\n').Replace("\n", " ; ", StringComparison.Ordinal);
            }
            case "procfs":
            {
                var sb = new StringBuilder();
                VfsObj.GenerateProcFilesystems(sb);
                return sb.ToString().TrimEnd('\n').Replace("\n", " ; ", StringComparison.Ordinal);
            }
            case "epoll":
                err = VfsObj.NewEpollInstanceFD(ctx, out FileDescription? efd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                _fds[f[1]] = efd!;
                return "ok " + VdString(efd!.VirtualDentry());
            case "evfd":
            {
                VirtualDentry vd = VfsObj.NewAnonVirtualDentry("[vtevent]");
                try
                {
                    var e = new VtEventFD();
                    err = e.Vfsfd.Init(e, Linux.O_RDWR, Creds, vd.Mount, vd.Dentry, new FileDescriptionOptions { UseDentryMetadata = true });
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    _fds[f[1]] = e.Vfsfd;
                    return "ok";
                }
                finally
                {
                    vd.DecRef(ctx);
                }
            }
            case "ready":
                ((VtEventFD)Fd(f[1]).Impl()).SetReady((EventMask)Hex(f[2]));
                return "ok";
            case "ectl":
            {
                var ep = (EpollInstance)Fd(f[1]).Impl();
                FileDescription target = Fd(f[3]);
                int num = (int)Int(f[4]);
                switch (f[2])
                {
                    case "add":
                    case "mod":
                    {
                        int d = (int)Int(f[6]);
                        var ev = new EpollEvent { Events = (uint)Hex(f[5]), Data0 = d, Data1 = d + 1 };
                        return Err(f[2] == "add" ? ep.AddInterest(target, num, ev) : ep.ModifyInterest(target, num, ev));
                    }
                    default:
                        return Err(ep.DeleteInterest(target, num));
                }
            }
            case "ewait":
            {
                var ep = (EpollInstance)Fd(f[1]).Impl();
                int max = (int)Int(f[2]);
                var evs = new EpollEvent[max];
                int n = ep.ReadEvents(evs, max);
                var s = new List<string>();
                for (int i = 0; i < n; i++)
                {
                    s.Add(Inv($"{evs[i].Events:x}/{evs[i].Data0}/{evs[i].Data1}"));
                }
                return Inv($"ok {n} [{string.Join(' ', s)}]");
            }
            case "readiness":
                return Inv($"ok {(ulong)Fd(f[1]).Readiness((EventMask)Hex(f[2])):x}");
            case "inotify":
            {
                uint flags = 0;
                if (Has(f.AsSpan(2), "nonblock"))
                {
                    flags |= (uint)Linux.O_NONBLOCK;
                }
                if (Has(f.AsSpan(2), "bad"))
                {
                    flags |= Linux.O_APPEND;
                }
                err = VfsObj.NewInotifyFD(ctx, flags, out FileDescription? ifd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                _fds[f[1]] = ifd!;
                return "ok " + VdString(ifd!.VirtualDentry());
            }
            case "iwatch":
            {
                var pop = Pop(Bytes(f[2]), true, f.AsSpan(4));
                err = VfsObj.GetDentryAt(ctx, Creds, ref pop, default, out VirtualDentry vd);
                if (err != Errno.NOERRNO)
                {
                    return Err(err);
                }
                try
                {
                    int wd = ((Inotify)Fd(f[1]).Impl()).AddWatch(vd.Dentry, (uint)Hex(f[3]));
                    return Inv($"ok wd={wd}");
                }
                finally
                {
                    vd.DecRef(ctx);
                }
            }
            case "irm":
                return Err(((Inotify)Fd(f[1]).Impl()).RmWatch(ctx, (int)Int(f[2])));
            case "iread":
            {
                var buf = new byte[Int(f[2])];
                err = Fd(f[1]).Read(ctx, IOSequence.OfBytes(buf), default, out long n);
                return Inv($"{Err(err)} n={n} data={HexBytes(buf.AsSpan(0, (int)n))}");
            }
            case "ifionread":
            {
                var args = new SyscallArguments();
                args[1] = new SyscallArgument((ulong)Linux.FIONREAD);
                var io = new BytesIO(new byte[8]);
                err = Fd(f[1]).Ioctl(ctx, io, 16, args, out _);
                return $"{Err(err)} {Convert.ToHexStringLower(io.Bytes.AsSpan(0, 4))}";
            }
            case "dyn":
            case "static":
            {
                VirtualDentry vd = VfsObj.NewAnonVirtualDentry(f[0] == "dyn" ? "[vtdyn]" : "[vtstatic]");
                try
                {
                    var d = new VtDynFD();
                    d.Init(d.Vfsfd, f[0] == "dyn" ? new VtGen(f[2]) : new StaticData(ByteString.FromString(f[2])));
                    err = d.Vfsfd.Init(d, f[0] == "dyn" ? (uint)Linux.O_RDWR : Linux.O_RDONLY, Creds, vd.Mount, vd.Dentry, new FileDescriptionOptions { UseDentryMetadata = true });
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    _fds[f[1]] = d.Vfsfd;
                    return "ok";
                }
                finally
                {
                    vd.DecRef(ctx);
                }
            }
        }
        throw new InvalidOperationException("unknown command " + f[0]);
    }

    private string Pathnames(VirtualDentry vd)
    {
        VirtualDentry root = Roots[Cur];
        Errno e1 = VfsObj.PathnameWithDeleted(Ctx, root, vd, out ByteString wd);
        Errno e2 = VfsObj.PathnameReachable(Ctx, root, vd, out ByteString r);
        Errno e3 = VfsObj.PathnameForGetcwd(Ctx, root, vd, out ByteString cwd);
        Errno e4 = VfsObj.PathnameInFilesystem(Ctx, vd, out ByteString infs);
        return $"wd={wd}/{Err(e1)} r={r}/{Err(e2)} cwd={cwd}/{Err(e3)} fs={infs}/{Err(e4)}";
    }
}

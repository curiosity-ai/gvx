// Twin of oracle/golden_tmpfs.go: TmpfsState adds tmpfs commands to
// VtState and waits for the memory file's releaser after every command.
// Keep both files in step.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Tmpfs;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Ktime;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using KtimeFns = Gvx.Sentry.Ktime.Ktime;
using KTime = Gvx.Sentry.Ktime.Time;
using MemutilPkg = Gvx.Memutil.Memutil;
using PgallocCtx = Gvx.Sentry.Pgalloc.ContextID;
using SysErr = Gvx.Syserr.Error;
using DevPkg = Gvx.Sentry.Fsimpl.Dev.Dev;
using TmpfsPkg = Gvx.Sentry.Fsimpl.Tmpfs.Tmpfs;

namespace Gvx.Tests;

/// <summary>A manual realtime clock (Go tmpfsClock).</summary>
internal sealed class TmpfsClock : IClock
{
    public long NowNs = 1_700_000_000_000_000_000;

    public KTime Now() => KTime.FromNanoseconds(NowNs);

    public Sentry.Ktime.ITimer NewTimer(IListener listener) => throw new NotSupportedException("tmpfsClock.NewTimer");
}

/// <summary>The interpreter of oracle/golden_tmpfs.go (Go tmpfsState).</summary>
internal sealed class TmpfsState : IDisposable
{
    private sealed class Ep(string name) : IBoundEndpoint
    {
        public readonly string Name = name;

        public SysErr? BidirectionalConnect(IContext ctx, IConnectingEndpoint ep, Action<IReceiver, ISender> returnConnect) => throw new NotSupportedException();

        public SysErr? UnidirectionalConnect(IContext ctx, out ISender? sender) => throw new NotSupportedException();

        public bool Passcred() => false;

        public void Release(IContext ctx)
        {
        }
    }

    private sealed class Ms(TmpfsState tf, string name) : IMappingSpace
    {
        public void Invalidate(AddrRange ar, InvalidateOpts opts) =>
            tf._log.Add(Inv($"inval:{name}:0x{ar.Start.Value:x}-0x{ar.End.Value:x}:{B(opts.InvalidatePrivate)}"));
    }

    private sealed record Mapping(IMappable M, Ms Ms, AddrRange Ar, ulong Off, bool Writable);

    public VtState Vt = null!;
    private TmpfsClock _clock = null!;
    private MemoryFile? _mf;

    /// <summary>The memory file of the current script.</summary>
    internal MemoryFile? Mf => _mf;
    private MemoryLocked _acct = null!;
    private Dictionary<string, Mapping> _maps = [];
    private readonly List<string> _log = [];
    private bool _devReg;

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    private static string B(bool b) => b ? "true" : "false";

    private static string Err(Errno e) => VtState.Err(e);

    private static ulong U64(string s) => ulong.Parse(s, CultureInfo.InvariantCulture);

    private static uint Oct(string s) => Convert.ToUInt32(s, 8);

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

    public void Dispose()
    {
        _mf?.Destroy();
        _mf = null;
    }

    internal void Reset(ulong hostMem)
    {
        _mf?.Destroy();
        _acct = MemoryLocked.NewMemoryLocked();
        MemutilPkg.CreateMemFD("tmpfs-golden", 0, out long memfd);
        if (MemoryFile.NewMemoryFile(memfd, new MemoryFileOpts
        {
            DelayedEviction = DelayedEvictionType.DelayedEvictionManual,
            DisableIMAWorkAround = true,
            Accounting = _acct,
        }, out _mf) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile failed");
        }
        _clock = new TmpfsClock();
        _maps = [];
        _log.Clear();
        _devReg = false;
        TmpfsPkg.SetTotalHostMem(hostMem);
        Vt = new VtState();
        Vt.Reset();
        Vt.Ctx = Context.WithValue(Context.WithValue(Vt.Ctx, KtimeFns.CtxRealtimeClock, _clock), PgallocCtx.CtxMemoryFile, _mf);
        Vt.LimitSet.SetUnchecked(LimitType.FileSize, new Limit(Limits.Infinity, Limits.Infinity));
        Vt.VfsObj.MustRegisterFilesystemType(TmpfsPkg.Name, new FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
    }

    internal void Idle()
    {
        if (_mf is not null && _mf.WaitReleaserIdle() != Errno.NOERRNO)
        {
            throw new InvalidOperationException("WaitReleaserIdle failed");
        }
    }

    private string FlushLog()
    {
        string[] l = [.. _log];
        _log.Clear();
        Array.Sort(l, StringComparer.Ordinal);
        return "[" + string.Join(' ', l) + "]";
    }

    /// <summary>A mapping space that logs its invalidations to the shared log (Go tmpfsMS).</summary>
    internal IMappingSpace NewMs(string name) => new Ms(this, name);

    /// <summary>Returns and clears the sorted invalidation log (Go flushLog).</summary>
    internal string TakeLog() => FlushLog();

    private static long T(StatxTimestamp ts) => ts.ToNsecCapped() - 1_700_000_000_000_000_000;

    internal static string StatString(in Statx s) =>
        Inv($"ino={s.Ino} mode={Convert.ToString(s.Mode, 8)} nlink={s.Nlink} uid={s.UID} gid={s.GID} size={s.Size} blocks={s.Blocks} blksize={s.Blksize} dev={s.DevMajor}:{s.DevMinor} rdev={s.RdevMajor}:{s.RdevMinor} a={T(s.Atime)} m={T(s.Mtime)} c={T(s.Ctime)} b={T(s.Btime)} mask={s.Mask:x}");

    private static string StatfsString(in Statfs s) =>
        Inv($"type={s.Type:x} bsize={s.BlockSize} blocks={s.Blocks} bfree={s.BlocksFree} bavail={s.BlocksAvailable} files={s.Files} ffree={s.FilesFree} namelen={s.NameLength} frsize={s.FragmentSize}");

    private static SetStatOptions ParseSetStat(ReadOnlySpan<string> toks, List<string> rest)
    {
        var opts = new SetStatOptions();
        static StatxTimestamp Ts(string v) =>
            v == "now" ? new StatxTimestamp { Nsec = Linux.UTIME_NOW } : Linux.NsecToStatxTimestamp(1_700_000_000_000_000_000 + VtState.Int(v));
        foreach (string t in toks)
        {
            int eq = t.IndexOf('=', StringComparison.Ordinal);
            string k = eq >= 0 ? t[..eq] : t;
            string v = eq >= 0 ? t[(eq + 1)..] : "";
            switch (k)
            {
                case "mode":
                    opts.Stat.Mask |= Linux.STATX_MODE;
                    opts.Stat.Mode = (ushort)Oct(v);
                    break;
                case "uid":
                    opts.Stat.Mask |= Linux.STATX_UID;
                    opts.Stat.UID = (uint)VtState.Int(v);
                    break;
                case "gid":
                    opts.Stat.Mask |= Linux.STATX_GID;
                    opts.Stat.GID = (uint)VtState.Int(v);
                    break;
                case "size":
                    opts.Stat.Mask |= Linux.STATX_SIZE;
                    opts.Stat.Size = (ulong)VtState.Int(v);
                    break;
                case "atime":
                    opts.Stat.Mask |= Linux.STATX_ATIME;
                    opts.Stat.Atime = Ts(v);
                    break;
                case "mtime":
                    opts.Stat.Mask |= Linux.STATX_MTIME;
                    opts.Stat.Mtime = Ts(v);
                    break;
                case "ctime":
                    opts.Stat.Mask |= Linux.STATX_CTIME;
                    opts.Stat.Ctime = Ts(v);
                    break;
                case "mask":
                    opts.Stat.Mask |= (uint)VtState.Hex(v);
                    break;
                case "clearprivs":
                    opts.ClearPrivs = true;
                    break;
                case "needwrite":
                    opts.NeedWritePerm = true;
                    break;
                default:
                    rest.Add(t);
                    break;
            }
        }
        return opts;
    }

    private static byte[] Value(string s)
    {
        if (s == "-")
        {
            return [];
        }
        if (s.StartsWith("hex:", StringComparison.Ordinal))
        {
            return Convert.FromHexString(s[4..]);
        }
        return Encoding.UTF8.GetBytes(s);
    }

    private static string Names(List<string>? names)
    {
        if (names is null || names.Count == 0)
        {
            return "-";
        }
        names.Sort(StringComparer.Ordinal);
        return string.Join(',', names);
    }

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    // The archive that ts.TarUpperLayer writes to a file, in the oracle's
    // tmpfsTarText form: hex, with each run of 8 or more zero bytes as
    // "(<count>)".
    private static string TarText(IContext ctx, ITarSerializer ts)
    {
        string path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "nt-ttar-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (Microsoft.Win32.SafeHandles.SafeFileHandle h = File.OpenHandle(path, System.IO.FileMode.CreateNew, FileAccess.ReadWrite))
            {
                try
                {
                    ts.TarUpperLayer(ctx, h);
                }
                catch (IOException e)
                {
                    return "err " + e.Message;
                }
            }
            byte[] b = File.ReadAllBytes(path);
            var sb = new StringBuilder("ok ");
            for (int i = 0; i < b.Length;)
            {
                int j = i;
                while (j < b.Length && b[j] == 0)
                {
                    j++;
                }
                if (j - i >= 8)
                {
                    sb.Append(Inv($"({j - i})"));
                    i = j;
                    continue;
                }
                sb.Append(Inv($"{b[i]:x2}"));
                i++;
            }
            return sb.ToString();
        }
        finally
        {
            File.Delete(path);
        }
    }

    private static string Runs(ReadOnlySpan<byte> b)
    {
        if (b.IsEmpty)
        {
            return "-";
        }
        var parts = new List<string>();
        for (int i = 0; i < b.Length;)
        {
            int j = i;
            while (j < b.Length && b[j] == b[i])
            {
                j++;
            }
            parts.Add(Inv($"{b[i]:x2}x{j - i}"));
            i = j;
        }
        return string.Join(',', parts);
    }

    private PathOperation Pop(byte[] p, bool follow, ReadOnlySpan<string> toks) => Vt.Pop(p, follow, toks);

    private Errno MountOf(string p, out Mount? mnt)
    {
        mnt = null;
        PathOperation pop = Pop(VtState.Bytes(p), true, default);
        Errno err = Vt.VfsObj.GetDentryAt(Vt.Ctx, Vt.Creds, ref pop, default, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        mnt = vd.Mount;
        vd.DecRef(Vt.Ctx);
        return Errno.NOERRNO;
    }

    /// <summary>Runs one command and waits for the releaser.</summary>
    public string Run(string line)
    {
        string res = Run1(line);
        Idle();
        return res;
    }

    internal string Run1(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (f[0] == "newtf")
        {
            Reset(U64(f[1]));
            return "ok";
        }
        VtState st = Vt;
        IContext ctx = st.Ctx;
        Errno err;
        FileDescription? fd;
        switch (f[0])
        {
            case "tick":
                _clock.NowNs += VtState.Int(f[1]);
                return "ok";
            case "fsize":
                st.LimitSet.SetUnchecked(LimitType.FileSize, new Limit(U64(f[1]), U64(f[1])));
                return "ok";
            case "tmount":
                {
                    var opts = new MountOptions();
                    opts.GetFilesystemOptions.Data = VtState.PathArg(f[2]);
                    if (Has(f.AsSpan(3), "ro"))
                    {
                        opts.ReadOnly = true;
                    }
                    if (Has(f.AsSpan(3), "noatime"))
                    {
                        opts.Flags.NoATime = true;
                    }
                    if (Has(f.AsSpan(3), "tarns"))
                    {
                        opts.GetFilesystemOptions.InternalData = new FilesystemOpts { TarNanosecondTimestamps = true };
                    }
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    return Err(st.VfsObj.MountAt(ctx, st.Creds, "none", ref pop, TmpfsPkg.Name, opts, out _));
                }
            case "ttar":
                {
                    // As the oracle; the port writes children in ChildMap
                    // order, which the scripts keep ascending.
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    err = st.VfsObj.GetDentryAt(ctx, st.Creds, ref pop, default, out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        if (vd.Mount.Filesystem().Impl() is not ITarSerializer ts)
                        {
                            return "notar";
                        }
                        return TarText(ctx, ts);
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
            case "mopts":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    err = st.VfsObj.GetDentryAt(ctx, st.Creds, ref pop, default, out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        Sentry.Vfs.Filesystem fs = vd.Mount.Filesystem();
                        return $"ok type={fs.FilesystemType().Name()} opts={GoText.Quote(fs.Impl().MountOptions())}";
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
            case "tstat":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, f.AsSpan(2));
                    err = st.VfsObj.StatAt(ctx, st.Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS | Linux.STATX_BTIME }, out Statx stat);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + StatString(stat);
                }
            case "tfstat":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    err = fd.Stat(ctx, new StatOptions { Mask = Linux.STATX_BASIC_STATS | Linux.STATX_BTIME }, out Statx stat);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + StatString(stat);
                }
            case "tstatfs":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    err = st.VfsObj.StatFSAt(ctx, st.Creds, ref pop, out Statfs s);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + StatfsString(s);
                }
            case "tfstatfs":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    err = fd.StatFS(ctx, out Statfs s);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + StatfsString(s);
                }
            case "rename2":
                {
                    uint flags = 0;
                    bool mustBeDir = false;
                    foreach (string t in f.AsSpan(3))
                    {
                        switch (t)
                        {
                            case "noreplace":
                                flags |= Linux.RENAME_NOREPLACE;
                                break;
                            case "exchange":
                                flags |= Linux.RENAME_EXCHANGE;
                                break;
                            case "whiteout":
                                flags |= Linux.RENAME_WHITEOUT;
                                break;
                            case "mustbedir":
                                mustBeDir = true;
                                break;
                        }
                    }
                    byte[] p1 = VtState.Bytes(f[1]), p2 = VtState.Bytes(f[2]);
                    PathOperation oldpop = Pop(p1, false, default);
                    PathOperation newpop = Pop(p2, false, default);
                    return Err(st.VfsObj.RenameAt(ctx, st.Creds, ref oldpop, ref newpop, new RenameOptions { Flags = flags, MustBeDir = mustBeDir }));
                }
            case "mknoddev":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), false, default);
                    return Err(st.VfsObj.MknodAt(ctx, st.Creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)Oct(f[2])), DevMajor = (uint)VtState.Int(f[3]), DevMinor = (uint)VtState.Int(f[4]) }));
                }
            case "bindsock":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), false, default);
                    return Err(st.VfsObj.MknodAt(ctx, st.Creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)(Linux.S_IFSOCK | 0x1FF)), Endpoint = new Ep(f[2]) }));
                }
            case "bep":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    err = st.VfsObj.BoundEndpointAt(ctx, st.Creds, ref pop, default, out IBoundEndpoint? ep);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + ((Ep)ep!).Name;
                }
            case "setstat":
                {
                    var rest = new List<string>();
                    SetStatOptions opts = ParseSetStat(f.AsSpan(2), rest);
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, rest.ToArray());
                    return Err(st.VfsObj.SetStatAt(ctx, st.Creds, ref pop, opts));
                }
            case "fsetstat":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    SetStatOptions opts = ParseSetStat(f.AsSpan(2), []);
                    return Err(fd.SetStat(ctx, opts));
                }
            case "fallocate":
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                return Err(fd.Allocate(ctx, U64(f[2]), U64(f[3]), U64(f[4])));
            case "wbytes":
            case "pwbytes":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    long n;
                    if (f[0] == "wbytes")
                    {
                        byte[] buf = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat(f[3], (int)VtState.Int(f[2]))));
                        err = fd.Write(ctx, IOSequence.OfBytes(buf), default, out n);
                    }
                    else
                    {
                        byte[] buf = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat(f[4], (int)VtState.Int(f[3]))));
                        err = fd.PWrite(ctx, IOSequence.OfBytes(buf), VtState.Int(f[2]), default, out n);
                    }
                    return Inv($"{Err(err)} n={n}");
                }
            case "rsum":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    byte[] buf = new byte[VtState.Int(f[3])];
                    err = fd.PRead(ctx, IOSequence.OfBytes(buf), VtState.Int(f[2]), default, out long n);
                    return Inv($"{Err(err)} n={n} data={Runs(buf.AsSpan(0, (int)n))}");
                }
            case "rwflags":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    byte[] buf = new byte[4];
                    uint fl = (uint)VtState.Hex(f[2]);
                    Errno e1 = fd.PRead(ctx, IOSequence.OfBytes(buf), 0, new ReadOptions { Flags = fl }, out _);
                    Errno e2 = fd.PWrite(ctx, IOSequence.OfBytes(buf), 0, new WriteOptions { Flags = fl }, out _);
                    Errno e3 = fd.PRead(ctx, IOSequence.OfBytes(buf), -1, default, out _);
                    Errno e4 = fd.PWrite(ctx, IOSequence.OfBytes(buf), -1, default, out _);
                    return $"r={Err(e1)} w={Err(e2)} rneg={Err(e3)} wneg={Err(e4)}";
                }
            case "getx":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    err = st.VfsObj.GetXattrAt(ctx, st.Creds, ref pop, new GetXattrOptions { Name = f[2], Size = (ulong)VtState.Int(f[3]) }, out ByteString v);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + Hex(v.Span);
                }
            case "setx":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    return Err(st.VfsObj.SetXattrAt(ctx, st.Creds, ref pop, new SetXattrOptions { Name = f[2], Value = Value(f[3]), Flags = (uint)VtState.Int(f[4]) }));
                }
            case "listx":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    err = st.VfsObj.ListXattrAt(ctx, st.Creds, ref pop, (ulong)VtState.Int(f[2]), out List<string>? names);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + Names(names);
                }
            case "rmx":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    return Err(st.VfsObj.RemoveXattrAt(ctx, st.Creds, ref pop, f[2]));
                }
            case "fxattr":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    Errno e1 = fd.SetXattr(ctx, new SetXattrOptions { Name = f[2], Value = Value(f[3]) });
                    Errno e2 = fd.GetXattr(ctx, new GetXattrOptions { Name = f[2], Size = 256 }, out ByteString v);
                    Errno e3 = fd.ListXattr(ctx, 256, out List<string>? names);
                    Errno e4 = fd.RemoveXattr(ctx, f[2]);
                    Errno e5 = fd.ListXattr(ctx, 256, out List<string>? names2);
                    return $"set={Err(e1)} get={Err(e2)}/{Hex(v.Span)} list={Err(e3)}/{Names(names)} rm={Err(e4)} list={Err(e5)}/{Names(names2)}";
                }
            case "acl":
                {
                    ACLType t = f[2] == "default" ? ACLType.DefaultACL : ACLType.AccessACL;
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    err = st.VfsObj.GetPosixACLAt(ctx, st.Creds, ref pop, t, out PosixACL? acl);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    return acl is null ? "ok nil" : "ok " + acl;
                }
            case "facl":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    Errno e1 = fd.GetPosixACL(ctx, ACLType.AccessACL, out PosixACL? a1);
                    Errno e2 = fd.GetPosixACL(ctx, ACLType.DefaultACL, out PosixACL? a2);
                    return $"access={Err(e1)}/{a1?.ToString() ?? "nil"} default={Err(e2)}/{a2?.ToString() ?? "nil"}";
                }
            case "mem":
                {
                    (MemoryStats stats, ulong total) = _acct.Copy();
                    AllocationStats a = _mf!.AllocationStats();
                    return Inv($"ok tmpfs={stats.Tmpfs} anon={stats.Anonymous} total={total} alloc={a.AllocatedBytes} pending={a.PendingReleaseBytes}");
                }
            case "memfd":
            case "zerofile":
                {
                    err = MountOf(f[2], out Mount? mnt);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    FileDescription? nfd;
                    err = f[0] == "memfd"
                        ? TmpfsPkg.NewMemfd(ctx, st.Creds, mnt!, f[4] == "1", f[3], out nfd)
                        : TmpfsPkg.NewZeroFile(ctx, st.Creds, mnt!, (ulong)VtState.Int(f[3]), out nfd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    st._fds[f[1]] = nfd!;
                    return "ok memfd=" + B(TmpfsPkg.IsMemfd(nfd));
                }
            case "ismemfd":
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                return "ok " + B(TmpfsPkg.IsMemfd(fd));
            case "seals":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    err = TmpfsPkg.GetSeals(fd, out uint s);
                    return Inv($"{Err(err)} seals={s:x}");
                }
            case "addseals":
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                return Err(TmpfsPkg.AddSeals(fd, (uint)VtState.Hex(f[2])));
            case "fdpath":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    err = st.VfsObj.PathnameWithDeleted(ctx, st.Roots[st.Cur], fd.VirtualDentry(), out ByteString p);
                    return $"{Err(err)} {p}";
                }
            case "mmap":
                {
                    if (!st._fds.TryGetValue(f[2], out fd))
                    {
                        return "nofd";
                    }
                    var opts = new MMapOpts { Length = VtState.Hex(f[5]), Offset = VtState.Hex(f[6]), Perms = AccessType.ReadWrite, MaxPerms = AccessType.AnyAccess };
                    err = fd.ConfigureMMap(ctx, opts);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    opts.MappingIdentity?.DecRef(ctx);
                    var ar = new AddrRange(new Addr(VtState.Hex(f[4])), new Addr(VtState.Hex(f[4]) + VtState.Hex(f[5])));
                    var ms = new Ms(this, f[3]);
                    bool w = f[7] == "1";
                    err = opts.Mappable!.AddMapping(ctx, ms, ar, opts.Offset, w);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    _maps[f[1]] = new Mapping(opts.Mappable, ms, ar, opts.Offset, w);
                    return Inv($"ok sentryowned={B(opts.SentryOwnedContent)} namemut={(int)opts.NameMut} huge={B(opts.Mappable.MayUseHugepages())}");
                }
            case "munmap":
                {
                    Mapping m = _maps[f[1]];
                    m.M.RemoveMapping(ctx, m.Ms, m.Ar, m.Off, m.Writable);
                    _maps.Remove(f[1]);
                    return "ok";
                }
            case "translate":
                {
                    Mapping m = _maps[f[1]];
                    err = m.M.Translate(ctx, new MappableRange(VtState.Hex(f[2]), VtState.Hex(f[3])), new MappableRange(VtState.Hex(f[4]), VtState.Hex(f[5])), AccessType.ReadWrite, out Translation[] ts, out bool busError);
                    var parts = new List<string>();
                    foreach (Translation t in ts)
                    {
                        parts.Add(Inv($"0x{t.Source.Start:x}-0x{t.Source.End:x}@0x{t.Offset:x}:{t.Perms}"));
                    }
                    string es = busError ? "bus:" + Err(err) : Err(err);
                    return $"{es} [{string.Join(' ', parts)}]";
                }
            case "log":
                return "ok " + FlushLog();
            case "devmount":
                {
                    if (!_devReg)
                    {
                        st.VfsObj.MustRegisterFilesystemType(DevPkg.Name, new Sentry.Fsimpl.Dev.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
                        _devReg = true;
                    }
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    return Err(st.VfsObj.MountAt(ctx, st.Creds, "dev", ref pop, DevPkg.Name, new MountOptions(), out _));
                }
            case "devfile":
                {
                    PathOperation pop = Pop(VtState.Bytes(f[1]), true, default);
                    err = st.VfsObj.GetDentryAt(ctx, st.Creds, ref pop, default, out VirtualDentry root);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        DevPkg.CreateDeviceFile(ctx, st.VfsObj, st.Creds, root, f[2], (uint)VtState.Int(f[3]), (uint)VtState.Int(f[4]), new FileMode((ushort)Oct(f[5])), null, null);
                        return "ok";
                    }
                    catch (VfsException e)
                    {
                        return "error: " + e.Message;
                    }
                    finally
                    {
                        root.DecRef(ctx);
                    }
                }
        }
        return st.Run(line);
    }
}

/// <summary>
/// A tmpfs mount with one 4 KiB file, shared by the allocation test and the
/// benchmarks (Go twins in oracle/bench_tmpfs_test.go).
/// </summary>
internal sealed class TmpfsBenchState : IDisposable
{
    private readonly TmpfsState _tf = new();
    private readonly FileDescription _fd;
    private readonly byte[] _lookupPath = "/t/d/sub/file"u8.ToArray();

    public TmpfsBenchState()
    {
        foreach (string line in (ReadOnlySpan<string>)["newtf 8589934592", "mkdir /t 0755", "tmount /t ''", "mkdir /t/d 0755", "mkdir /t/d/sub 0755", "open f /t/d/sub/file creat|rdwr 0644"])
        {
            string res = _tf.Run(line);
            if (!res.StartsWith("ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"{line}: {res}");
            }
        }
        _fd = _tf.Vt.FdOf("f");
    }

    public void Dispose() => _tf.Dispose();

    /// <summary>The open file.</summary>
    public FileDescription Fd => _fd;

    /// <summary>The context of the scripts.</summary>
    public IContext Ctx => _tf.Vt.Ctx;

    /// <summary>Writes 4 KiB at offset 0.</summary>
    public void Write4K(IOSequence src)
    {
        Errno err = _fd.PWrite(_tf.Vt.Ctx, src, 0, default, out long n);
        if (err != Errno.NOERRNO || n != 4096)
        {
            Throw(err);
        }
    }

    /// <summary>Reads 4 KiB at offset 0.</summary>
    public void Read4K(IOSequence dst)
    {
        Errno err = _fd.PRead(_tf.Vt.Ctx, dst, 0, default, out long n);
        if (err != Errno.NOERRNO || n != 4096)
        {
            Throw(err);
        }
    }

    /// <summary>Gets the dentry of a file three components below the mount root.</summary>
    public void Lookup()
    {
        PathOperation pop = _tf.Vt.Pop(_lookupPath, true, default);
        Errno err = _tf.Vt.VfsObj.GetDentryAt(_tf.Vt.Ctx, _tf.Vt.Creds, ref pop, default, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            Throw(err);
        }
        vd.DecRef(_tf.Vt.Ctx);
    }

    private static void Throw(Errno err) => throw new InvalidOperationException(err.Message());
}

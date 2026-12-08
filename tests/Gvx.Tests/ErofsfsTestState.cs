// Twin of oracle/golden_erofsfs.go: ErofsfsState adds EROFS commands to
// OverlayState. The base images come from tests/golden/erofsfs, where the
// Go compiler wrote them. Keep both files in step.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Safemem;
using Gvx.Sentry.Blockdev;
using Gvx.Sentry.Fsimpl.Erofs;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Platform.Hvcommon;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using ErofsPkg = Gvx.Sentry.Fsimpl.Erofs.Erofs;
using ErofsFsType = Gvx.Sentry.Fsimpl.Erofs.FilesystemType;
using MemmapPkg = Gvx.Sentry.Memmap.Memmap;
using OverlayFs = Gvx.Sentry.Fsimpl.Overlay;

namespace Gvx.Tests;

/// <summary>The interpreter of oracle/golden_erofsfs.go (Go erofsfsState).</summary>
internal sealed class ErofsfsState : IDisposable
{
    private sealed record Mapping(IMappable M, IMappingSpace Ms, AddrRange Ar, ulong Off);

    public readonly OverlayState Ov = new();
    private readonly string _dir;
    private readonly Dictionary<string, byte[]> _images = [];
    private Dictionary<string, Stats> _stats = [];
    private Dictionary<string, Mapping> _maps = [];

    public ErofsfsState()
    {
        _dir = Directory.CreateTempSubdirectory("erofsfs-golden").FullName;
    }

    public void Dispose()
    {
        Ov.Dispose();
        Directory.Delete(_dir, true);
    }

    private TmpfsState Tf => Ov.Tf;

    private static string Err(Errno e) => VtState.Err(e);

    private static string BusErr(Errno e) =>
        MemmapPkg.IsBusError(e) ? "bus:" + Err(MemmapPkg.UnwrapBusError(e)) : Err(e);

    private static string B(bool b) => b ? "true" : "false";

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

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

    internal static string Sum(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(SHA256.HashData(b).AsSpan(0, 8));

    /// <summary>Summarizes up to the first 6 runs of equal bytes (Go erofsfsRunsShort).</summary>
    private static string RunsShort(ReadOnlySpan<byte> b)
    {
        if (b.IsEmpty)
        {
            return "-";
        }
        var parts = new List<string>();
        int i = 0;
        while (i < b.Length && parts.Count < 6)
        {
            int j = i;
            while (j < b.Length && b[j] == b[i])
            {
                j++;
            }
            parts.Add(Inv($"{b[i]:x2}x{j - i}"));
            i = j;
        }
        if (i < b.Length)
        {
            parts.Add("+");
        }
        return string.Join(',', parts);
    }

    private static string Hex0x(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    /// <summary>Runs one command and waits for the releaser.</summary>
    public string Run(string line)
    {
        string res = Run1(line);
        Tf.Idle();
        return res;
    }

    private void WriteImage(string name, byte[] b)
    {
        _images[name] = b;
        File.WriteAllBytes(Path.Combine(_dir, name + ".img"), b);
    }

    private Errno GetVD(string p, out VirtualDentry vd)
    {
        VtState st = Tf.Vt;
        PathOperation pop = st.Pop(VtState.Bytes(p), true, default);
        return st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out vd);
    }

    private string Run1(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        switch (f[0])
        {
            case "newefs":
                Ov.Run1("newov " + f[1]);
                Tf.Vt.VfsObj.MustRegisterFilesystemType(ErofsPkg.Name, new ErofsFsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                _stats = [];
                _maps = [];
                return "ok";
            case "eimg":
                {
                    byte[] b = Golden.Gunzip("erofsfs", f[1] + ".img.gz");
                    WriteImage(f[1], b);
                    return Inv($"ok size={b.Length} sha={Sum(b)}");
                }
            case "epatch":
            case "etrunc":
                {
                    byte[] b = (byte[])_images[f[2]].Clone();
                    if (f[0] == "epatch")
                    {
                        byte[] v = Convert.FromHexString(f[4]);
                        v.CopyTo(b.AsSpan((int)VtState.Int(f[3])));
                    }
                    else
                    {
                        b = b[..(int)VtState.Int(f[3])];
                    }
                    WriteImage(f[1], b);
                    return $"ok sha={Sum(b)}";
                }
        }
        VtState st = Tf.Vt;
        IContext ctx = st.Ctx;
        Errno err;
        FileDescription? fd;
        switch (f[0])
        {
            case "emount":
                {
                    ReadOnlySpan<string> toks = f.AsSpan(3);
                    string data = "";
                    if (!Has(toks, "noifd"))
                    {
                        if (Has(toks, "badifd"))
                        {
                            data = "ifd=x";
                        }
                        else
                        {
                            byte[] p = Encoding.UTF8.GetBytes(Path.Combine(_dir, f[2] + ".img") + "\0");
                            int hfd = Interop.Posix.Open(p, Linux.O_RDONLY | Linux.O_CLOEXEC, 0);
                            if (hfd < 0)
                            {
                                throw new InvalidOperationException("open image failed");
                            }
                            data = "ifd=" + hfd.ToString(CultureInfo.InvariantCulture);
                        }
                    }
                    var iopts = new InternalFilesystemOptions();
                    foreach (string t in toks)
                    {
                        if (t.StartsWith("extra=", StringComparison.Ordinal))
                        {
                            data += "," + t[6..];
                        }
                    }
                    if (Has(toks, "stats"))
                    {
                        Stats s = Stats.NewStats(() => 0);
                        _stats[f[1]] = s;
                        iopts.BlockStats = s;
                    }
                    var opts = new MountOptions();
                    opts.GetFilesystemOptions.Data = data;
                    opts.GetFilesystemOptions.InternalData = iopts;
                    opts.ReadOnly = Has(toks, "ro");
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                    try
                    {
                        return Err(st.VfsObj.MountAt(ctx, st.Creds, "none", ref pop, ErofsPkg.Name, opts, out _));
                    }
                    catch (Gvx.Erofs.ErofsFormatException e)
                    {
                        // Go returns the reader's error, which is not an errno.
                        return "error: " + e.Message;
                    }
                }
            case "estats":
                {
                    Snapshot sn = _stats[f[1]].Snapshot();
                    return Inv($"ok reads={sn.ReadsCompleted} merged={sn.ReadsMerged} sectors={sn.SectorsRead} inflight={sn.InFlight}");
                }
            case "elimit":
            case "ecache":
                {
                    err = GetVD(f[1], out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        if (vd.Mount.Filesystem().Impl() is not Sentry.Fsimpl.Erofs.Filesystem efs)
                        {
                            return "noterofs";
                        }
                        if (f[0] == "elimit")
                        {
                            efs.MaxCachedDentries = (ulong)VtState.Int(f[2]);
                            return "ok";
                        }
                        return Inv($"ok len={efs.CachedDentriesLen}");
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
            case "ersum":
            case "eread":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    byte[] buf;
                    long n;
                    if (f[0] == "ersum")
                    {
                        buf = new byte[VtState.Int(f[3])];
                        err = fd.PRead(ctx, IOSequence.OfBytes(buf), VtState.Int(f[2]), default, out n);
                    }
                    else
                    {
                        buf = new byte[VtState.Int(f[2])];
                        err = fd.Read(ctx, IOSequence.OfBytes(buf), default, out n);
                    }
                    ReadOnlySpan<byte> got = buf.AsSpan(0, (int)n);
                    return Inv($"{Err(err)} n={n} sum={Sum(got)} runs={RunsShort(got)}");
                }
            case "eflags":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    byte[] buf = new byte[4];
                    var ro = new ReadOptions { Flags = (uint)VtState.Hex(f[2]) };
                    Errno err1 = fd.PRead(ctx, IOSequence.OfBytes(buf), 0, ro, out long n1);
                    Errno err2 = fd.Read(ctx, IOSequence.OfBytes(buf), ro, out long n2);
                    Errno err3 = fd.PRead(ctx, IOSequence.OfBytes([]), 0, default, out long n3);
                    Errno err4 = fd.Read(ctx, IOSequence.OfBytes([]), default, out long n4);
                    return Inv($"p={Err(err1)}/{n1} r={Err(err2)}/{n2} p0={Err(err3)}/{n3} r0={Err(err4)}/{n4}");
                }
            case "emmap":
                {
                    if (!st._fds.TryGetValue(f[2], out fd))
                    {
                        return "nofd";
                    }
                    var opts = new MMapOpts
                    {
                        Length = VtState.Hex(f[5]),
                        Offset = VtState.Hex(f[6]),
                        Private = f[7] == "1",
                        Perms = AccessType.ReadOnly,
                        MaxPerms = f[8] == "1" ? AccessType.AnyAccess : AccessType.ReadOnly,
                    };
                    err = fd.ConfigureMMap(ctx, opts);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    opts.MappingIdentity?.DecRef(ctx);
                    var ar = new AddrRange(new Addr(VtState.Hex(f[4])), new Addr(VtState.Hex(f[4]) + VtState.Hex(f[5])));
                    IMappingSpace ms = Tf.NewMs(f[3]);
                    err = opts.Mappable!.AddMapping(ctx, ms, ar, opts.Offset, false);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    _maps[f[1]] = new Mapping(opts.Mappable, ms, ar, opts.Offset);
                    return $"ok sentryowned={B(opts.SentryOwnedContent)} huge={B(opts.Mappable.MayUseHugepages())}";
                }
            case "ecopymap":
                {
                    Mapping m = _maps[f[1]];
                    ulong start = VtState.Hex(f[3]);
                    var dst = new AddrRange(new Addr(start), new Addr(start + m.Ar.Length()));
                    err = m.M.CopyMapping(ctx, m.Ms, m.Ar, dst, m.Off, false);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    _maps[f[2]] = m with { Ar = dst };
                    return "ok";
                }
            case "emunmap":
                {
                    Mapping m = _maps[f[1]];
                    m.M.RemoveMapping(ctx, m.Ms, m.Ar, m.Off, false);
                    _maps.Remove(f[1]);
                    return "ok";
                }
            case "einval":
                {
                    Mapping m = _maps[f[1]];
                    err = m.M.InvalidateUnsavable(ctx);
                    return $"{Err(err)} {Tf.TakeLog()}";
                }
            case "etranslate":
                {
                    Mapping m = _maps[f[1]];
                    AccessType at = f[6] == "w" ? AccessType.ReadWrite : AccessType.ReadOnly;
                    err = m.M.Translate(ctx, new MappableRange(VtState.Hex(f[2]), VtState.Hex(f[3])), new MappableRange(VtState.Hex(f[4]), VtState.Hex(f[5])), at, out Translation[] ts, out bool busError);
                    var parts = new List<string>();
                    foreach (Translation t in ts)
                    {
                        string kind = ReferenceEquals(t.File, Tf.Mf) ? "mf" : "img";
                        string sum;
                        Errno merr = t.File!.MapInternal(t.FileRange(), AccessType.ReadOnly, out BlockSeq bs);
                        if (merr != Errno.NOERRNO)
                        {
                            sum = Err(merr);
                        }
                        else
                        {
                            byte[] buf = new byte[bs.NumBytes];
                            BlockSeq.CopySeq(BlockSeq.Of(Block.FromSafeSlice(buf)), bs, out _);
                            sum = Sum(buf);
                        }
                        parts.Add($"{Hex0x(t.Source.Start)}-{Hex0x(t.Source.End)}@{kind}:{Hex0x(t.Offset)}:{t.Perms}:{sum}");
                    }
                    string es = busError ? "bus:" + Err(err) : Err(err);
                    return $"{es} [{string.Join(' ', parts)}]";
                }
            case "eimgfile":
                {
                    Mapping m = _maps[f[1]];
                    ulong ps = (ulong)HostArch.PageSize;
                    err = m.M.Translate(ctx, new MappableRange(0, ps), new MappableRange(0, ps), AccessType.ReadOnly, out Translation[] ts, out _);
                    if (err != Errno.NOERRNO || ts.Length == 0)
                    {
                        return Err(err);
                    }
                    IFile file = ts[0].File!;
                    ulong off = VtState.Hex(f[2]);
                    var fr = new FileRange(off, off + VtState.Hex(f[3]));
                    Errno werr = file.MapInternal(fr, AccessType.WriteOnly, out _);
                    Errno rerr = file.MapInternal(fr, AccessType.ReadOnly, out _);
                    Errno derr = file.DataFD(new FileRange(0, ps), out long dfd);
                    bool imm = file is IImmutableReadOnlyFile i && i.ImmutableReadOnly();
                    return Inv($"w={BusErr(werr)} r={BusErr(rerr)} datafd={Err(derr)}/{B(dfd >= 0)} fdmatch={B(dfd == file.FD())} imm={B(imm)} type={(int)file.MemoryType()}");
                }
            case "eflagsfs":
                {
                    err = GetVD(f[1], out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        IFilesystemImpl impl = vd.Mount.Filesystem().Impl();
                        var acl = impl as OverlayFs.INoPosixACLFilesystem;
                        var imm = impl as OverlayFs.IImmutableReadOnlyFilesystem;
                        return $"ok noacl={B(acl is not null && acl.NoPosixACL())}/{B(acl is not null)} imm={B(imm is not null && imm.ImmutableReadOnly())}/{B(imm is not null)} drain={Err(impl.DrainDentryCache(ctx))}";
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
        }
        return Ov.Run1(line);
    }
}

/// <summary>Drives the EROFS benchmark operations on a mounted image.</summary>
internal sealed class ErofsfsBenchState : IDisposable
{
    internal static readonly string[] Setup =
    [
        "newefs 8589934592", "eimg main", "mkdir /e 0755", "emount /e main",
        "open f /e/etc/big rdonly 0", "open d /e/etc rdonly|directory 0",
    ];

    private readonly ErofsfsState _es = new();
    private readonly FileDescription _fd;
    private readonly FileDescription _dir;
    private readonly byte[] _lookupPath = "/e/usr/include/linux/netfilter/xt_connmark.h"u8.ToArray();
    private readonly CountingCallback _cb = new();

    private sealed class CountingCallback : IIterDirentsCallback
    {
        public int N;

        public Errno Handle(Dirent dirent)
        {
            N++;
            return Errno.NOERRNO;
        }
    }

    public ErofsfsBenchState()
    {
        foreach (string line in Setup)
        {
            string res = _es.Run(line);
            if (!res.StartsWith("ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"{line}: {res}");
            }
        }
        _fd = _es.Ov.Tf.Vt.FdOf("f");
        _dir = _es.Ov.Tf.Vt.FdOf("d");
    }

    public void Dispose() => _es.Dispose();

    /// <summary>Reads 4 KiB at offset 0 of a cached file.</summary>
    public void Read4K(IOSequence dst)
    {
        Errno err = _fd.PRead(_es.Ov.Tf.Vt.Ctx, dst, 0, default, out long n);
        if (err != Errno.NOERRNO || n != 4096)
        {
            Throw(err);
        }
    }

    /// <summary>Gets the dentry of a file four directories deep.</summary>
    public void Lookup()
    {
        VtState vt = _es.Ov.Tf.Vt;
        PathOperation pop = vt.Pop(_lookupPath, true, default);
        Errno err = vt.VfsObj.GetDentryAt(vt.Ctx, vt.Creds, ref pop, default, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            Throw(err);
        }
        vd.DecRef(vt.Ctx);
    }

    /// <summary>Seeks to 0 and lists the whole directory.</summary>
    public int Readdir()
    {
        IContext ctx = _es.Ov.Tf.Vt.Ctx;
        _dir.Seek(ctx, 0, Linux.SEEK_SET, out _);
        _cb.N = 0;
        Errno err = _dir.IterDirents(ctx, _cb);
        if (err != Errno.NOERRNO)
        {
            Throw(err);
        }
        return _cb.N;
    }

    private static void Throw(Errno err) => throw new InvalidOperationException(err.Message());
}

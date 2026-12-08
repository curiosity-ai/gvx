// Twin of oracle/golden_overlay.go: OverlayState adds overlay commands to
// TmpfsState. Keep both files in step.

using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Fsimpl.Overlay;
using Gvx.Sentry.Vfs;
using OverlayPkg = Gvx.Sentry.Fsimpl.Overlay.Overlay;
using OverlayFsType = Gvx.Sentry.Fsimpl.Overlay.FilesystemType;

namespace Gvx.Tests;

/// <summary>The interpreter of oracle/golden_overlay.go (Go overlayState).</summary>
internal sealed class OverlayState : IDisposable
{
    public readonly TmpfsState Tf = new();

    private static string Err(Errno e) => VtState.Err(e);

    private static string B(bool b) => b ? "true" : "false";

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    public void Dispose() => Tf.Dispose();

    /// <summary>Runs one command and waits for the releaser.</summary>
    public string Run(string line)
    {
        string res = Run1(line);
        Tf.Idle();
        return res;
    }

    private Errno GetVD(string p, out VirtualDentry vd)
    {
        VtState st = Tf.Vt;
        PathOperation pop = st.Pop(VtState.Bytes(p), true, default);
        return st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out vd);
    }

    private static Sentry.Fsimpl.Overlay.Filesystem? Ovfs(VirtualDentry vd) =>
        vd.Mount.Filesystem().Impl() as Sentry.Fsimpl.Overlay.Filesystem;

    internal string Run1(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (f[0] == "newov")
        {
            Tf.Reset(ulong.Parse(f[1], CultureInfo.InvariantCulture));
            Tf.Vt.VfsObj.MustRegisterFilesystemType(OverlayPkg.Name, new OverlayFsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
            return "ok";
        }
        VtState st = Tf.Vt;
        IContext ctx = st.Ctx;
        Errno err;
        FileDescription? fd;
        switch (f[0])
        {
            case "omount":
                {
                    var opts = new MountOptions();
                    opts.GetFilesystemOptions.Data = VtState.PathArg(f[2]);
                    if (f.AsSpan(3).Contains("ro"))
                    {
                        opts.ReadOnly = true;
                    }
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                    return Err(st.VfsObj.MountAt(ctx, st.Creds, "none", ref pop, OverlayPkg.Name, opts, out _));
                }
            case "oimount":
                {
                    var fsopts = new FilesystemOptions();
                    var held = new List<VirtualDentry>();
                    try
                    {
                        if (f[2] != "-")
                        {
                            err = GetVD(f[2], out VirtualDentry up);
                            if (err != Errno.NOERRNO)
                            {
                                return Err(err);
                            }
                            held.Add(up);
                            fsopts.UpperRoot = up;
                        }
                        var lowers = new List<VirtualDentry>();
                        foreach (string p in f[3].Split(','))
                        {
                            err = GetVD(p, out VirtualDentry lo);
                            if (err != Errno.NOERRNO)
                            {
                                return Err(err);
                            }
                            held.Add(lo);
                            lowers.Add(lo);
                        }
                        fsopts.LowerRoots = [.. lowers];
                        foreach (string t in f.AsSpan(4))
                        {
                            if (t == "scratch")
                            {
                                fsopts.Scratch = true;
                            }
                            else if (t.StartsWith("dirdev=", StringComparison.Ordinal))
                            {
                                string[] mm = t[7..].Split(':');
                                fsopts.DirDevMajor = uint.Parse(mm[0], CultureInfo.InvariantCulture);
                                fsopts.DirDevMinor = uint.Parse(mm[1], CultureInfo.InvariantCulture);
                            }
                        }
                        var opts = new MountOptions();
                        opts.GetFilesystemOptions.InternalData = fsopts;
                        PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                        return Err(st.VfsObj.MountAt(ctx, st.Creds, "none", ref pop, OverlayPkg.Name, opts, out _));
                    }
                    finally
                    {
                        foreach (VirtualDentry vd in held)
                        {
                            vd.DecRef(ctx);
                        }
                    }
                }
            case "ostate":
                {
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), false, default);
                    err = st.VfsObj.GetDentryAt(ctx, st.Creds, ref pop, default, out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        return $"ok copiedup={B(OverlayPkg.IsCopiedUp(vd.Dentry))} onlower={B(OverlayPkg.IsOnLower(vd.Dentry))}";
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
            case "oupper":
                {
                    err = GetVD(f[1], out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        if (!OverlayPkg.UpperRoot(vd.Mount.Filesystem(), out VirtualDentry up))
                        {
                            return "ok none";
                        }
                        try
                        {
                            return $"ok fs={up.Mount.Filesystem().FilesystemType().Name()} root={B(ReferenceEquals(up.Dentry, up.Mount.Root()))}";
                        }
                        finally
                        {
                            up.DecRef(ctx);
                        }
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
            case "olimit":
            case "ocache":
                {
                    err = GetVD(f[1], out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        Sentry.Fsimpl.Overlay.Filesystem? ovfs = Ovfs(vd);
                        if (ovfs is null)
                        {
                            return "notoverlay";
                        }
                        if (f[0] == "olimit")
                        {
                            ovfs.Unused.MaxLen = int.Parse(f[2], CultureInfo.InvariantCulture);
                            return "ok";
                        }
                        return Inv($"ok len={ovfs.Unused.Len}");
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
            case "odrain":
                {
                    err = GetVD(f[1], out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        return OverlayPkg.PrepareSave(ctx, vd.Mount.Filesystem()) ? "ok" : "notsupported";
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
            case "owhiteout":
                {
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), false, default);
                    return Err(OverlayPkg.CreateWhiteout(ctx, st.VfsObj, st.Creds, ref pop));
                }
            case "osync":
                {
                    err = GetVD(f[1], out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        return Err(vd.Mount.Filesystem().Impl().Sync(ctx));
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
            case "fsync":
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                return $"sync={Err(fd.Sync(ctx))} data={Err(fd.SyncData(ctx))}";
            case "fready":
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                return Inv($"ok {(ulong)fd.Readiness((Waiter.EventMask)0xffff):x} epollable={B(fd.Epollable())}");
            case "fclose":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    err = fd.OnClose(ctx);
                    fd.DecRef(ctx);
                    st._fds.Remove(f[1]);
                    return Err(err);
                }
            case "fsetfl":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    err = fd.SetStatusFlags(ctx, st.Creds, (uint)VtState.Hex(f[2]));
                    return Inv($"{Err(err)} flags={fd.StatusFlags():x}");
                }
            case "fstatx":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    err = fd.Stat(ctx, new StatOptions { Mask = (uint)VtState.Hex(f[2]) }, out Statx stat);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + TmpfsState.StatString(stat);
                }
            case "tstatx":
                {
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, f.AsSpan(3));
                    err = st.VfsObj.StatAt(ctx, st.Creds, ref pop, new StatOptions { Mask = (uint)VtState.Hex(f[2]) }, out Statx stat);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + TmpfsState.StatString(stat);
                }
            case "facl2":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    err = fd.SetPosixACL(ctx, ACLType.AccessACL, null, false, out PosixACL? acl, out Abi.FileMode mode);
                    return $"{Err(err)} nil={B(acl is null)} mode={Convert.ToString(mode.Value, 8)}";
                }
            case "syncall":
                // A vfs interpreter command that VtState lacks.
                return Err(st.VfsObj.SyncAllFilesystems(ctx));
        }
        return Tf.Run1(line);
    }
}

/// <summary>
/// The state of the overlay benchmarks (Go overlayBenchState in
/// oracle/bench_overlay_test.go): a lower file under directories merged
/// from an upper and a lower tmpfs layer.
/// </summary>
internal sealed class OverlayBenchState : IDisposable
{
    internal static readonly string[] Setup =
    [
        "newov 8589934592", "mkdir /lower 0755", "mkdir /upper 0755", "mkdir /m 0755", "tmount /lower ''", "tmount /upper ''",
        "mkdir /lower/d 0755", "mkdir /lower/d/sub 0755", "open w /lower/d/sub/file creat|rdwr 0644", "wbytes w 4096 a", "close w",
        "mkdir /upper/d 0755", "mkdir /upper/d/sub 0755", "omount /m lowerdir=/lower,upperdir=/upper", "open f /m/d/sub/file rdonly 0",
    ];

    private readonly OverlayState _ov = new();
    private readonly FileDescription _fd;
    private readonly byte[] _lookupPath = "/m/d/sub/file"u8.ToArray();

    public OverlayBenchState()
    {
        foreach (string line in Setup)
        {
            string res = _ov.Run(line);
            if (!res.StartsWith("ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"{line}: {res}");
            }
        }
        _fd = _ov.Tf.Vt.FdOf("f");
    }

    public void Dispose() => _ov.Dispose();

    /// <summary>Reads 4 KiB at offset 0 of the lower file.</summary>
    public void Read4K(Usermem.IOSequence dst)
    {
        Errno err = _fd.PRead(_ov.Tf.Vt.Ctx, dst, 0, default, out long n);
        if (err != Errno.NOERRNO || n != 4096)
        {
            Throw(err);
        }
    }

    /// <summary>Gets the dentry of the lower file through the merged directories.</summary>
    public void Lookup()
    {
        VtState vt = _ov.Tf.Vt;
        PathOperation pop = vt.Pop(_lookupPath, true, default);
        Errno err = vt.VfsObj.GetDentryAt(vt.Ctx, vt.Creds, ref pop, default, out VirtualDentry vd);
        if (err != Errno.NOERRNO)
        {
            Throw(err);
        }
        vd.DecRef(vt.Ctx);
    }

    private static void Throw(Errno err) => throw new InvalidOperationException(err.Message());
}

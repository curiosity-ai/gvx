// Twin of oracle/goferclient_golden_test.go: GoferClientState adds gofer
// client commands to TmpfsState. "gmount" mounts the C# gofer client over a
// lisafs connection to the C# memfs server fixture (LisafsMemFS.cs). Keep
// both files in step.

using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Lisafs;
using Gvx.Sentry.Fsimpl.Gofer;
using Gvx.Sentry.Socket.Unix.Transport;
using Gvx.Sentry.Vfs;
using Inode = Gvx.Sentry.Fsimpl.Gofer.Inode;
using Statx = Gvx.Abi.Statx;
using GDentry = Gvx.Sentry.Fsimpl.Gofer.Dentry;
using GFilesystem = Gvx.Sentry.Fsimpl.Gofer.Filesystem;
using GoferFsType = Gvx.Sentry.Fsimpl.Gofer.FilesystemType;
using GoferPkg = Gvx.Sentry.Fsimpl.Gofer.Gofer;
using SysErr = Gvx.Syserr.Error;
using UnetSocket = Gvx.Unet.Socket;

namespace Gvx.Tests;

/// <summary>The interpreter of oracle/goferclient_golden_test.go (Go gcState).</summary>
internal sealed partial class GoferClientState : IDisposable
{
    public readonly TmpfsState Tf = new();
    private Dictionary<string, MemFS> _srvs = [];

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

    [GeneratedRegex(@"([rw]fdno)=\d+")]
    private static partial Regex FdRe();

    private static string Value(string s)
    {
        if (s == "-")
        {
            return "";
        }
        if (s.StartsWith("hex:", StringComparison.Ordinal))
        {
            return Encoding.Latin1.GetString(Convert.FromHexString(s[4..]));
        }
        return s;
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

    private static string Oct(uint v) => Convert.ToString(v, 8);

    // Go gcDentry.
    private static string DentryString(GDentry d)
    {
        Inode i = d.Inode;
        string flags = "";
        if (d.Cached)
        {
            flags += "c";
        }
        if (d.IsDeleted())
        {
            flags += "d";
        }
        if (i.IsSynthetic())
        {
            flags += "s";
        }
        else if (i is LisafsInode li)
        {
            if (li.ReadFDLisa.Ok())
            {
                flags += "r";
            }
            if (li.WriteFDLisa.Ok())
            {
                flags += "w";
            }
        }
        if (i.HaveTarget)
        {
            flags += "t";
        }
        if (i.Endpoint is not null)
        {
            flags += "e";
        }
        if (flags.Length == 0)
        {
            flags = "-";
        }
        return Inv($"{Volatile.Read(ref d.Refs)}:{i.Ino}:{Oct(i.Mode)}:{i.Size}:{i.Nlink}:{flags}");
    }

    // Go gcTree.
    private static void Tree(GDentry d, string path, List<string> output)
    {
        output.Add(path + "=" + DentryString(d));
        if (d.Children is null)
        {
            return;
        }
        var names = d.Children.Keys.Select(k => Encoding.UTF8.GetString(k.Span)).ToList();
        names.Sort(StringComparer.Ordinal);
        foreach (string n in names)
        {
            GDentry? c = d.Children[ByteString.FromString(n)];
            string p = path == "/" ? "/" + n : path + "/" + n;
            if (c is null)
            {
                output.Add(p + "=neg");
                continue;
            }
            Tree(c, p, output);
        }
    }

    // Go gcCache.
    private static string Cache(GFilesystem fs)
    {
        DentryCache cache = fs.DentryCache;
        var names = new List<string>();
        foreach (GDentry d in cache.Dentries)
        {
            names.Add(Encoding.UTF8.GetString(d.Name.Span));
        }
        return Inv($"len={cache.DentriesLen} lru=[{string.Join(',', names)}] inodes={fs.InodeByKey.Count}");
    }

    private static (MemInode? I, MemInode? Parent, ByteString Name) MemPath(MemFS fs, string path)
    {
        MemInode parent = fs.Root;
        string[] parts = path.Split('/');
        foreach (string p in parts[..^1])
        {
            if (parent.Children is null || !parent.Children.TryGetValue(ByteString.FromString(p), out MemInode? next))
            {
                return (null, null, default);
            }
            parent = next;
        }
        var name = ByteString.FromString(parts[^1]);
        MemInode? i = null;
        parent.Children?.TryGetValue(name, out i);
        return (i, parent, name);
    }

    private string Srv(string[] f)
    {
        if (!_srvs.TryGetValue(f[1], out MemFS? fs))
        {
            return "nosrv";
        }
        lock (fs.Mu)
        {
            switch (f[2])
            {
                case "add":
                    fs.Add(f[3], (int)Convert.ToUInt32(f[4], 8), Value(f[5]));
                    return "ok";
                case "rm":
                    {
                        (MemInode? i, MemInode? parent, ByteString name) = MemPath(fs, f[3]);
                        if (i is null)
                        {
                            return "noent";
                        }
                        parent!.Children!.Remove(name);
                        if (i.IsDir)
                        {
                            parent.Nlink--;
                        }
                        i.Nlink--;
                        long t = fs.Tick();
                        parent.Mtime = t;
                        parent.Ctime = t;
                        return "ok";
                    }
                case "write":
                    {
                        (MemInode? i, _, _) = MemPath(fs, f[3]);
                        if (i is null)
                        {
                            return "noent";
                        }
                        i.Data = Encoding.UTF8.GetBytes(Value(f[4]));
                        i.Mtime = fs.Tick();
                        return "ok";
                    }
                case "cat":
                    {
                        (MemInode? i, _, _) = MemPath(fs, f[3]);
                        if (i is null)
                        {
                            return "noent";
                        }
                        return Inv($"ok len={i.Data.Length} data={Runs(i.Data)} mode={Oct(i.Mode)} uid={i.Uid} gid={i.Gid} nlink={i.Nlink} m={i.Mtime} c={i.Ctime} a={i.Atime}");
                    }
                case "ls":
                    {
                        MemInode? i = f[3] == "." ? fs.Root : MemPath(fs, f[3]).I;
                        if (i is null)
                        {
                            return "noent";
                        }
                        var names = (i.Children ?? []).Keys.Select(k => Encoding.UTF8.GetString(k.Span)).ToList();
                        names.Sort(StringComparer.Ordinal);
                        return "ok " + string.Join(',', names);
                    }
            }
        }
        return "badsrv";
    }

    private Errno GetVD(string p, out VirtualDentry vd)
    {
        VtState st = Tf.Vt;
        PathOperation pop = st.Pop(VtState.Bytes(p), true, default);
        return st.VfsObj.GetDentryAt(st.Ctx, st.Creds, ref pop, default, out vd);
    }

    private static GFilesystem? Gfs(VirtualDentry vd) => vd.Mount.Filesystem().Impl() as GFilesystem;

    internal string Run1(string line)
    {
        string[] f = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (f[0] == "newgc")
        {
            Tf.Reset(ulong.Parse(f[1], CultureInfo.InvariantCulture));
            Tf.Vt.VfsObj.MustRegisterFilesystemType(GoferPkg.Name, new GoferFsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
            _srvs = [];
            return "ok";
        }
        if (f[0] == "srv")
        {
            return Srv(f);
        }
        VtState st = Tf.Vt;
        IContext ctx = st.Ctx;
        Errno err;
        FileDescription? fd;
        switch (f[0])
        {
            case "gmount":
                {
                    if (!_srvs.TryGetValue(f[2], out MemFS? fs))
                    {
                        fs = MemFS.NewServerFS();
                        _srvs[f[2]] = fs;
                    }
                    var server = new Server();
                    if (UnetSocket.SocketPair(false, out UnetSocket? clientSock, out UnetSocket? serverSock) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("socketpair failed");
                    }
                    if (server.CreateConnection(serverSock!, "/", default, new MemConnImpl(fs, 1 << 20, MemConnImpl.AllMIDs()), out Connection? conn) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("CreateConnection failed");
                    }
                    server.StartConnection(conn!);
                    if (clientSock!.Release(out int sfd) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("Release failed");
                    }
                    string data = Inv($"trans=fd,rfdno={sfd},wfdno={sfd}");
                    if (f[3] != "-")
                    {
                        data += "," + VtState.PathArg(f[3]);
                    }
                    var opts = new MountOptions();
                    opts.GetFilesystemOptions.Data = data;
                    if (f.AsSpan(4).Contains("ro"))
                    {
                        opts.ReadOnly = true;
                    }
                    // A failed mount may or may not own the FD by now, so it is left open.
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                    return Err(st.VfsObj.MountAt(ctx, st.Creds, "none", ref pop, GoferPkg.Name, opts, out _));
                }
            case "gmopts":
                {
                    err = GetVD(f[1], out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    try
                    {
                        return "ok " + FdRe().Replace(vd.Mount.Filesystem().Impl().MountOptions(), "$1=FD");
                    }
                    finally
                    {
                        vd.DecRef(ctx);
                    }
                }
            case "gtree":
                {
                    err = GetVD(f[1], out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    GFilesystem? gfs = Gfs(vd);
                    vd.DecRef(ctx);
                    if (gfs is null)
                    {
                        return "notgofer";
                    }
                    var output = new List<string>();
                    Tree(gfs.Root, "/", output);
                    return "ok " + string.Join(' ', output);
                }
            case "gcache":
                {
                    err = GetVD(f[1], out VirtualDentry vd);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    GFilesystem? gfs = Gfs(vd);
                    vd.DecRef(ctx);
                    if (gfs is null)
                    {
                        return "notgofer";
                    }
                    return "ok " + Cache(gfs);
                }
            case "gsync":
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
            case "fclose":
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                err = fd.OnClose(ctx);
                fd.DecRef(ctx);
                st._fds.Remove(f[1]);
                return Err(err);
            case "fstatx":
                {
                    if (!st._fds.TryGetValue(f[1], out fd))
                    {
                        return "nofd";
                    }
                    err = fd.Stat(ctx, new StatOptions { Mask = (uint)VtState.Hex(f[2]) }, out Statx stat);
                    return err != Errno.NOERRNO ? Err(err) : "ok " + TmpfsState.StatString(stat);
                }
            case "gbep":
                {
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                    err = st.VfsObj.BoundEndpointAt(ctx, st.Creds, ref pop, new BoundEndpointOptions { Addr = ByteString.FromString(f[1]) }, out IBoundEndpoint? ep);
                    if (err != Errno.NOERRNO)
                    {
                        return Err(err);
                    }
                    string kind = ep!.GetType().Name == "Ep" ? "tmpfs" : "other";
                    SysErr? serr = ep.UnidirectionalConnect(ctx, out _);
                    string cerr = serr is null ? "ok" : Err(serr.ToLinux());
                    if (kind == "other")
                    {
                        ep.Release(ctx);
                    }
                    return $"ok {kind} connect={cerr}";
                }
            case "fready":
                if (!st._fds.TryGetValue(f[1], out fd))
                {
                    return "nofd";
                }
                return Inv($"ok {(ulong)fd.Readiness((Waiter.EventMask)0xffff):x} epollable={B(fd.Epollable())}");
        }
        return Tf.Run1(line);
    }
}

/// <summary>
/// The state of the gofer client benchmarks (Go goferClientBenchState in
/// oracle/bench_goferclient_test.go): an 8 KiB file whose pages are in the
/// client's page cache.
/// </summary>
internal sealed class GoferClientBenchState : IDisposable
{
    internal static readonly string[] Setup =
    [
        "newgc 8589934592", "mkdir /m 0755", "gmount /m a -",
        "open w /m/dir/bench creat|rdwr 0644", "pwbytes w 0 8192 a", "close w",
        "open f /m/dir/bench rdwr 0", "rsum f 0 8192",
    ];

    private readonly GoferClientState _gc = new();
    private readonly FileDescription _fd;
    private readonly byte[] _path = "/m/dir/bench"u8.ToArray();

    public GoferClientBenchState()
    {
        foreach (string line in Setup)
        {
            string res = _gc.Run(line);
            if (!res.StartsWith("ok", StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"{line}: {res}");
            }
        }
        _fd = _gc.Tf.Vt.FdOf("f");
    }

    public void Dispose()
    {
        _gc.Run("close f");
        _gc.Run("umount /m");
        _gc.Dispose();
    }

    /// <summary>Reads 4 KiB at offset 0 from the page cache.</summary>
    public void Read4K(Usermem.IOSequence dst)
    {
        Errno err = _fd.PRead(_gc.Tf.Vt.Ctx, dst, 0, default, out long n);
        if (err != Errno.NOERRNO || n != 4096)
        {
            Throw(err);
        }
    }

    /// <summary>Writes 4 KiB at offset 0 into the page cache.</summary>
    public void Write4K(Usermem.IOSequence src)
    {
        Errno err = _fd.PWrite(_gc.Tf.Vt.Ctx, src, 0, default, out long n);
        if (err != Errno.NOERRNO || n != 4096)
        {
            Throw(err);
        }
    }

    /// <summary>Stats the cached file by path.</summary>
    public void Stat()
    {
        VtState vt = _gc.Tf.Vt;
        PathOperation pop = vt.Pop(_path, true, default);
        Errno err = vt.VfsObj.StatAt(vt.Ctx, vt.Creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out _);
        if (err != Errno.NOERRNO)
        {
            Throw(err);
        }
    }

    /// <summary>Opens the cached file read-only and drops the file description.</summary>
    public void OpenClose()
    {
        VtState vt = _gc.Tf.Vt;
        PathOperation pop = vt.Pop(_path, true, default);
        var opts = new OpenOptions { Flags = Linux.O_RDONLY };
        Errno err = vt.VfsObj.OpenAt(vt.Ctx, vt.Creds, ref pop, ref opts, out FileDescription? fd);
        if (err != Errno.NOERRNO)
        {
            Throw(err);
        }
        fd!.DecRef(vt.Ctx);
    }

    private static void Throw(Errno err) => throw new InvalidOperationException(err.Message());
}

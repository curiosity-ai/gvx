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
using AbiLinux = Gvx.Abi.Linux;
using FileMode = Gvx.Abi.FileMode;

namespace Gvx.Tests;

/// <summary>The interpreter of oracle/goferclient_golden_test.go (Go gcState).</summary>
internal sealed partial class GoferClientState : IDisposable
{
    /// <summary>A temporary host tree served by the real gofer server (Go gcHostTree).</summary>
    private sealed class HostTree(string root, int listener)
    {
        public readonly string Root = root;
        public readonly int Listener = listener;
    }

    /// <summary>A host-bound endpoint for bind(2) through the gofer (Go gcHostEP).</summary>
    private sealed class HostEp(string name, bool fail) : IBoundEndpoint, IHostBoundEndpoint, IEndpoint
    {
        public readonly string Name = name;
        public IBoundSocketFD? BsFD;

        public SockType Type() => (SockType)Linux.SOCK_STREAM;

        public bool Passcred() => false;

        public void Release(IContext ctx)
        {
        }

        public SysErr? BidirectionalConnect(IContext ctx, IConnectingEndpoint ep, Action<IReceiver, ISender> returnConnect) => Syserr.ErrConnectionRefused;

        public SysErr? UnidirectionalConnect(IContext ctx, out ISender? sender)
        {
            sender = null;
            return Syserr.ErrConnectionRefused;
        }

        public Errno SetBoundSocketFD(IContext ctx, IBoundSocketFD bsFD)
        {
            if (fail)
            {
                bsFD.Close(ctx);
                return Errno.EADDRINUSE;
            }
            BsFD = bsFD;
            return Errno.NOERRNO;
        }

        public void ResetBoundSocketFD(IContext ctx)
        {
            BsFD?.Close(ctx);
            BsFD = null;
        }

        // The rest of IEndpoint is never called.
        public void Close(IContext ctx) => throw new NotSupportedException();

        public SysErr? RecvMsg(IContext ctx, Span<Memory<byte>> data, RecvArgs args, out RecvOutput output, out Action? notify) => throw new NotSupportedException();

        public SysErr? SendMsg(IContext ctx, ReadOnlySpan<ReadOnlyMemory<byte>> data, ControlMessages c, IBoundEndpoint? to, out long n, out Action? notify) => throw new NotSupportedException();

        public SysErr? Connect(IContext ctx, IBoundEndpoint server) => throw new NotSupportedException();

        public SysErr? Shutdown(Tcpip.ShutdownFlags flags) => throw new NotSupportedException();

        public SysErr? Listen(IContext ctx, long backlog) => throw new NotSupportedException();

        public SysErr? Accept(IContext ctx, System.Runtime.CompilerServices.StrongBox<Address>? peerAddr, out IEndpoint? ep) => throw new NotSupportedException();

        public SysErr? Bind(Address address) => throw new NotSupportedException();

        public Tcpip.Error? GetLocalAddress(out Address addr) => throw new NotSupportedException();

        public Tcpip.Error? GetRemoteAddress(out Address addr) => throw new NotSupportedException();

        public Tcpip.Error? SetSockOpt(Tcpip.ISettableSocketOption opt) => throw new NotSupportedException();

        public Tcpip.Error? SetSockOptInt(Tcpip.SockOptInt opt, long v) => throw new NotSupportedException();

        public Tcpip.Error? GetSockOpt(Tcpip.IGettableSocketOption opt) => throw new NotSupportedException();

        public Tcpip.Error? GetSockOptInt(Tcpip.SockOptInt opt, out long v) => throw new NotSupportedException();

        public uint State() => throw new NotSupportedException();

        public Tcpip.Error? LastError() => throw new NotSupportedException();

        public Tcpip.SocketOptions SocketOptions() => throw new NotSupportedException();

        public bool ConnectedPasscred() => throw new NotSupportedException();

        public ICredentialsControlMessage? PeerCreds() => throw new NotSupportedException();

        public void SetPeerCreds(ICredentialsControlMessage? creds) => throw new NotSupportedException();

        public Waiter.EventMask Readiness(Waiter.EventMask mask) => throw new NotSupportedException();

        public Errno EventRegister(Waiter.Entry e) => throw new NotSupportedException();

        public void EventUnregister(Waiter.Entry e) => throw new NotSupportedException();
    }

    public readonly TmpfsState Tf = new();
    private Dictionary<string, MemFS> _srvs = [];
    private Dictionary<string, HostTree> _hosts = [];
    private Dictionary<string, HostEp> _eps = [];

    // HostMode normalizes host-dependent fields once a host tree is mounted.
    private bool _hostMode;

    private static string Err(Errno e) => VtState.Err(e);

    private static string B(bool b) => b ? "true" : "false";

    private static string Inv(FormattableString s) => s.ToString(CultureInfo.InvariantCulture);

    public void Dispose()
    {
        CleanupHosts();
        Tf.Dispose();
    }

    /// <summary>Runs one command and waits for the releaser.</summary>
    public string Run(string line)
    {
        string res = Run1(line);
        if (_hostMode)
        {
            res = HostNorm(res);
        }
        Tf.Idle();
        return res;
    }

    [GeneratedRegex(@"\b([amcb])=-?\d+")]
    private static partial Regex TimeRe();

    [GeneratedRegex(@"blksize=\d+")]
    private static partial Regex BlkRe();

    [GeneratedRegex(@"mode=(40\d+) nlink=\d+ (uid=\d+ gid=\d+) size=\d+ blocks=\d+")]
    private static partial Regex DirStatRe();

    [GeneratedRegex(@":(40\d+):\d+:\d+:")]
    private static partial Regex DirTreeRe();

    // Go gcHostNorm.
    private static string HostNorm(string res)
    {
        res = TimeRe().Replace(res, "$1=T");
        res = BlkRe().Replace(res, "blksize=B");
        res = DirStatRe().Replace(res, "mode=$1 nlink=N $2 size=S blocks=K");
        return DirTreeRe().Replace(res, ":$1:S:N:");
    }

    // Go gcHostBuild.
    private static HostTree HostBuild()
    {
        string root = Directory.CreateTempSubdirectory("gc").FullName;
        Chmod(root, 0x1ed);
        File.WriteAllBytes(Path.Combine(root, "hfile"), Enumerable.Repeat((byte)'h', 8192).ToArray());
        Chmod(Path.Combine(root, "hfile"), 0x1a4);
        Directory.CreateDirectory(Path.Combine(root, "hdir"));
        Chmod(Path.Combine(root, "hdir"), 0x1ed);
        File.WriteAllText(Path.Combine(root, "hdir", "inner"), "inner");
        Chmod(Path.Combine(root, "hdir", "inner"), 0x180);
        if (Interop.Posix.Mknodat(-100, Encoding.UTF8.GetBytes(Path.Combine(root, "hfifo") + "\0"), AbiLinux.S_IFIFO | 0x1a4, 0) < 0)
        {
            throw new InvalidOperationException("mkfifo failed");
        }
        Chmod(Path.Combine(root, "hfifo"), 0x1a4);
        File.CreateSymbolicLink(Path.Combine(root, "hlnk"), "hfile");
        int lfd = HostListen(Path.Combine(root, "hsock"));
        return new HostTree(root, lfd);
    }

    private static void Chmod(string path, uint mode)
    {
        if (Interop.Posix.ChmodPath(Encoding.UTF8.GetBytes(path + "\0"), mode) < 0)
        {
            throw new InvalidOperationException("chmod failed");
        }
    }

    // Binds and listens on a unix socket at path, keeping its file. The
    // socket is made outside System.Net.Sockets, whose Socket deletes its
    // bound file when disposed or finalized.
    private static int HostListen(string path)
    {
        if (Interop.UnixSocket.Socket(false, out int fd) is var e && e != 0)
        {
            throw new InvalidOperationException($"socket: {e}");
        }
        if ((e = Interop.UnixSocket.Bind(fd, path)) != 0 || (e = Interop.UnixSocket.Listen(fd, 16)) != 0)
        {
            Interop.UnixSocket.Close(fd);
            throw new InvalidOperationException($"bind or listen {path}: {e}");
        }
        return fd;
    }

    private void CleanupHosts()
    {
        foreach (HostTree h in _hosts.Values)
        {
            Interop.Posix.Close(h.Listener);
            Directory.Delete(h.Root, true);
        }
        _hosts = [];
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
        else if (i is DirectfsInode di)
        {
            // Directfs inodes keep their handles in host FDs; L marks a
            // lisafs control FD.
            if (i.ReadFD >= 0)
            {
                flags += "r";
            }
            if (i.WriteFD >= 0)
            {
                flags += "w";
            }
            if (di.ControlFDLisa.Ok())
            {
                flags += "L";
            }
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
            CleanupHosts();
            _eps = [];
            _hostMode = false;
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
            case "hmount":
            case "dmount":
                {
                    bool directfs = f[0] == "dmount";
                    if (!_hosts.TryGetValue(f[2], out HostTree? h))
                    {
                        h = HostBuild();
                        _hosts[f[2]] = h;
                    }
                    if (Runsc.Gofer.Fs.Fs.ProcSelfFD() < 0)
                    {
                        Runsc.Gofer.Fs.Fs.OpenProcSelfFD("/proc/self/fd");
                    }
                    var server = new Server();
                    if (UnetSocket.SocketPair(false, out UnetSocket? clientSock, out UnetSocket? serverSock) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("socketpair failed");
                    }
                    var config = new Runsc.Gofer.Fs.Config
                    {
                        HostUDS = Runsc.HostUDS.All,
                        HostFifo = Runsc.HostFifo.Open,
                        RUID = Interop.Posix.Getuid(),
                        EUID = Interop.Posix.Geteuid(),
                        RGID = Interop.Posix.Getgid(),
                        EGID = Interop.Posix.Getegid(),
                        Groups = [0],
                        DonateMountPointFD = directfs,
                    };
                    if (server.CreateConnection(serverSock!, h.Root, Runsc.Gofer.Fs.Fs.ConnectionOpts(false), Runsc.Gofer.Fs.Fs.NewConnectionImpl(config), out Connection? conn) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("CreateConnection failed");
                    }
                    server.StartConnection(conn!);
                    if (clientSock!.Release(out int sfd) != Errno.NOERRNO)
                    {
                        throw new InvalidOperationException("Release failed");
                    }
                    string data = Inv($"trans=fd,rfdno={sfd},wfdno={sfd},virtual_inode_numbers");
                    if (directfs)
                    {
                        GoferPkg.SetProcSelfFD(Runsc.Gofer.Fs.Fs.ProcSelfFD());
                        data += ",directfs";
                    }
                    if (f[3] != "-")
                    {
                        data += "," + VtState.PathArg(f[3]);
                    }
                    var opts = new MountOptions();
                    opts.GetFilesystemOptions.Data = data;
                    _hostMode = true;
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), true, default);
                    return Err(st.VfsObj.MountAt(ctx, st.Creds, "none", ref pop, GoferPkg.Name, opts, out _));
                }
            case "hcat":
                {
                    byte[] b;
                    try
                    {
                        b = File.ReadAllBytes(Path.Combine(_hosts[f[1]].Root, f[2]));
                    }
                    catch (IOException)
                    {
                        return "error";
                    }
                    return Inv($"ok len={b.Length} data={Runs(b)}");
                }
            case "hwrite":
                {
                    try
                    {
                        using var hf = new FileStream(Path.Combine(_hosts[f[1]].Root, f[2]), System.IO.FileMode.Open, FileAccess.Write);
                        hf.Seek(VtState.Int(f[3]), SeekOrigin.Begin);
                        hf.Write(Encoding.UTF8.GetBytes(f[4]));
                    }
                    catch (IOException)
                    {
                        return "error";
                    }
                    return "ok";
                }
            case "hrm":
                {
                    // hrm <tree> <path>: removes the host file or empty directory.
                    byte[] p = Encoding.UTF8.GetBytes(Path.Combine(_hosts[f[1]].Root, f[2]) + "\0");
                    int r = Interop.Posix.Unlinkat(AbiLinux.AT_FDCWD, p, 0);
                    if (r < 0 && -r == (int)Errno.EISDIR)
                    {
                        r = Interop.Posix.Unlinkat(AbiLinux.AT_FDCWD, p, AbiLinux.AT_REMOVEDIR);
                    }
                    return r < 0 ? "error" : "ok";
                }
            case "hadd":
                {
                    // hadd <tree> <path> <data>: creates the host file (0644).
                    string p = Path.Combine(_hosts[f[1]].Root, f[2]);
                    try
                    {
                        File.WriteAllBytes(p, Encoding.UTF8.GetBytes(f[3]));
                        Chmod(p, 0x1a4 /* 0644 */);
                    }
                    catch (IOException)
                    {
                        return "error";
                    }
                    return "ok";
                }
            case "sdirents":
                {
                    // sdirents <fd>: the dirents of fd sorted by name, as
                    // name:type:ino.
                    if (!st._fds.TryGetValue(f[1], out FileDescription? dfd))
                    {
                        return "nofd";
                    }
                    var ents = new List<string>();
                    err = dfd.IterDirents(ctx, new IterDirentsCallbackFunc(d =>
                    {
                        ents.Add(Inv($"{d.Name}:{d.Type}:{d.Ino}"));
                        return Errno.NOERRNO;
                    }));
                    ents.Sort(string.CompareOrdinal);
                    return $"{Err(err)} {string.Join(',', ents)}";
                }
            case "hfifow":
                {
                    byte[] p = Encoding.UTF8.GetBytes(Path.Combine(_hosts[f[1]].Root, f[2]) + "\0");
                    int wfd = Interop.Posix.Open(p, AbiLinux.O_WRONLY | AbiLinux.O_NONBLOCK | AbiLinux.O_CLOEXEC, 0);
                    if (wfd < 0)
                    {
                        return Inv($"err={-wfd}");
                    }
                    long n = Interop.Posix.Write(wfd, Encoding.UTF8.GetBytes(f[3]));
                    Interop.Posix.Close(wfd);
                    if (n < 0)
                    {
                        return Inv($"err={-n}");
                    }
                    return Inv($"ok n={n}");
                }
            case "hbind":
                {
                    var ep = new HostEp(f[2], f.AsSpan(3).Contains("fail"));
                    _eps[f[2]] = ep;
                    PathOperation pop = st.Pop(VtState.Bytes(f[1]), false, default);
                    err = st.VfsObj.MknodAt(ctx, st.Creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)(AbiLinux.S_IFSOCK | 0x1ff)), Endpoint = ep });
                    return $"{Err(err)} bound={B(ep.BsFD is not null)}";
                }
            case "hep":
                {
                    if (!_eps.TryGetValue(f[1], out HostEp? ep) || ep.BsFD is null)
                    {
                        return "nobsfd";
                    }
                    switch (f[2])
                    {
                        case "listen":
                            return Err(ep.BsFD.Listen(ctx, (int)VtState.Int(f[3])));
                        case "accept":
                            err = ep.BsFD.Accept(ctx, out int afd);
                            if (err == Errno.NOERRNO)
                            {
                                Interop.Posix.Close(afd);
                            }
                            return Err(err);
                        case "notify":
                            return $"ok {B(ep.BsFD.NotificationFD() >= 0)}";
                        case "close":
                            ep.ResetBoundSocketFD(ctx);
                            return "ok";
                    }
                    return "badhep";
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
                    if (ep is HostEp hep)
                    {
                        kind = "host:" + hep.Name;
                    }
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

    /// <summary>
    /// The directfs setup (Go goferDirectfsBenchState): a host tree mounted in
    /// directfs mode with remote revalidation, so every lookup stats the
    /// host file.
    /// </summary>
    internal static readonly string[] DirectfsSetup =
    [
        "newgc 8589934592", "mkdir /h 0755", "dmount /h t cache=remote_revalidating",
        "open f /h/hfile rdwr 0", "rsum f 0 8192",
    ];

    private readonly GoferClientState _gc = new();
    private readonly FileDescription _fd;
    private readonly byte[] _path;
    private readonly string _mount;

    public GoferClientBenchState()
        : this(Setup, "/m/dir/bench", "/m")
    {
    }

    /// <summary>Runs setup, which opens file "f" at path in the mount at mount.</summary>
    public GoferClientBenchState(string[] setup, string path, string mount)
    {
        _path = Encoding.UTF8.GetBytes(path);
        _mount = mount;
        foreach (string line in setup)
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
        _gc.Run("umount " + _mount);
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

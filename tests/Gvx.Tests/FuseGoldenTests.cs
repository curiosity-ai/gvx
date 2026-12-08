// Replays tests/golden/fuse (oracle/kernelgolden/fuse_golden_test.go): FUSE
// and /dev/fuse on the kernel fixture of KernelGoldenTests.cs, in the fake
// time of KernelFakeScheduler. Tasks make file system calls through one
// extra system call that runs the queued operation; the driver answers
// their requests with FuseServer.cs and prints every request, reply, and
// result.

using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using FileMode = Gvx.Abi.FileMode;
using FusePkg = Gvx.Sentry.Fsimpl.Fuse.Fuse;
using FuseType = Gvx.Sentry.Fsimpl.Fuse.FilesystemType;
using KTask = Gvx.Sentry.Kernel.Task;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Tests;

/// <summary>The driver of the fuse golden (Go fuseGolden).</summary>
internal sealed class FuseGoldenDriver
{
    public const ulong SysOp = 1000;

    public readonly KernelTestFixture F;
    public readonly FuseServer Srv = new();
    private readonly Lock _mu = new();
    private readonly Dictionary<int, string[]> _pending = [];
    private readonly Dictionary<object, Addr> _scratch = new(ReferenceEqualityComparer.Instance);

    public FuseGoldenDriver(KernelTestFixture f)
    {
        F = f;
        f.Extra[SysOp] = (KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        {
            ctrl = null;
            string[] fs;
            lock (_mu)
            {
                _pending.Remove(Tid(t), out fs!);
            }
            Errno err = Run(t, fs, out rval);
            return err;
        };
    }

    private int Tid(KTask t) => F.K.TaskSet()!.Root.IDOfTask(t).Value;

    /// <summary>Parses "s:text", "-", "rN" pattern bytes, or hex (Go fuseData).</summary>
    public static byte[] Data(string s)
    {
        if (s == "-")
        {
            return [];
        }
        if (s.StartsWith("s:", StringComparison.Ordinal))
        {
            return Encoding.ASCII.GetBytes(s[2..]);
        }
        if (s.StartsWith('r'))
        {
            var b = new byte[int.Parse(s[1..], CultureInfo.InvariantCulture)];
            for (int i = 0; i < b.Length; i++)
            {
                b[i] = (byte)(i * 7 + 3);
            }
            return b;
        }
        return Convert.FromHexString(s);
    }

    public static ulong Num(string s)
    {
        bool neg = s.StartsWith('-');
        if (neg)
        {
            s = s[1..];
        }
        long v;
        if (s.StartsWith("0x", StringComparison.Ordinal))
        {
            v = long.Parse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
        }
        else if (s.Length > 1 && s[0] == '0')
        {
            v = Convert.ToInt64(s[1..], 8);
        }
        else
        {
            v = long.Parse(s, CultureInfo.InvariantCulture);
        }
        return (ulong)(neg ? -v : v);
    }

    private static string Oct(uint v) => v == 0 ? "0" : "0" + Convert.ToString(v, 8);

    private static string Stat(in Statx st) => string.Create(CultureInfo.InvariantCulture,
        $"mask={KernelTestFixture.X(st.Mask)} mode={Oct(st.Mode)} ino={st.Ino} nlink={st.Nlink} uid={st.UID} gid={st.GID} size={st.Size} blocks={st.Blocks} blksize={st.Blksize} a={st.Atime.Sec}.{st.Atime.Nsec} m={st.Mtime.Sec}.{st.Mtime.Nsec} c={st.Ctime.Sec}.{st.Ctime.Nsec} dev={st.DevMajor}:{st.DevMinor} rdev={st.RdevMajor}:{st.RdevMinor}");

    private static (ulong, Errno) IOResult(long n, Errno err)
    {
        if (n > 0)
        {
            return ((ulong)n, Errno.NOERRNO);
        }
        if (err == GoErr.EOF)
        {
            return (0, Errno.NOERRNO);
        }
        if (err == Errno.EINTR)
        {
            return (0, Errno.ERESTARTSYS);
        }
        return (0, err);
    }

    private delegate Errno PopFn(ref PathOperation pop);

    private static Errno WithPop(KTask t, string path, bool follow, PopFn fn)
    {
        VirtualDentry root = t.FSContext().RootDirectory();
        try
        {
            var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes(path)), FollowFinalSymlink = follow };
            return fn(ref pop);
        }
        finally
        {
            root.DecRef(t);
        }
    }

    private Errno WithFile(KTask t, string fd, Func<FileDescription, Errno> fn)
    {
        FileDescription? f = t.GetFile((int)Num(fd));
        if (f is null)
        {
            return Errno.EBADF;
        }
        try
        {
            return fn(f);
        }
        finally
        {
            f.DecRef(t);
        }
    }

    // Runs one queued operation on task t (Go run).
    private Errno Run(KTask t, string[] fs, out ulong r)
    {
        r = 0;
        VirtualFilesystem vfsObj = t.Kernel().VFS();
        Credentials creds = t.Credentials();
        ulong N(int i) => Num(fs[i]);
        int tid = Tid(t);
        ulong rv = 0;
        Errno err;
        switch (fs[0])
        {
            case "fopen":
                err = WithPop(t, fs[1], true, (ref PathOperation pop) =>
                {
                    var opts = new OpenOptions { Flags = (uint)N(2), Mode = new FileMode((ushort)N(3)) };
                    Errno e = vfsObj.OpenAt(t, creds, ref pop, ref opts, out FileDescription? file);
                    if (e != Errno.NOERRNO)
                    {
                        return e;
                    }
                    try
                    {
                        F.SetName(file!, fs[1]);
                        e = t.NewFDFrom(0, file!, default, out int fd);
                        rv = (ulong)(long)fd;
                        return e;
                    }
                    finally
                    {
                        file!.DecRef(t);
                    }
                });
                break;
            case "fmount":
                {
                    string data = string.Create(CultureInfo.InvariantCulture, $"fd={N(2)},user_id=0,group_id=0,rootmode=40000");
                    if (fs.Length > 3)
                    {
                        data = fs[3].Replace("FD", fs[2], StringComparison.Ordinal);
                    }
                    err = WithPop(t, fs[1], true, (ref PathOperation pop) =>
                        vfsObj.MountAt(t, creds, "fuse", ref pop, FusePkg.Name, new MountOptions { GetFilesystemOptions = new GetFilesystemOptions { Data = data } }, out _));
                    break;
                }
            case "fumount":
                err = WithPop(t, fs[1], true, (ref PathOperation pop) => vfsObj.UmountAt(t, creds, ref pop, default));
                break;
            case "fread":
            case "fpread":
                err = WithFile(t, fs[1], f =>
                {
                    var buf = new byte[N(2)];
                    long cnt;
                    Errno e = fs[0] == "fread"
                        ? f.Read(t, IOSequence.OfBytes(buf), default, out cnt)
                        : f.PRead(t, IOSequence.OfBytes(buf), (long)N(3), default, out cnt);
                    (rv, e) = IOResult(cnt, e);
                    if (e == Errno.NOERRNO)
                    {
                        F.SetResult(tid, DevptsGoldenDriver.Data(buf.AsSpan(0, (int)cnt)));
                    }
                    return e;
                });
                break;
            case "fwrite":
            case "fpwrite":
                err = WithFile(t, fs[1], f =>
                {
                    var src = IOSequence.OfBytes(Data(fs[2]));
                    long cnt;
                    Errno e = fs[0] == "fwrite"
                        ? f.Write(t, src, default, out cnt)
                        : f.PWrite(t, src, (long)N(3), default, out cnt);
                    (rv, e) = IOResult(cnt, e);
                    return e;
                });
                break;
            case "fstat":
            case "flstat":
                err = WithPop(t, fs[1], fs[0] == "fstat", (ref PathOperation pop) =>
                {
                    Errno e = vfsObj.StatAt(t, creds, ref pop, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx st);
                    if (e == Errno.NOERRNO)
                    {
                        F.SetResult(tid, Stat(st));
                    }
                    return e;
                });
                break;
            case "ffstat":
                err = WithFile(t, fs[1], f =>
                {
                    Errno e = f.Stat(t, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx st);
                    if (e == Errno.NOERRNO)
                    {
                        F.SetResult(tid, Stat(st));
                    }
                    return e;
                });
                break;
            case "fmkdir":
                err = WithPop(t, fs[1], false, (ref PathOperation pop) =>
                {
                    var opts = new MkdirOptions { Mode = new FileMode((ushort)N(2)) };
                    return vfsObj.MkdirAt(t, creds, ref pop, ref opts);
                });
                break;
            case "fmknod":
                err = WithPop(t, fs[1], false, (ref PathOperation pop) =>
                    vfsObj.MknodAt(t, creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)N(2)), DevMajor = (uint)N(3), DevMinor = (uint)N(4) }));
                break;
            case "funlink":
                err = WithPop(t, fs[1], false, (ref PathOperation pop) => vfsObj.UnlinkAt(t, creds, ref pop));
                break;
            case "frmdir":
                err = WithPop(t, fs[1], false, (ref PathOperation pop) => vfsObj.RmdirAt(t, creds, ref pop));
                break;
            case "frename":
            case "flink":
                {
                    VirtualDentry root = t.FSContext().RootDirectory();
                    try
                    {
                        var oldpop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes(fs[1])) };
                        var newpop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes(fs[2])) };
                        err = fs[0] == "flink"
                            ? vfsObj.LinkAt(t, creds, ref oldpop, ref newpop)
                            : vfsObj.RenameAt(t, creds, ref oldpop, ref newpop, default);
                    }
                    finally
                    {
                        root.DecRef(t);
                    }
                    break;
                }
            case "fsymlink":
                err = WithPop(t, fs[2], false, (ref PathOperation pop) => vfsObj.SymlinkAt(t, creds, ref pop, ByteString.FromString(fs[1])));
                break;
            case "freadlink":
                err = WithPop(t, fs[1], false, (ref PathOperation pop) =>
                {
                    Errno e = vfsObj.ReadlinkAt(t, creds, ref pop, out ByteString target);
                    if (e == Errno.NOERRNO)
                    {
                        F.SetResult(tid, "target=" + Encoding.Latin1.GetString(target.Span));
                    }
                    return e;
                });
                break;
            case "fdents":
                err = WithFile(t, fs[1], f =>
                {
                    var names = new List<string>();
                    Errno e = f.IterDirents(t, new IterDirentsCallbackFunc(d =>
                    {
                        names.Add(string.Create(CultureInfo.InvariantCulture, $"{Encoding.Latin1.GetString(d.Name.Span)}:{d.Type}:{d.Ino}:{d.NextOff}"));
                        return Errno.NOERRNO;
                    }));
                    if (e == Errno.NOERRNO)
                    {
                        F.SetResult(tid, "[" + string.Join(' ', names) + "]");
                    }
                    return e;
                });
                break;
            case "fchmod":
            case "ftrunc":
            case "futime":
            case "fchown":
                {
                    Statx stat = default;
                    switch (fs[0])
                    {
                        case "fchmod":
                            stat = new Statx { Mask = Linux.STATX_MODE, Mode = (ushort)N(2) };
                            break;
                        case "ftrunc":
                            stat = new Statx { Mask = Linux.STATX_SIZE, Size = N(2) };
                            break;
                        case "fchown":
                            stat = new Statx { Mask = Linux.STATX_UID | Linux.STATX_GID, UID = (uint)N(2), GID = (uint)N(3) };
                            break;
                        case "futime":
                            static StatxTimestamp Ts(ulong v) => (long)v == -1
                                ? new StatxTimestamp { Nsec = Linux.UTIME_NOW }
                                : new StatxTimestamp { Sec = (long)v, Nsec = 5 };
                            stat = new Statx { Mask = Linux.STATX_ATIME | Linux.STATX_MTIME, Atime = Ts(N(2)), Mtime = Ts(N(3)) };
                            break;
                    }
                    err = WithPop(t, fs[1], true, (ref PathOperation pop) => vfsObj.SetStatAt(t, creds, ref pop, new SetStatOptions { Stat = stat }));
                    break;
                }
            case "fftrunc":
                err = WithFile(t, fs[1], f => f.SetStat(t, new SetStatOptions { Stat = new Statx { Mask = Linux.STATX_SIZE, Size = N(2) } }));
                break;
            case "fstatfs":
                err = WithPop(t, fs[1], true, (ref PathOperation pop) =>
                {
                    Errno e = vfsObj.StatFSAt(t, creds, ref pop, out Statfs st);
                    if (e == Errno.NOERRNO)
                    {
                        F.SetResult(tid, string.Create(CultureInfo.InvariantCulture,
                            $"type={KernelTestFixture.X(st.Type)} bsize={st.BlockSize} blocks={st.Blocks} bfree={st.BlocksFree} bavail={st.BlocksAvailable} files={st.Files} ffree={st.FilesFree} namelen={st.NameLength} frsize={st.FragmentSize}"));
                    }
                    return e;
                });
                break;
            case "fsetx":
                err = WithPop(t, fs[1], true, (ref PathOperation pop) =>
                    vfsObj.SetXattrAt(t, creds, ref pop, new SetXattrOptions { Name = fs[2], Value = Data(fs[3]), Flags = (uint)N(4) }));
                break;
            case "fgetx":
                err = WithPop(t, fs[1], true, (ref PathOperation pop) =>
                {
                    Errno e = vfsObj.GetXattrAt(t, creds, ref pop, new GetXattrOptions { Name = fs[2], Size = N(3) }, out ByteString v);
                    if (e == Errno.NOERRNO)
                    {
                        F.SetResult(tid, "value=" + Convert.ToHexStringLower(v.Span));
                    }
                    return e;
                });
                break;
            case "flistx":
                err = WithPop(t, fs[1], true, (ref PathOperation pop) =>
                {
                    Errno e = vfsObj.ListXattrAt(t, creds, ref pop, N(2), out List<string>? names);
                    if (e == Errno.NOERRNO)
                    {
                        var q = (names ?? []).Select(nm => Convert.ToHexStringLower(Encoding.UTF8.GetBytes(nm)));
                        F.SetResult(tid, string.Create(CultureInfo.InvariantCulture, $"n={names?.Count ?? 0} [{string.Join(' ', q)}]"));
                    }
                    return e;
                });
                break;
            case "frmx":
                err = WithPop(t, fs[1], true, (ref PathOperation pop) => vfsObj.RemoveXattrAt(t, creds, ref pop, fs[2]));
                break;
            case "ffsync":
                err = WithFile(t, fs[1], f => f.Sync(t));
                break;
            case "fdsync":
                err = WithFile(t, fs[1], f => f.Impl().Sync(t, new SyncOptions { DataOnly = true }));
                break;
            case "falloc":
                err = WithFile(t, fs[1], f => f.Allocate(t, N(2), N(3), N(4)));
                break;
            case "fseek":
                err = WithFile(t, fs[1], f =>
                {
                    Errno e = f.Seek(t, (long)N(2), (int)N(3), out long off);
                    rv = (ulong)off;
                    return e;
                });
                break;
            case "faccess":
                err = WithPop(t, fs[1], true, (ref PathOperation pop) => vfsObj.AccessAt(t, creds, (AccessTypes)N(2), ref pop));
                break;
            case "fclone":
                err = WithFile(t, fs[1], f =>
                {
                    Errno e = ScratchAddr(t, out Addr addr);
                    if (e != Errno.NOERRNO)
                    {
                        return e;
                    }
                    var b = new byte[4];
                    System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(b, (uint)N(2));
                    e = t.CopyOutBytes(addr, b, out _);
                    if (e != Errno.NOERRNO)
                    {
                        return e;
                    }
                    var args = new SyscallArguments();
                    args[0] = new Gvx.Sentry.Arch.SyscallArgument(N(1));
                    args[1] = new Gvx.Sentry.Arch.SyscallArgument(Linux.FUSE_DEV_IOC_CLONE);
                    args[2] = new Gvx.Sentry.Arch.SyscallArgument(addr.Value);
                    e = f.Ioctl(t, t.MemoryManager()!, 16, in args, out rv);
                    return e;
                });
                break;
            case "fpoll":
                err = WithFile(t, fs[1], f =>
                {
                    rv = (ulong)f.Readiness(EventMask.AllEvents);
                    return Errno.NOERRNO;
                });
                break;
            case "fclose":
                {
                    FileDescription? f = t.FDTable()!.Remove(t, (int)N(1));
                    if (f is null)
                    {
                        err = Errno.EBADF;
                        break;
                    }
                    try
                    {
                        err = f.OnClose(t);
                    }
                    finally
                    {
                        f.DecRef(t);
                    }
                    break;
                }
            default:
                throw new InvalidOperationException($"unknown fuse op {fs[0]}");
        }
        r = rv;
        return err;
    }

    private Errno ScratchAddr(KTask t, out Addr addr)
    {
        var mm = t.MemoryManager()!;
        lock (_mu)
        {
            if (_scratch.TryGetValue(mm, out addr))
            {
                return Errno.NOERRNO;
            }
        }
        Errno err = mm.MMap(t, new MMapOpts { Length = 4096, Private = true, Perms = AccessType.ReadWrite, MaxPerms = AccessType.AnyAccess }, out addr);
        if (err != Errno.NOERRNO)
        {
            return err;
        }
        lock (_mu)
        {
            _scratch[mm] = addr;
        }
        return Errno.NOERRNO;
    }

    private FileDescription DevFile(int fd) =>
        F.Task(1).FDTable()!.Get(fd, out _) ?? throw new InvalidOperationException($"no fd {fd}");

    private static Errno DevRead(IContext ctx, FileDescription file, ulong size, out byte[] req)
    {
        var buf = new byte[size];
        Errno err = file.Read(ctx, IOSequence.OfBytes(buf), default, out long cnt);
        req = err == Errno.NOERRNO ? buf.AsSpan(0, (int)cnt).ToArray() : [];
        return err;
    }

    private static long ErrnoOf(Errno err) => err == Errno.NOERRNO ? 0 : -(long)err;

    // Writes the replies to the device and prints each.
    private void Reply(IContext ctx, FileDescription file, List<byte[]> replies)
    {
        foreach (byte[] r in replies)
        {
            Errno err = file.Write(ctx, IOSequence.OfBytes(r), default, out long cnt);
            F.Out.Add(string.Create(CultureInfo.InvariantCulture,
                $"= drv reply u={BitConverter.ToUInt64(r, 8)} err={BitConverter.ToInt32(r, 4)} len={r.Length} payload={FuseServer.Hex(r.AsSpan(16))} -> {cnt} {ErrnoOf(err)}"));
        }
    }

    private void Quiesce()
    {
        F.Quiesce();
        F.Sched?.Sleep(0, F.Quiesce);
    }

    // Answers requests until none is queued (Go serve).
    private void Serve(int fd)
    {
        var sctx = F.K.SupervisorContext();
        FileDescription file = DevFile(fd);
        try
        {
            while (true)
            {
                Quiesce();
                Errno err = DevRead(sctx, file, Srv.Cfg["rbuf"], out byte[] req);
                if (err != Errno.NOERRNO)
                {
                    F.Out.Add(string.Create(CultureInfo.InvariantCulture, $"= drv read {ErrnoOf(err)}"));
                    return;
                }
                F.Out.Add("= drv req " + FuseServer.Describe(req));
                if (Srv.Hold > 0)
                {
                    Srv.Hold--;
                    Srv.Held.Add(req);
                    F.Out.Add("= drv held");
                    continue;
                }
                Reply(sctx, file, Srv.Handle(req));
            }
        }
        finally
        {
            file.DecRef(sctx);
        }
    }

    /// <summary>Parses and runs one operation line, then prints it and the state (Go op).</summary>
    public void Op(string line)
    {
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        ulong N(int i) => Num(fs[i]);
        if (fs[0] == "fsrv")
        {
            F.Out.Add("> " + line);
            Serve((int)N(1));
            F.Dump();
            return;
        }
        if (!fs[0].StartsWith('f') || fs[0] == "fork")
        {
            F.Op(line);
            return;
        }
        F.Out.Add("> " + line);
        var sctx = F.K.SupervisorContext();
        switch (fs[0])
        {
            case "fcfg":
                F.Out.Add("= drv " + Srv.Config(fs, N));
                break;
            case "frel":
                {
                    FileDescription file = DevFile((int)N(1));
                    List<byte[]> held = Srv.Held;
                    Srv.Held = [];
                    foreach (byte[] req in held)
                    {
                        F.Out.Add("= drv rel " + FuseServer.Describe(req));
                        Reply(sctx, file, Srv.Handle(req));
                    }
                    file.DecRef(sctx);
                    break;
                }
            case "fraw":
                {
                    FileDescription file = DevFile((int)N(1));
                    Errno err = file.Write(sctx, IOSequence.OfBytes(Data(fs[2])), default, out long cnt);
                    F.Out.Add(string.Create(CultureInfo.InvariantCulture, $"= drv {cnt} {ErrnoOf(err)}"));
                    file.DecRef(sctx);
                    break;
                }
            case "fdev":
                {
                    FileDescription file = DevFile((int)N(1));
                    Errno err = DevRead(sctx, file, N(2), out byte[] req);
                    F.Out.Add(err != Errno.NOERRNO
                        ? string.Create(CultureInfo.InvariantCulture, $"= drv read {ErrnoOf(err)}")
                        : "= drv req " + FuseServer.Describe(req));
                    file.DecRef(sctx);
                    break;
                }
            case "fls":
                F.Out.Add("= drv " + Srv.Summary());
                break;
            default:
                lock (_mu)
                {
                    _pending[(int)N(1)] = [fs[0], .. fs[2..]];
                }
                F.Syscall((int)N(1), SysOp);
                break;
        }
        F.Dump();
    }

    /// <summary>Registers fuse and creates the device node and mount points (Go fuseSetup).</summary>
    public static void Setup(IContext ctx, VirtualFilesystem vfsObj, Credentials creds, VirtualDentry root)
    {
        vfsObj.MustRegisterFilesystemType(FusePkg.Name, new FuseType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
        FusePkg.Register(vfsObj);
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/fuse"u8) };
        Errno err = vfsObj.MknodAt(ctx, creds, ref pop, new MknodOptions { Mode = new FileMode((ushort)(Linux.ModeCharacterDevice | 0x1B6)), DevMajor = Linux.MISC_MAJOR, DevMinor = 229 });
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"MknodAt: {err}");
        }
        foreach (string d in new[] { "/mnt", "/m2", "/m3", "/m4", "/m5" })
        {
            var dpop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse(Encoding.ASCII.GetBytes(d)) };
            var opts = new MkdirOptions { Mode = new FileMode(0x1ED) };
            err = vfsObj.MkdirAt(ctx, creds, ref dpop, ref opts);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"MkdirAt: {err}");
            }
        }
    }
}

[Collection(KernelFixtureCollection.Name)]
public sealed class FuseGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void MatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        string[] golden = Golden.Lines("fuse", "fuse.txt");
        var f = new KernelTestFixture { Sched = new KernelFakeScheduler() };
        var d = new FuseGoldenDriver(f);
        f.Init(new KernelTestOptions { Setup = FuseGoldenDriver.Setup });
        try
        {
            f.Dump();
            int i = f.Out.Count;
            Assert.Equal(golden[..i], f.Out);
            while (i < golden.Length)
            {
                string line = golden[i];
                Assert.StartsWith("> ", line);
                int start = f.Out.Count;
                d.Op(line[2..]);
                for (int j = start; j < f.Out.Count; j++, i++)
                {
                    Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                    Assert.True(golden[i] == f.Out[j], $"fuse.txt:{i + 1} after {line}\nwant: {golden[i]}\ngot:  {f.Out[j]}");
                }
            }
        }
        finally
        {
            if (f.K.TaskSet()!.Root.TaskWithID(1) is not null)
            {
                f.K.Kill(Linux.WaitStatusExit(0));
                f.K.WaitExited();
            }
        }
    }
}

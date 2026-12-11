// Host file operations of the kernelsave scenarios: the "host <op>" lines
// of oracle/kernelgolden/kernel_savehost_test.go. Imported host fds sit at
// fixed numbers, because the checkpoint holds the number.

using System.Buffers.Binary;
using System.Globalization;
using System.Runtime.CompilerServices;
using Gvx.Errors;
using Gvx.Interop;
using Gvx.Sentry.Fdimport;
using Gvx.Sentry.Fsimpl.Host;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Vfs;
using AuthPkg = Gvx.Sentry.Kernel.Auth.Auth;
using DevptsPkg = Gvx.Sentry.Fsimpl.Devpts.Devpts;
using FD = Gvx.Fd.FD;
using FdimportPkg = Gvx.Sentry.Fdimport.Fdimport;
using FdnotifierPkg = Gvx.Fdnotifier.Fdnotifier;
using HostPkg = Gvx.Sentry.Fsimpl.Host.Host;
using ResourceID = Gvx.Sentry.Checkpoint.ResourceID;

namespace Gvx.Tests;

/// <summary>Runs the "host" lines of the kernelsave scenarios (Go kernelHostOp).</summary>
internal static class KernelSaveHost
{
    // The content of the pipes a restore gives (Go kernelHostRestoreData).
    private static readonly byte[] s_restoreData = "rs"u8.ToArray();

    private static int HostFD(int app) => 4000 + app;

    private static int RestoreFD(int app) => 4100 + app;

    // Moves fd to the fixed number to. A kernel of an earlier test may hold
    // to; that kernel is not used again.
    private static int Pin(int fd, int to)
    {
        if (FdnotifierPkg.HasFD(to))
        {
            FdnotifierPkg.RemoveFD(to);
        }
        if (Posix.Dup2(fd, to) < 0)
        {
            throw new InvalidOperationException("dup2 failed");
        }
        Posix.Close(fd);
        return to;
    }

    // Creates a host file of kind holding data at host fd to (Go kernelHostFile).
    private static int File(string kind, ReadOnlySpan<byte> data, int to)
    {
        switch (kind)
        {
            case "pipe":
            {
                if (Posix.Pipe2(0x80000 /* O_CLOEXEC */, out int r, out int w) < 0)
                {
                    throw new InvalidOperationException("pipe2 failed");
                }
                if (data.Length > 0)
                {
                    Posix.Write(w, data);
                }
                // The write end stays open, so reads past the data block.
                return Pin(r, to);
            }
            case "file":
            {
                int mfd = Posix.MemfdCreate("kernel-golden-host"u8, 1 /* MFD_CLOEXEC */);
                if (mfd < 0)
                {
                    throw new InvalidOperationException("memfd_create failed");
                }
                Posix.Write(mfd, data);
                Posix.Lseek(mfd, 0, 0);
                return Pin(mfd, to);
            }
            default:
                throw new InvalidOperationException($"unknown host file kind {kind}");
        }
    }

    /// <summary>Runs one host operation and prints it and its result.</summary>
    public static void Op(KernelTestFixture f, string line)
    {
        f.Out.Add("> host " + line);
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var sctx = f.K.SupervisorContext();
        switch (fs[0])
        {
            case "setup":
            {
                VirtualFilesystem vfsObj = f.K.VFS();
                if (HostPkg.NewFilesystem(vfsObj, out var hostFS) != Errno.NOERRNO)
                {
                    throw new InvalidOperationException("host.NewFilesystem failed");
                }
                f.K.SetHostMount(vfsObj.NewDisconnectedMount(hostFS!, null, new MountOptions()));
                hostFS!.DecRef(sctx);
                f.Out.Add("= ok");
                break;
            }
            case "pipe":
            case "file":
            {
                int app = int.Parse(fs[1], CultureInfo.InvariantCulture);
                int hfd = File(fs[0], Convert.FromHexString(fs[2]), HostFD(app));
                var fds = new Dictionary<int, FD> { [app] = FD.New(hfd) };
                Errno err = FdimportPkg.Import(sctx, f.Task(1).FDTable()!, fds,
                    new ImportOptions { Restorable = true, UID = new KUID(AuthPkg.NoID), GID = new KGID(AuthPkg.NoID) }, out _);
                f.Out.Add(err == Errno.NOERRNO ? "= ok" : $"= {err}");
                break;
            }
            case "console":
            {
                int replica = Pty(HostFD(0), TTYMasterFD);
                // runsc passes the console as three host fds; Import keeps
                // the first one.
                var fds = new Dictionary<int, FD> { [0] = FD.New(replica) };
                for (int app = 1; app < 3; app++)
                {
                    int d = Posix.Fcntl(replica, 1030 /* F_DUPFD_CLOEXEC */, 0);
                    if (d < 0)
                    {
                        throw new InvalidOperationException("dup failed");
                    }
                    fds[app] = FD.New(d);
                }
                Errno err = FdimportPkg.Import(sctx, f.Task(1).FDTable()!, fds,
                    new ImportOptions { Console = true, Restorable = true, UID = new KUID(AuthPkg.NoID), GID = new KGID(AuthPkg.NoID) }, out var tty);
                for (int app = 1; app < 3; app++)
                {
                    fds[app].Close();
                }
                if (err != Errno.NOERRNO)
                {
                    f.Out.Add($"= {err}");
                    break;
                }
                s_tty.AddOrUpdate(f, tty!);
                f.Out.Add("= ok");
                break;
            }
            case "expose":
            {
                string output = "";
                f.Run(1, t =>
                {
                    VirtualFilesystem vfsObj = f.K.VFS();
                    vfsObj.MustRegisterFilesystemType(DevptsPkg.Name, new Gvx.Sentry.Fsimpl.Devpts.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
                    MountNamespace mntns = t.MountNamespace()!;
                    VirtualDentry root = mntns.Root(t);
                    try
                    {
                        Credentials creds = t.Credentials();
                        foreach (string p in (string[])["/dev", "/dev/pts"])
                        {
                            var pop = new PathOperation { Root = root, Start = root, Path = P(p) };
                            var mopts = new MkdirOptions { Mode = new Abi.FileMode(0x1ED /* 0755 */) };
                            if (vfsObj.MkdirAt(t, creds, ref pop, ref mopts) != Errno.NOERRNO)
                            {
                                throw new InvalidOperationException($"MkdirAt({p})");
                            }
                        }
                        var mpop = new PathOperation { Root = root, Start = root, Path = P("/dev/pts") };
                        if (vfsObj.MountAt(t, creds, "devpts", ref mpop, DevptsPkg.Name, new MountOptions(), out _) != Errno.NOERRNO)
                        {
                            throw new InvalidOperationException("MountAt");
                        }
                        s_tty.TryGetValue(f, out TTYFileDescription? tty);
                        try
                        {
                            tty = FdimportPkg.ExposeConsole(t, mntns, t.FDTable()!, tty!);
                        }
                        catch (VfsException e)
                        {
                            output = e.Message;
                            return;
                        }
                        s_tty.AddOrUpdate(f, tty);
                        output = $"0x{tty.TTY().DeviceID():x}";
                    }
                    finally
                    {
                        root.DecRef(t);
                    }
                });
                f.Out.Add("= " + output);
                break;
            }
            case "ctty":
            {
                int tid = int.Parse(fs[1], CultureInfo.InvariantCulture);
                string output = "";
                s_tty.TryGetValue(f, out TTYFileDescription? tty);
                f.Run(tid, t => output = ErrnoText(t.ThreadGroup().SetControllingTTY(t, tty!.TTY(), false, true)));
                f.Out.Add("= " + output);
                break;
            }
            case "tcsets":
            {
                int app = int.Parse(fs[1], CultureInfo.InvariantCulture);
                byte[] data = Convert.FromHexString(fs[2]);
                if (data.Length != 36)
                {
                    throw new InvalidOperationException($"bad line {line}");
                }
                if (!s_scratch.TryGetValue(f, out var scratch))
                {
                    scratch = new StrongBox<Gvx.Addr>(f.MMap(1));
                    s_scratch.Add(f, scratch);
                }
                string output = "";
                f.Run(1, t =>
                {
                    FileDescription file = t.GetFile(app) ?? throw new InvalidOperationException($"no fd {app}");
                    try
                    {
                        t.CopyOutBytes(scratch.Value, data, out _);
                        var args = default(Gvx.Sentry.Arch.SyscallArguments);
                        args[1] = new Gvx.Sentry.Arch.SyscallArgument(Abi.Linux.TCSETS);
                        args[2] = new Gvx.Sentry.Arch.SyscallArgument(scratch.Value.Value);
                        output = ErrnoText(file.Ioctl(t, t.MemoryManager()!, 16, args, out _));
                    }
                    finally
                    {
                        file.DecRef(t);
                    }
                });
                f.Out.Add("= " + output);
                break;
            }
            case "ttyin":
            {
                byte[] data = Convert.FromHexString(fs[1]);
                if (Posix.Write(s_master, data) != data.Length)
                {
                    throw new InvalidOperationException("write failed");
                }
                PollIn(s_replica);
                f.Out.Add("= ok");
                break;
            }
            case "ttyout":
            {
                int n = int.Parse(fs[1], CultureInfo.InvariantCulture);
                byte[] b = new byte[n];
                int got = 0;
                while (got < n)
                {
                    PollIn(s_master);
                    long r = Posix.Read(s_master, b.AsSpan(got));
                    if (r == -4 /* EINTR */ || r == -11 /* EAGAIN */)
                    {
                        continue;
                    }
                    if (r < 0)
                    {
                        throw new InvalidOperationException($"read: {r}");
                    }
                    got += (int)r;
                }
                f.Out.Add("= " + Convert.ToHexStringLower(b));
                break;
            }
            case "mmap":
            {
                // A pma of a host file accounts its pages in the global memory
                // accounting, which runsc sets up at boot.
                Gvx.Sentry.Usage.Usage.MemoryAccounting ??= Gvx.Sentry.Usage.MemoryLocked.NewMemoryLocked();
                int app = int.Parse(fs[1], CultureInfo.InvariantCulture);
                ulong pages = ulong.Parse(fs[2], CultureInfo.InvariantCulture);
                string output = "";
                f.Run(1, t =>
                {
                    FileDescription file = t.GetFile(app) ?? throw new InvalidOperationException($"no fd {app}");
                    try
                    {
                        var opts = new Gvx.Sentry.Memmap.MMapOpts
                        {
                            Length = pages * HostArch.PageSize,
                            Private = fs[3] == "private",
                            Perms = AccessType.ReadWrite,
                            MaxPerms = AccessType.AnyAccess,
                        };
                        Errno err = file.ConfigureMMap(t, opts);
                        if (err == Errno.NOERRNO)
                        {
                            err = t.MemoryManager()!.MMap(t, opts, out Gvx.Addr addr);
                            output = string.Create(CultureInfo.InvariantCulture, $"0x{addr.Value:x}");
                        }
                        if (err != Errno.NOERRNO)
                        {
                            output = ErrnoText(err);
                        }
                    }
                    finally
                    {
                        file.DecRef(t);
                    }
                });
                f.Out.Add("= " + output);
                break;
            }
            case "mread":
            case "mwrite":
            {
                var addr = new Gvx.Addr(Convert.ToUInt64(fs[1], 16));
                string output = "";
                f.Run(1, t =>
                {
                    if (fs[0] == "mread")
                    {
                        byte[] b = new byte[int.Parse(fs[2], CultureInfo.InvariantCulture)];
                        Errno err = t.CopyInBytes(addr, b, out _);
                        output = err == Errno.NOERRNO ? Convert.ToHexStringLower(b) : ErrnoText(err);
                        return;
                    }
                    Errno werr = t.CopyOutBytes(addr, Convert.FromHexString(fs[2]), out int n);
                    output = werr == Errno.NOERRNO ? n.ToString(CultureInfo.InvariantCulture) : ErrnoText(werr);
                });
                f.Out.Add("= " + output);
                break;
            }
            default:
                throw new InvalidOperationException($"unknown host op {line}");
        }
    }

    // The console TTY file and the ioctl scratch region of each fixture (Go
    // kernelHostTTY and kernelHostScratch).
    private static readonly ConditionalWeakTable<KernelTestFixture, TTYFileDescription> s_tty = new();
    private static readonly ConditionalWeakTable<KernelTestFixture, StrongBox<Gvx.Addr>> s_scratch = new();

    // The host fd of the console's pty master; a restore's pty master sits
    // 100 above it (Go kernelHostTTYMasterFD).
    private const int TTYMasterFD = 4090;

    // The host fds of the newest console pty.
    private static int s_master;
    private static int s_replica;

    private static string ErrnoText(Errno err) => err == Errno.NOERRNO
        ? "0"
        : (-(long)Gvx.Sentry.Kernel.Task.ExtractErrno(err)).ToString(CultureInfo.InvariantCulture);

    private static Fspath.Path P(string s) => Fspath.Path.Parse(System.Text.Encoding.UTF8.GetBytes(s));

    // Waits until fd is readable, retrying EINTR (Go kernelHostPoll).
    private static void PollIn(int fd)
    {
        Span<PollEvent> pfd = [new PollEvent { FD = fd, Events = 1 /* POLLIN */ }];
        while (true)
        {
            int n = Posix.Poll(pfd, 20000);
            if (n == -4 /* EINTR */)
            {
                continue;
            }
            if (n <= 0)
            {
                throw new InvalidOperationException($"poll({fd}): {n}");
            }
            return;
        }
    }

    /// <summary>
    /// Opens a host pty in raw mode, with its replica at host fd replicaTo
    /// and its master at masterTo, makes it the newest console pty, and
    /// returns the replica (Go kernelHostPty).
    /// </summary>
    private static int Pty(int replicaTo, int masterTo)
    {
        int master = Posix.Open("/dev/ptmx"u8, 0x2 | 0x100 | 0x80000 /* O_RDWR | O_NOCTTY | O_CLOEXEC */, 0);
        if (master < 0)
        {
            throw new InvalidOperationException($"open ptmx: {master}");
        }
        Span<byte> zero = stackalloc byte[4];
        if (Posix.Ioctl(master, 0x40045431 /* TIOCSPTLCK */, zero) < 0)
        {
            throw new InvalidOperationException("TIOCSPTLCK failed");
        }
        long replica = Posix.Syscall6(16 /* ioctl */, (ulong)master, 0x5441 /* TIOCGPTPEER */, 0x2 | 0x100 | 0x80000, 0, 0, 0);
        if (replica < 0)
        {
            throw new InvalidOperationException($"TIOCGPTPEER: {replica}");
        }
        Span<byte> tio = stackalloc byte[36];
        if (Posix.Ioctl((int)replica, 0x5401 /* TCGETS */, tio) < 0)
        {
            throw new InvalidOperationException("TCGETS failed");
        }
        // cfmakeraw(3) over struct termios: c_iflag, c_oflag, c_cflag,
        // c_lflag, c_line, c_cc.
        uint iflag = BinaryPrimitives.ReadUInt32LittleEndian(tio);
        uint oflag = BinaryPrimitives.ReadUInt32LittleEndian(tio[4..]);
        uint cflag = BinaryPrimitives.ReadUInt32LittleEndian(tio[8..]);
        uint lflag = BinaryPrimitives.ReadUInt32LittleEndian(tio[12..]);
        iflag &= ~(uint)(Abi.Linux.IGNBRK | Abi.Linux.BRKINT | Abi.Linux.PARMRK | Abi.Linux.ISTRIP | Abi.Linux.INLCR | Abi.Linux.IGNCR | Abi.Linux.ICRNL | Abi.Linux.IXON);
        oflag &= ~(uint)Abi.Linux.OPOST;
        lflag &= ~(uint)(Abi.Linux.ECHO | Abi.Linux.ECHONL | Abi.Linux.ICANON | Abi.Linux.ISIG | Abi.Linux.IEXTEN);
        cflag &= ~(uint)(Abi.Linux.CSIZE | Abi.Linux.PARENB);
        cflag |= (uint)Abi.Linux.CS8;
        BinaryPrimitives.WriteUInt32LittleEndian(tio, iflag);
        BinaryPrimitives.WriteUInt32LittleEndian(tio[4..], oflag);
        BinaryPrimitives.WriteUInt32LittleEndian(tio[8..], cflag);
        BinaryPrimitives.WriteUInt32LittleEndian(tio[12..], lflag);
        tio[17 + Abi.Linux.VMIN] = 1;
        tio[17 + Abi.Linux.VTIME] = 0;
        if (Posix.Ioctl((int)replica, 0x5402 /* TCSETS */, tio) < 0)
        {
            throw new InvalidOperationException("TCSETS failed");
        }
        s_master = Pin(master, masterTo);
        s_replica = Pin((int)replica, replicaTo);
        return s_replica;
    }

    /// <summary>
    /// The context of a restore of the scenario: ctx with a new host file for
    /// each host file the script imported (Go kernelRestoreContext).
    /// </summary>
    public static IContext RestoreContext(string[] script, IContext ctx)
    {
        Dictionary<ResourceID, int>? fdmap = null;
        foreach (string line in script)
        {
            string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (line == "host console")
            {
                fdmap ??= [];
                fdmap[HostPkg.MakeResourceID("", 0)] = Pty(RestoreFD(0), TTYMasterFD + 100);
                continue;
            }
            if (fs.Length < 4 || fs[0] != "host" || (fs[1] != "pipe" && fs[1] != "file"))
            {
                continue;
            }
            int app = int.Parse(fs[2], CultureInfo.InvariantCulture);
            byte[] data = fs[1] == "pipe" ? s_restoreData : Convert.FromHexString(fs[3]);
            fdmap ??= [];
            fdmap[HostPkg.MakeResourceID("", app)] = File(fs[1], data, RestoreFD(app));
        }
        return fdmap is null ? ctx : Context.WithValue(ctx, Vfs.CtxRestoreFilesystemFDMap, (IReadOnlyDictionary<ResourceID, int>)fdmap);
    }
}

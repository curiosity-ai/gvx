// Replays tests/golden/devpts (oracle/kernelgolden/devpts_golden_test.go):
// pseudoterminals, the memory devices, /dev/tty, and imported host fds on
// the kernel fixture of KernelGoldenTests.cs. The extra system call
// handlers mirror the Go ones.

using System.Buffers.Binary;
using System.Globalization;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Gvx.Waiter;
using DevptsType = Gvx.Sentry.Fsimpl.Devpts.FilesystemType;
using DevptsPkg = Gvx.Sentry.Fsimpl.Devpts.Devpts;
using KTask = Gvx.Sentry.Kernel.Task;
using SyscallArguments = Gvx.Sentry.Arch.SyscallArguments;

namespace Gvx.Tests;

/// <summary>The extra state of the dev golden (Go devptsState).</summary>
internal sealed partial class DevptsGoldenDriver
{
    public const ulong SysOpen = 1000, SysRead = 1001, SysWrite = 1002, SysIoctl = 1003, SysStat = 1004,
        SysPoll = 1005, SysSeek = 1006, SysFlags = 1007, SysIoctlV = 1008;

    private static readonly (string Name, bool Pts, string Path)[] s_paths =
    [
        ("ptmx", true, "ptmx"),
        ("pts0", true, "0"),
        ("pts1", true, "1"),
        ("null", false, "/null"),
        ("zero", false, "/zero"),
        ("full", false, "/full"),
        ("random", false, "/random"),
        ("urandom", false, "/urandom"),
        ("tty", false, "/tty"),
        ("pts2", true, "2"),
    ];

    public readonly KernelTestFixture F;
    public Mount PtsMnt = null!;
    private readonly Lock _mu = new();
    private readonly Dictionary<int, (byte[]? Data, int OutLen)> _pending = [];
    private readonly Dictionary<object, Addr> _scratch = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<string, int> _opens = [];

    public DevptsGoldenDriver(KernelTestFixture f)
    {
        F = f;
        f.Extra[SysOpen] = Fn(Open);
        f.Extra[SysRead] = Fn(Read);
        f.Extra[SysWrite] = Fn(Write);
        f.Extra[SysIoctl] = Fn((t, a) => Ioctl(t, a, false));
        f.Extra[SysIoctlV] = Fn((t, a) => Ioctl(t, a, true));
        f.Extra[SysStat] = Fn(Stat);
        f.Extra[SysPoll] = Fn(Poll);
        f.Extra[SysSeek] = Fn(Seek);
        f.Extra[SysFlags] = Fn(Flags);
        RegisterSectionSyscalls();
    }

    // Registers the system calls of later sections.
    partial void RegisterSectionSyscalls();

    private static SyscallFn Fn(Func<KTask, SyscallArguments, (ulong, Errno)> f) =>
        (KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        {
            ctrl = null;
            (rval, var err) = f(t, args);
            return err;
        };

    private int Tid(KTask t) => F.K.TaskSet()!.Root.IDOfTask(t).Value;

    private (byte[]? Data, int OutLen) Take(KTask t)
    {
        lock (_mu)
        {
            _pending.Remove(Tid(t), out var p);
            return p;
        }
    }

    public void Queue(int tid, byte[]? data, int outLen)
    {
        lock (_mu)
        {
            _pending[tid] = (data, outLen);
        }
    }

    public void Name(FileDescription file, string b)
    {
        int n;
        lock (_mu)
        {
            n = _opens.GetValueOrDefault(b) + 1;
            _opens[b] = n;
        }
        F.SetName(file, $"{b}#{n}");
    }

    private static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexStringLower(b);

    /// <summary>Formats read data as Go devptsData does.</summary>
    public static string Data(ReadOnlySpan<byte> b)
    {
        if (b.Length <= 64)
        {
            return "data=" + Hex(b);
        }
        uint h = 2166136261;
        foreach (byte c in b)
        {
            h ^= c;
            h *= 16777619;
        }
        return string.Create(CultureInfo.InvariantCulture, $"len={b.Length} fnv={h:x8}");
    }

    private static (ulong, Errno) IOError(long n, Errno err)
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

    private (ulong, Errno) Open(KTask t, SyscallArguments a)
    {
        var p = s_paths[(int)a[0].Value];
        VirtualDentry start;
        if (p.Pts)
        {
            start = new VirtualDentry(PtsMnt, PtsMnt.Root());
            start.IncRef();
        }
        else
        {
            start = t.FSContext().RootDirectory();
        }
        var root = t.FSContext().RootDirectory();
        try
        {
            var pop = new PathOperation { Root = root, Start = start, Path = Fspath.Path.Parse(System.Text.Encoding.ASCII.GetBytes(p.Path)) };
            var opts = new OpenOptions { Flags = a[1].Uint() };
            Errno err = t.Kernel().VFS().OpenAt(t, t.Credentials(), ref pop, ref opts, out FileDescription? file);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            try
            {
                Name(file!, p.Name);
                err = t.NewFDFrom(0, file!, default, out int fd);
                return ((ulong)(long)fd, err);
            }
            finally
            {
                file!.DecRef(t);
            }
        }
        finally
        {
            root.DecRef(t);
            start.DecRef(t);
        }
    }

    private (ulong, Errno) Read(KTask t, SyscallArguments a)
    {
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            var buf = new byte[a[1].Int()];
            var dst = IOSequence.OfBytes(buf);
            Errno err = file.Read(t, dst, default, out long n);
            long total = n;
            if (err == Errno.EAGAIN && (file.StatusFlags() & Linux.O_NONBLOCK) == 0)
            {
                var w = Entry.NewChannelEntry(EventMask.EventIn | EventMask.EventHUp | EventMask.EventErr, out var ch);
                err = file.EventRegister(w);
                if (err == Errno.NOERRNO)
                {
                    while (true)
                    {
                        dst = dst.DropFirst(n);
                        err = file.Read(t, dst, default, out n);
                        total += n;
                        if (err != Errno.EAGAIN)
                        {
                            break;
                        }
                        err = t.Block(ch);
                        if (err != Errno.NOERRNO)
                        {
                            break;
                        }
                    }
                    file.EventUnregister(w);
                }
            }
            var r = IOError(total, err);
            if (r.Item2 == Errno.NOERRNO)
            {
                F.SetResult(Tid(t), Data(buf.AsSpan(0, (int)total)));
            }
            return r;
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private (ulong, Errno) Write(KTask t, SyscallArguments a)
    {
        var (data, _) = Take(t);
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            var src = IOSequence.OfBytes(data ?? []);
            Errno err = file.Write(t, src, default, out long n);
            long total = n;
            if (err == Errno.EAGAIN && (file.StatusFlags() & Linux.O_NONBLOCK) == 0)
            {
                var w = Entry.NewChannelEntry(EventMask.EventOut | EventMask.EventHUp | EventMask.EventErr, out var ch);
                err = file.EventRegister(w);
                if (err == Errno.NOERRNO)
                {
                    while (true)
                    {
                        src = src.DropFirst(n);
                        err = file.Write(t, src, default, out n);
                        total += n;
                        if (err != Errno.EAGAIN)
                        {
                            break;
                        }
                        err = t.Block(ch);
                        if (err != Errno.NOERRNO)
                        {
                            break;
                        }
                    }
                    file.EventUnregister(w);
                }
            }
            return IOError(total, err);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private (ulong, Errno) Ioctl(KTask t, SyscallArguments a, bool byValue)
    {
        var (data, outLen) = Take(t);
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            var mm = t.MemoryManager()!;
            Addr addr;
            bool ok;
            lock (_mu)
            {
                ok = _scratch.TryGetValue(mm, out addr);
            }
            if (!ok)
            {
                Errno merr = mm.MMap(t, new MMapOpts { Length = 4096, Private = true, Perms = AccessType.ReadWrite, MaxPerms = AccessType.AnyAccess }, out addr);
                if (merr != Errno.NOERRNO)
                {
                    return (0, merr);
                }
                lock (_mu)
                {
                    _scratch[mm] = addr;
                }
            }
            Errno err = t.CopyOutBytes(addr, new byte[64], out _);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            err = t.CopyOutBytes(addr, data ?? [], out _);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            var args = a;
            if (!byValue)
            {
                args[2] = new Gvx.Sentry.Arch.SyscallArgument(addr.Value);
            }
            err = file.Ioctl(t, mm, 16, in args, out ulong r);
            if (err == Errno.NOERRNO)
            {
                if (outLen > 0)
                {
                    var o = new byte[outLen];
                    err = t.CopyInBytes(addr, o, out _);
                    if (err != Errno.NOERRNO)
                    {
                        return (0, err);
                    }
                    F.SetResult(Tid(t), "out=" + Hex(o));
                }
                if (a[1].Uint() == Linux.TIOCGPTPEER && t.GetFile((int)r) is { } peer)
                {
                    Name(peer, "peer");
                    peer.DecRef(t);
                }
            }
            return (r, err);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private static string Oct(uint v) => v == 0 ? "0" : "0" + Convert.ToString(v, 8);

    private (ulong, Errno) Stat(KTask t, SyscallArguments a)
    {
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            Errno err = file.Stat(t, new StatOptions { Mask = Linux.STATX_BASIC_STATS }, out Statx st);
            if (err != Errno.NOERRNO)
            {
                return (0, err);
            }
            F.SetResult(Tid(t), string.Create(CultureInfo.InvariantCulture,
                $"mode={Oct(st.Mode)} ino={st.Ino} nlink={st.Nlink} uid={st.UID} gid={st.GID} size={st.Size} rdev={st.RdevMajor}:{st.RdevMinor} blksize={st.Blksize}"));
            return (0, Errno.NOERRNO);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private static (ulong, Errno) Poll(KTask t, SyscallArguments a)
    {
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            return ((ulong)file.Readiness(EventMask.AllEvents), Errno.NOERRNO);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private static (ulong, Errno) Seek(KTask t, SyscallArguments a)
    {
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            Errno err = file.Seek(t, (long)a[1].Value, a[2].Int(), out long off);
            return ((ulong)off, err);
        }
        finally
        {
            file.DecRef(t);
        }
    }

    private static (ulong, Errno) Flags(KTask t, SyscallArguments a)
    {
        var file = t.GetFile(a[0].Int());
        if (file is null)
        {
            return (0, Errno.EBADF);
        }
        try
        {
            return (0, file.SetStatusFlags(t, t.Credentials(), a[1].Uint()));
        }
        finally
        {
            file.DecRef(t);
        }
    }

    /// <summary>Parses "s:text", "-", or hex (Go devptsBytes).</summary>
    public static byte[]? Bytes(string s)
    {
        if (s == "-")
        {
            return null;
        }
        if (s.StartsWith("s:", StringComparison.Ordinal))
        {
            return System.Text.Encoding.ASCII.GetBytes(s[2..]);
        }
        return Convert.FromHexString(s);
    }

    /// <summary>Registers and mounts devpts (Go setupPty).</summary>
    public void SetupPty()
    {
        var vfsObj = F.K.VFS();
        vfsObj.MustRegisterFilesystemType(DevptsPkg.Name, new DevptsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        Errno err = vfsObj.MountDisconnected(F.K.SupervisorContext(), F._creds, "", DevptsPkg.Name, new MountOptions(), out Mount? mnt);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"MountDisconnected: {err}");
        }
        PtsMnt = mnt!;
    }

    /// <summary>Lists the devpts root as getdents would (Go lspts).</summary>
    private void Lspts()
    {
        var sctx = F.K.SupervisorContext();
        var root = new VirtualDentry(PtsMnt, PtsMnt.Root());
        var pop = new PathOperation { Root = root, Start = root };
        var opts = new OpenOptions { Flags = (uint)(Linux.O_RDONLY | Linux.O_DIRECTORY) };
        Errno err = F.K.VFS().OpenAt(sctx, F._creds, ref pop, ref opts, out FileDescription? dir);
        if (err != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"OpenAt: {err}");
        }
        try
        {
            var names = new List<string>();
            err = dir!.IterDirents(sctx, new IterDirentsCallbackFunc(d =>
            {
                names.Add(string.Create(CultureInfo.InvariantCulture, $"{d.Name}:{d.Type}:{d.Ino}"));
                return Errno.NOERRNO;
            }));
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"IterDirents: {err}");
            }
            F.Out.Add("= drv " + string.Join(' ', names));
        }
        finally
        {
            dir!.DecRef(sctx);
        }
    }

    // Section setups and driver operations of later sections.
    partial void SetupSection(string file, ref bool done);

    partial void HostOp(string[] fs, string line, ref bool handled);

    partial void FasyncOp(string[] fs, string line, ref bool handled);

    // Undoes the setup of later sections.
    partial void CleanupSections();

    /// <summary>Undoes the global changes of the section setups.</summary>
    public void Cleanup() => CleanupSections();

    /// <summary>Runs the setup that precedes the script of file.</summary>
    public void Setup(string file)
    {
        if (file == "pty.txt")
        {
            SetupPty();
            return;
        }
        bool done = false;
        SetupSection(file, ref done);
        if (!done)
        {
            throw new InvalidOperationException($"no setup for {file}");
        }
    }

    /// <summary>Parses and runs one operation line, then prints it and the state (Go op).</summary>
    public void Op(string line)
    {
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        ulong N(int i)
        {
            string s = fs[i];
            bool neg = s.StartsWith('-');
            if (neg)
            {
                s = s[1..];
            }
            long v = s.StartsWith("0x", StringComparison.Ordinal)
                ? long.Parse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
                : long.Parse(s, CultureInfo.InvariantCulture);
            return (ulong)(neg ? -v : v);
        }
        int tid = fs.Length > 1 && fs[0] != "lspts" && fs[1].Length > 0 && char.IsDigit(fs[1][0]) ? (int)N(1) : 0;
        switch (fs[0])
        {
            case "open":
                {
                    int idx = Array.FindIndex(s_paths, p => p.Name == fs[2]);
                    F.Out.Add("> " + line);
                    F.Syscall(tid, SysOpen, (ulong)(long)idx, N(3));
                    break;
                }
            case "read":
                F.Out.Add("> " + line);
                F.Syscall(tid, SysRead, N(2), N(3));
                break;
            case "write":
                F.Out.Add("> " + line);
                Queue(tid, Bytes(fs[3]), 0);
                F.Syscall(tid, SysWrite, N(2));
                break;
            case "ioctl":
                F.Out.Add("> " + line);
                Queue(tid, Bytes(fs[4]), (int)N(5));
                F.Syscall(tid, SysIoctl, N(2), N(3));
                break;
            case "ioctlv":
                F.Out.Add("> " + line);
                Queue(tid, null, 0);
                F.Syscall(tid, SysIoctlV, N(2), N(3), N(4));
                break;
            case "termios":
                {
                    F.Out.Add("> " + line);
                    Termios term = Linux.DefaultReplicaTermios.ToTermios();
                    term.InputFlags = (uint)N(4);
                    term.OutputFlags = (uint)N(5);
                    term.ControlFlags = (uint)N(6);
                    term.LocalFlags = (uint)N(7);
                    term.ControlCharacters[Linux.VMIN] = (byte)N(8);
                    term.ControlCharacters[Linux.VTIME] = (byte)N(9);
                    Queue(tid, Marshalling.Marshaller.Marshal(term), 0);
                    F.Syscall(tid, SysIoctl, N(2), N(3));
                    break;
                }
            case "stat":
                F.Out.Add("> " + line);
                F.Syscall(tid, SysStat, N(2));
                break;
            case "poll":
                F.Out.Add("> " + line);
                F.Syscall(tid, SysPoll, N(2));
                break;
            case "seek":
                F.Out.Add("> " + line);
                F.Syscall(tid, SysSeek, N(2), N(3), N(4));
                break;
            case "fl":
                F.Out.Add("> " + line);
                F.Syscall(tid, SysFlags, N(2), N(3));
                break;
            case "lspts":
                F.Out.Add("> " + line);
                Lspts();
                break;
            default:
                {
                    bool handled = false;
                    HostOp(fs, line, ref handled);
                    if (!handled)
                    {
                        FasyncOp(fs, line, ref handled);
                    }
                    if (!handled)
                    {
                        F.Op(line);
                        return;
                    }
                    break;
                }
        }
        F.Dump();
    }
}

public sealed class DevptsGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    // The golden files in order; each continues the state of the previous.
    private static readonly string[] s_sections = ["pty.txt", "devices.txt", "fasync.txt", "hostfd.txt"];

    [Fact]
    public void MatchesGo()
    {
        if (!Supported())
        {
            return;
        }
        var f = new KernelTestFixture();
        var d = new DevptsGoldenDriver(f);
        f.Init();
        try
        {
            foreach (string section in s_sections)
            {
                string[] golden = Golden.Lines("devpts", section);
                f.Out.Clear();
                d.Setup(section);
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
                        Assert.True(i < golden.Length, $"{section}: extra output: {f.Out[j]}");
                        Assert.Equal(golden[i], f.Out[j]);
                    }
                }
            }
        }
        finally
        {
            d.Cleanup();
            if (f.K.TaskSet()!.Root.TaskWithID(1) is not null)
            {
                f.K.Kill(Linux.WaitStatusExit(0));
                f.K.WaitExited();
            }
        }
    }
}

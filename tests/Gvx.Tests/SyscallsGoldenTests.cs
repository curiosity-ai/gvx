// Replays tests/golden/syscalls (oracle/syscallsgolden/syscalls_golden_test.go):
// the syscall tables of pkg/sentry/syscalls/linux, and scenario scripts that
// issue real syscalls through the ported table against the C# kernel.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Time;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using FileMode = Gvx.Abi.FileMode;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using MemutilPkg = Gvx.Memutil.Memutil;
using SyscallsLinux = Gvx.Sentry.Syscalls.Linux.Linux;
using TmpfsType = Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType;
using Vdso = Gvx.Sentry.Loader.Vdso;
using VDSO = Gvx.Sentry.Loader.VDSO;

namespace Gvx.Tests;

/// <summary>The kernel under test and the script driver of the Go golden (sysFixture).</summary>
internal sealed partial class SyscallsTestFixture
{
    public const ulong ScratchAddr = 0x10000000;
    private const ulong PageSize = 4096;
    private const ulong ScratchPages = 64;

    public KernelT K = null!;
    public readonly KernelTestPlatform Plat = new();
    public readonly List<string> Out = [];

    /// <summary>
    /// The deterministic scheduler, for scripts the oracle runs in a synctest
    /// bubble (StraceGoldenTests). The kernel then reads the bubble's clock.
    /// </summary>
    public KernelFakeScheduler? Sched;

    /// <summary>The stack of the root network namespace, or null for none (Go: sysNetStack).</summary>
    public Gvx.Sentry.Inet.IStack? NetStack;

    /// <summary>Replaces the host feature set, or null for the host's (Go: sysFeatureSet).</summary>
    public Gvx.Cpuid.Amd64.FeatureSet? FeatureSet;

    private sealed class Work(Action<KTask> fn) : ITaskWorker
    {
        public void TaskWork(KTask t) => fn(t);
    }

    public KTask Task(int tid) => K.TaskSet()!.Root.TaskWithID(tid) ?? throw new InvalidOperationException($"no task {tid}");

    public void Run(int tid, Action<KTask> fn)
    {
        var t = Task(tid);
        using var done = new ManualResetEventSlim();
        Exception? failure = null;
        t.RegisterWork(new Work(t2 =>
        {
            try
            {
                fn(t2);
            }
            catch (Exception e)
            {
                failure = e;
            }
            done.Set();
        }));
        Plat.Ctx(t)!.Interrupt();
        if (!done.Wait(TimeSpan.FromSeconds(20)))
        {
            throw new InvalidOperationException($"task {tid} did not run its work");
        }
        if (failure is not null)
        {
            throw new InvalidOperationException("task work failed", failure);
        }
    }

    public void Syscall(int tid, ulong sysno, ulong[] args)
    {
        var p = new ulong[7];
        p[0] = sysno;
        args.CopyTo(p, 1);
        Plat.Ctx(Task(tid))!.Queue(p);
    }

    /// <summary>
    /// Waits until every task is idle three polls in a row. If AIO
    /// callbacks are still running then, waits for them and polls again,
    /// because a callback can wake a task (Go: quiesce).
    /// </summary>
    public void Quiesce()
    {
        PollIdle();
        var wg = K.Tasks!.AioGoroutines;
        if (wg.Count != 0)
        {
            wg.Wait();
            PollIdle();
        }
    }

    private void PollIdle()
    {
        var deadline = DateTime.UtcNow.AddSeconds(20);
        int stable = 0;
        while (stable < 3)
        {
            if (DateTime.UtcNow > deadline)
            {
                throw new InvalidOperationException("tasks did not quiesce");
            }
            Thread.Sleep(2);
            bool ok = true;
            foreach (var t in K.TaskSet()!.Root.TasksList())
            {
                switch (t.TaskGoroutineState())
                {
                    case TaskGoroutineState.TaskGoroutineNonexistent:
                        break;
                    case TaskGoroutineState.TaskGoroutineStopped:
                        // A task whose stops all ended (SIGCONT ended its
                        // group stop) is about to wake; synctest.Wait sees
                        // that goroutine as runnable.
                        if (t.StopCount.Load() == 0)
                        {
                            ok = false;
                        }
                        break;
                    case TaskGoroutineState.TaskGoroutineBlockedInterruptible:
                        // A task whose channel was signalled, or whose CPU throttle
                        // ended, is about to wake.
                        if (t.Interrupted() || t.WakeupPending() || t.BandwidthWakePending())
                        {
                            ok = false;
                        }
                        break;
                    case TaskGoroutineState.TaskGoroutineRunningApp:
                        if (Plat.Ctx(t) is not { } c || !c.Idle())
                        {
                            ok = false;
                        }
                        break;
                    default:
                        ok = false;
                        break;
                }
            }
            stable = ok ? stable + 1 : 0;
        }
    }

    private List<KTask> SortedTasks()
    {
        var root = K.TaskSet()!.Root;
        var ts = root.TasksList();
        ts.Sort((a, b) => root.IDOfTask(a).Value.CompareTo(root.IDOfTask(b).Value));
        return ts;
    }

    /// <summary>
    /// The number of return lines the golden shows for the next operation,
    /// or -1. A task blocked on a short timeout counts as quiescent, so on a
    /// loaded host Returns waits until that many returns have arrived.
    /// </summary>
    public int ExpectedReturns = -1;

    // The last syscall return printed for each task (Go: lastRet).
    private readonly Dictionary<int, long> _lastRet = [];

    // Prints the returns that arrived in TID order. With tok, positive
    // returns print as tokens $k1, $k2, ... (Go: printReturns).
    public void Returns(bool tok = false)
    {
        Quiesce();
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (ExpectedReturns > 0 && DateTime.UtcNow < deadline)
        {
            int n = 0;
            foreach (var t in K.TaskSet()!.Root.TasksList())
            {
                if (Plat.Ctx(t) is { } c && c.HasRet())
                {
                    n++;
                }
            }
            if (n >= ExpectedReturns)
            {
                break;
            }
            Thread.Sleep(2);
            Quiesce();
        }
        var root = K.TaskSet()!.Root;
        foreach (var t in SortedTasks())
        {
            if (Plat.Ctx(t)!.TakeRet(out ulong r))
            {
                Out.Add(tok && (long)r > 0
                    ? string.Create(CultureInfo.InvariantCulture, $"= {root.IDOfTask(t).Value} ${Token(r)}")
                    : string.Create(CultureInfo.InvariantCulture, $"= {root.IDOfTask(t).Value} {(long)r}"));
                _lastRet[root.IDOfTask(t).Value] = (long)r;
            }
        }
    }

    public void Init()
    {
        // The socket providers register in init in Go (runsc imports them).
        SockTestFixture.RegisterProviders();
        GenetlinkTestFamily.Register();
        RdmaTestSnapshot.Register();
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        MemutilPkg.CreateMemFD("syscalls-golden", 0, out long memfd);
        if (MemoryFile.NewMemoryFile(memfd, new MemoryFileOpts { Accounting = MemoryLocked.NewMemoryLocked() }, out var mf) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMemoryFile failed");
        }
        K = new KernelT(Plat);
        if (Sched is { } sched)
        {
            // Go's CPU meters and budgets read the bubble's clock.
            K.BandwidthClock = BandwidthClock.FromScheduler(() => sched.Now, sched);
        }
        SyscallsLinux.Bind();
        TestSyscallRouter.Use(K, SyscallsLinux.AMD64);
        K.SetMemoryFile(mf!);
        if (Vdso.PrepareVDSO(mf!, out VDSO? vdso) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("PrepareVDSO failed");
        }
        var tk = new Timekeeper();
        if (Sched is not null)
        {
            tk.TimerScheduler = Sched;
        }
        if (mf!.Allocate(PageSize, new AllocOpts { Kind = MemoryKind.System }, out var paramsRange) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("Allocate failed");
        }
        var parameters = new VDSOParamPage(mf, paramsRange);
        tk.SetClocks(Sched is null ? new CalibratedClocks(false) : new BubbleClocks(Sched), parameters);
        var userNS = UserNamespace.NewRootUserNamespace();
        var creds = Credentials.NewRootCredentials(userNS);
        string? ierr = K.Init(new InitKernelArgs
        {
            FeatureSetAmd64 = FeatureSet ?? Gvx.Cpuid.Amd64.Cpuid.HostFeatureSet(),
            Timekeeper = tk,
            RootUserNamespace = userNS,
            ApplicationCores = 4,
            Vdso = vdso,
            VdsoParams = parameters,
            RootUTSNamespace = new UTSNamespace("host", "domain", userNS),
            RootIPCNamespace = new IPCNamespace(userNS),
            RootPIDNamespace = PIDNamespace.NewRoot(userNS),
            MaxFDLimit = KernelConsts.MaxFdLimit,
            RootNetworkNamespace = NetStack is null ? null : Gvx.Sentry.Inet.Namespace.NewRootNamespace(NetStack, null, userNS),
        });
        if (ierr is not null)
        {
            throw new InvalidOperationException($"Init: {ierr}");
        }
        var sctx = K.SupervisorContext();
        var vfsObj = K.VFS();
        vfsObj.MustRegisterFilesystemType("tmpfs", new TmpfsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        // Scripts may mount procfs (the procnet script reads /proc/net).
        vfsObj.MustRegisterFilesystemType(Gvx.Sentry.Fsimpl.Proc.Proc.Name, new Gvx.Sentry.Fsimpl.Proc.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        if (vfsObj.NewMountNamespace(sctx, creds, "", "tmpfs", new MountOptions(), K, out var mntns) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMountNamespace failed");
        }
        var root = mntns!.Root(sctx);
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/init"u8) };
        var oopts = new OpenOptions { Flags = (uint)(Linux.O_CREAT | Linux.O_WRONLY), Mode = (FileMode)493 };
        if (vfsObj.OpenAt(sctx, creds, ref pop, ref oopts, out var initFD) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("OpenAt failed");
        }
        initFD!.Write(sctx, IOSequence.OfBytes(KernelElf()), default, out _);
        initFD.DecRef(sctx);
        root.DecRef(sctx);
        var ls = Limits.NewLinuxLimitSet();
        ls.SetUnchecked(LimitType.AS, new Limit(Limits.Infinity, Limits.Infinity));
        ls.SetUnchecked(LimitType.NumberOfFiles, new Limit(64, 4096));
        ls.SetUnchecked(LimitType.ProcessCount, new Limit(Limits.Infinity, Limits.Infinity));
        var fdTable = K.NewFDTable();
        string? cerr = K.CreateProcess(new CreateProcessArgs
        {
            Filename = "/init",
            Argv = ["/init"],
            WorkingDirectory = "/",
            Credentials = creds,
            FDTable = fdTable,
            Umask = 0x12,
            MountNamespace = mntns,
            Limits = ls,
            MaxSymlinkTraversals = Linux.MaxSymlinkTraversals,
            UTSNamespace = K.RootUTSNamespace()!,
            IPCNamespace = K.RootIPCNamespace()!,
            PIDNamespace = K.RootPIDNamespace(),
            Origin = TaskOrigin.OriginExec,
        }, out _, out _);
        fdTable.DecRef(sctx);
        if (cerr is not null)
        {
            throw new InvalidOperationException($"CreateProcess: {cerr}");
        }
        if (K.Start() is { } serr)
        {
            throw new InvalidOperationException($"Start: {serr}");
        }
        Quiesce();
        Run(1, t =>
        {
            var mm = t.MemoryManager()!;
            if (mm.MMap(t, new MMapOpts { Length = 16 * PageSize, Private = true, Perms = AccessType.ReadWrite, MaxPerms = AccessType.AnyAccess }, out var stack) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("MMap failed");
            }
            t.Arch().SetStack(stack.Value + 16 * PageSize);
            if (mm.MMap(t, new MMapOpts
            {
                Length = ScratchPages * PageSize,
                Addr = new Addr(ScratchAddr),
                Fixed = true,
                Private = true,
                Perms = AccessType.ReadWrite,
                MaxPerms = AccessType.AnyAccess,
            }, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("MMap failed");
            }
            var r = t.FSContext().RootDirectory();
            var p = new PathOperation { Root = r, Start = r, Path = Fspath.Path.Parse("/"u8) };
            var o = new OpenOptions { Flags = (uint)Linux.O_RDONLY };
            if (t.Kernel().VFS().OpenAt(t, t.Credentials(), ref p, ref o, out var file) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("OpenAt failed");
            }
            if (t.NewFDs(0, [file!, file!, file!], default, out _) != Errno.NOERRNO)
            {
                throw new InvalidOperationException("NewFDs failed");
            }
            file!.DecRef(t);
            r.DecRef(t);
        });
    }

    public void Close()
    {
        K.Kill(Linux.WaitStatusExit(0));
        K.WaitExited();
    }

    internal static byte[] KernelElf()
    {
        var b = new byte[64 + 56];
        b[0] = 0x7f;
        b[1] = (byte)'E';
        b[2] = (byte)'L';
        b[3] = (byte)'F';
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(16), 2);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(18), 62);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(20), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(24), 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(32), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(52), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(54), 56);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(56), 1);
        var ph = b.AsSpan(64);
        BinaryPrimitives.WriteUInt32LittleEndian(ph, 1);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[4..], 5);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[16..], 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[24..], 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[32..], 120);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[40..], 120);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[48..], 0x10000);
        return b;
    }

    private byte[] CopyIn(int tid, ulong addr, int n)
    {
        var b = new byte[n];
        if (Task(tid).MemoryManager()!.CopyIn(K.SupervisorContext(), new Addr(addr), b, default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"CopyIn {addr:x}");
        }
        return b;
    }

    private void CopyOut(int tid, ulong addr, ReadOnlySpan<byte> b)
    {
        if (Task(tid).MemoryManager()!.CopyOut(K.SupervisorContext(), new Addr(addr), b, default, out _) != Errno.NOERRNO)
        {
            throw new InvalidOperationException($"CopyOut {addr:x}");
        }
    }

    private static ulong N(string s)
    {
        bool neg = s.StartsWith('-');
        if (neg)
        {
            s = s[1..];
        }
        ulong v = s.StartsWith("0x", StringComparison.Ordinal)
            ? ulong.Parse(s[2..], NumberStyles.HexNumber, CultureInfo.InvariantCulture)
            : ulong.Parse(s, CultureInfo.InvariantCulture);
        return neg ? (ulong)-(long)v : v;
    }

    private static string X(ulong v) => "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    private static string O(ulong v) => v == 0 ? "0" : "0" + Convert.ToString((long)v, 8);

    private readonly Dictionary<string, ulong> _vars = [];

    /// <summary>The value of a load variable or a return token.</summary>
    public ulong Var(string name) => _vars[name];

    // The name of the token whose value is v, made if needed (Go: token).
    private string Token(ulong v)
    {
        for (int i = 1; ; i++)
        {
            string name = "k" + i.ToString(CultureInfo.InvariantCulture);
            if (!_vars.TryGetValue(name, out ulong old))
            {
                _vars[name] = v;
                return name;
            }
            if (old == v)
            {
                return name;
            }
        }
    }

    public void Op(string line)
    {
        Out.Add("> " + line);
        string[] fs = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        int tid = fs.Length > 1 && fs[0] is not ("load" or "enable") ? (int)N(fs[1]) : 0;
        var ci = CultureInfo.InvariantCulture;
        switch (fs[0])
        {
            case "sys":
            case "sysv":
                {
                    var args = new ulong[fs.Length - 3];
                    for (int i = 3; i < fs.Length; i++)
                    {
                        args[i - 3] = fs[i].StartsWith('$') ? _vars[fs[i][1..]] : N(fs[i]);
                    }
                    Syscall(tid, N(fs[2]), args);
                    Returns(fs[0] == "sysv");
                    break;
                }
            case "str":
                {
                    string[] rest = line.Split(' ', 4);
                    string text = rest.Length == 4 ? rest[3] : "";
                    CopyOut(tid, N(fs[2]), [.. Encoding.UTF8.GetBytes(text), 0]);
                    break;
                }
            case "poke":
                // A user access that faults prints "fault" instead of failing.
                if (Task(tid).MemoryManager()!.CopyOut(K.SupervisorContext(), new Addr(N(fs[2])), Convert.FromHexString(fs[3]), default, out _) != Errno.NOERRNO)
                {
                    Out.Add("fault");
                }
                break;
            case "u64":
            case "u32":
                {
                    int w = fs[0] == "u64" ? 8 : 4;
                    var b = new byte[(fs.Length - 3) * w];
                    for (int i = 3; i < fs.Length; i++)
                    {
                        if (w == 8)
                        {
                            BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan((i - 3) * 8), N(fs[i]));
                        }
                        else
                        {
                            BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan((i - 3) * 4), (uint)N(fs[i]));
                        }
                    }
                    CopyOut(tid, N(fs[2]), b);
                    break;
                }
            case "peek":
                {
                    var b = new byte[N(fs[3])];
                    Out.Add(Task(tid).MemoryManager()!.CopyIn(K.SupervisorContext(), new Addr(N(fs[2])), b, default, out _) != Errno.NOERRNO
                        ? "fault" : Convert.ToHexStringLower(b));
                }
                break;
            case "peekret":
                {
                    // Peek as many bytes as the task's last return.
                    var b = new byte[Math.Max(0, _lastRet.GetValueOrDefault(tid))];
                    Out.Add(Task(tid).MemoryManager()!.CopyIn(K.SupervisorContext(), new Addr(N(fs[2])), b, default, out _) != Errno.NOERRNO
                        ? "fault" : Convert.ToHexStringLower(b));
                }
                break;
            case "peektable":
                {
                    // Quoted lines of the last return's bytes: the header,
                    // then the rows sorted, since Go lists them in map order.
                    var b = new byte[Math.Max(0, _lastRet.GetValueOrDefault(tid))];
                    if (Task(tid).MemoryManager()!.CopyIn(K.SupervisorContext(), new Addr(N(fs[2])), b, default, out _) != Errno.NOERRNO)
                    {
                        Out.Add("fault");
                        break;
                    }
                    var lines = new List<byte[]>();
                    int start = 0;
                    for (int i = 0; i < b.Length; i++)
                    {
                        if (b[i] == (byte)'\n')
                        {
                            lines.Add(b[start..(i + 1)]);
                            start = i + 1;
                        }
                    }
                    if (start < b.Length)
                    {
                        lines.Add(b[start..]);
                    }
                    if (lines.Count > 1)
                    {
                        lines.Sort(1, lines.Count - 1, Comparer<byte[]>.Create((x, y) => x.AsSpan().SequenceCompareTo(y)));
                    }
                    foreach (byte[] l in lines)
                    {
                        Out.Add(GoText.Quote(l));
                    }
                    break;
                }
            case "cstr":
                {
                    var b = CopyIn(tid, N(fs[2]), (int)N(fs[3]));
                    int i = Array.IndexOf(b, (byte)0);
                    Out.Add(GoText.Quote(i >= 0 ? b.AsSpan(0, i) : b));
                    break;
                }
            case "stat":
                {
                    var b = CopyIn(tid, N(fs[2]), 144).AsSpan();
                    Out.Add(string.Create(ci,
                        $"dev={X(BinaryPrimitives.ReadUInt64LittleEndian(b))} ino={BinaryPrimitives.ReadUInt64LittleEndian(b[8..])} nlink={BinaryPrimitives.ReadUInt64LittleEndian(b[16..])} mode={O(BinaryPrimitives.ReadUInt32LittleEndian(b[24..]))} uid={BinaryPrimitives.ReadUInt32LittleEndian(b[28..])} gid={BinaryPrimitives.ReadUInt32LittleEndian(b[32..])} rdev={X(BinaryPrimitives.ReadUInt64LittleEndian(b[40..]))} size={BinaryPrimitives.ReadInt64LittleEndian(b[48..])} blksize={BinaryPrimitives.ReadInt64LittleEndian(b[56..])} blocks={BinaryPrimitives.ReadInt64LittleEndian(b[64..])}"));
                    break;
                }
            case "statx":
                {
                    var b = CopyIn(tid, N(fs[2]), 256).AsSpan();
                    Out.Add(string.Create(ci,
                        $"mask={X(BinaryPrimitives.ReadUInt32LittleEndian(b))} blksize={BinaryPrimitives.ReadUInt32LittleEndian(b[4..])} attr={X(BinaryPrimitives.ReadUInt64LittleEndian(b[8..]))} nlink={BinaryPrimitives.ReadUInt32LittleEndian(b[16..])} uid={BinaryPrimitives.ReadUInt32LittleEndian(b[20..])} gid={BinaryPrimitives.ReadUInt32LittleEndian(b[24..])} mode={O(BinaryPrimitives.ReadUInt16LittleEndian(b[28..]))} ino={BinaryPrimitives.ReadUInt64LittleEndian(b[32..])} size={BinaryPrimitives.ReadUInt64LittleEndian(b[40..])} blocks={BinaryPrimitives.ReadUInt64LittleEndian(b[48..])} amask={X(BinaryPrimitives.ReadUInt64LittleEndian(b[56..]))} rdev={BinaryPrimitives.ReadUInt32LittleEndian(b[128..])}:{BinaryPrimitives.ReadUInt32LittleEndian(b[132..])} dev={BinaryPrimitives.ReadUInt32LittleEndian(b[136..])}:{BinaryPrimitives.ReadUInt32LittleEndian(b[140..])}"));
                    break;
                }
            case "fds":
                {
                    var outs = new List<string>();
                    Task(tid).FDTable()!.ForEach(K.SupervisorContext(), (fd, file, flags) =>
                    {
                        string s = string.Create(CultureInfo.InvariantCulture, $"{fd}:{X(file.StatusFlags())}");
                        if (flags.CloseOnExec)
                        {
                            s += "*";
                        }
                        outs.Add(s);
                        return true;
                    });
                    Out.Add("fds [" + string.Join(' ', outs) + "]");
                    break;
                }
            case "enable":
                switch (fs[1])
                {
                    case "iouring":
                        K.IOUringEnabled = true;
                        break;
                    case "landlock":
                        K.LandlockEnabled = true;
                        break;
                    case "kmsg":
                        Gvx.Sentry.Devices.Memdev.Memdev.RegisterKmsg(K.VFS());
                        K.KernelLog().SetNow(() => 0);
                        break;
                    case "cgroup2":
                        K.VFS().MustRegisterFilesystemType(Gvx.Sentry.Fsimpl.Cgroup2fs.Cgroup2fs.Name, new Gvx.Sentry.Fsimpl.Cgroup2fs.FilesystemType(), new RegisterFilesystemTypeOptions { AllowUserMount = true, AllowUserList = true });
                        break;
                    default:
                        throw new InvalidOperationException($"unknown feature in {line}");
                }
                break;
            case "load":
                {
                    // load <name> <tid> <addr>: a later sys argument $name is the u64 at addr.
                    var b = new byte[8];
                    Assert.Equal(Errno.NOERRNO, Task((int)N(fs[2])).MemoryManager()!.CopyIn(K.SupervisorContext(), new Addr(N(fs[3])), b, default, out _));
                    _vars[fs[1]] = BinaryPrimitives.ReadUInt64LittleEndian(b);
                    break;
                }
            case "tasks":
                {
                    Quiesce();
                    var root = K.TaskSet()!.Root;
                    foreach (var t in SortedTasks())
                    {
                        int ppid = t.Parent() is { } p ? root.IDOfTask(p).Value : 0;
                        Out.Add(string.Create(ci, $"t {root.IDOfTask(t).Value} tg={root.IDOfThreadGroup(t.ThreadGroup()).Value} pp={ppid} x={t.ExitState()} es={X(t.ExitStatus().Value)}"));
                    }
                    break;
                }
            default:
                throw new InvalidOperationException($"unknown op {line}");
        }
    }
}

public sealed class SyscallsGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    private static string Quote(string s) => GoText.Quote(s);

    private static string QuoteList(string[]? urls) =>
        "[" + string.Join(' ', (urls ?? []).Select(Quote)) + "]";

    [Fact]
    public void TableMatchesGo()
    {
        SyscallsLinux.Bind();
        var outp = new List<string>();
        foreach (var (st, name) in new[] { (SyscallsLinux.AMD64, "amd64"), (SyscallsLinux.ARM64, "arm64") })
        {
            outp.Add($"table {name} audit=0x{st.AuditNumber.ToString("x", CultureInfo.InvariantCulture)}");
            foreach (var (n, sc) in st.Table.OrderBy(kv => kv.Key))
            {
                outp.Add(string.Create(CultureInfo.InvariantCulture,
                    $"{n} {sc.Name} {(int)sc.SupportLevel} {Quote(sc.Note)} {QuoteList(sc.URLs)}"));
                Assert.NotNull(sc.Fn);
            }
            foreach (var (a, n) in st.Emulate.OrderBy(kv => kv.Key))
            {
                outp.Add(string.Create(CultureInfo.InvariantCulture, $"emulate 0x{a:x} {n}"));
            }
        }
        Assert.Equal(Golden.Lines("syscalls", "table.txt"), outp);
    }

    private static SyscallArguments Args(params ulong[] vals)
    {
        var a = default(SyscallArguments);
        for (int i = 0; i < vals.Length; i++)
        {
            a[i] = new SyscallArgument(vals[i]);
        }
        return a;
    }

    /// <summary>
    /// getpid, read and write of 4 KiB on tmpfs, and a pipe round trip allocate
    /// nothing, as in Go (oracle/syscallsgolden/bench_test.go).
    /// </summary>
    [Fact]
    public void HotSyscallsDoNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new SyscallsTestFixture();
        f.Init();
        try
        {
            long getpid = -1, read = -1, write = -1, pipe = -1;
            bool ok = true;
            f.Run(1, t =>
            {
                const ulong scratch = SyscallsTestFixture.ScratchAddr;
                ulong buf = scratch + 4 * 4096;
                t.CopyOutBytes(new Addr(scratch), "/bench\0"u8, out _);
                Assert.Equal(Errno.NOERRNO, SyscallsLinux.Openat(t, 257, Args(unchecked((ulong)(long)Linux.AT_FDCWD), scratch, (ulong)(Linux.O_CREAT | Linux.O_RDWR), 0x1a4), out ulong fd, out _));
                Assert.Equal(3UL, fd);
                Assert.Equal(Errno.NOERRNO, SyscallsLinux.Pipe2(t, 293, Args(scratch + 0x100, 0), out _, out _));
                var noArgs = default(SyscallArguments);
                var lseek = Args(3, 0, (ulong)Linux.SEEK_SET);
                var rw = Args(3, buf, 4096);
                var pr = Args(4, buf, 4096);
                var pw = Args(5, buf, 4096);
                SyscallsLinux.Write(t, 1, rw, out _, out _);
                getpid = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        SyscallsLinux.Getpid(t, 39, noArgs, out _, out _);
                    }
                });
                read = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        SyscallsLinux.Lseek(t, 8, lseek, out _, out _);
                        ok &= SyscallsLinux.Read(t, 0, rw, out ulong n, out _) == Errno.NOERRNO && n == 4096;
                    }
                });
                write = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        SyscallsLinux.Lseek(t, 8, lseek, out _, out _);
                        ok &= SyscallsLinux.Write(t, 1, rw, out ulong n, out _) == Errno.NOERRNO && n == 4096;
                    }
                });
                pipe = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        ok &= SyscallsLinux.Write(t, 1, pw, out ulong n, out _) == Errno.NOERRNO && n == 4096;
                        ok &= SyscallsLinux.Read(t, 0, pr, out n, out _) == Errno.NOERRNO && n == 4096;
                    }
                });
            });
            Assert.True(ok);
            Assert.Equal(0, getpid);
            Assert.Equal(0, read);
            Assert.Equal(0, write);
            Assert.Equal(0, pipe);
        }
        finally
        {
            f.Close();
        }
    }

    /// <summary>
    /// An io_uring IORING_OP_READV round trip allocates nothing once the
    /// shared buffer copies exist (BenchmarkSyscalls/IOUringReadv4K).
    /// </summary>
    [Fact]
    public void IOUringReadvDoesNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new SyscallsTestFixture();
        f.Init();
        try
        {
            long bytes = -1;
            bool ok = true;
            f.Run(1, t =>
            {
                const ulong scratch = SyscallsTestFixture.ScratchAddr;
                const ulong rings = 0x30000000, sqes = 0x30100000;
                ulong buf = scratch + 4 * 4096, p = scratch + 16 * 4096, iov = p + 256;
                var mm = t.MemoryManager()!;
                t.CopyOutBytes(new Addr(scratch), "/bench\0"u8, out _);
                Assert.Equal(Errno.NOERRNO, SyscallsLinux.Openat(t, 257, Args(unchecked((ulong)(long)Linux.AT_FDCWD), scratch, (ulong)(Linux.O_CREAT | Linux.O_RDWR), 0x1a4), out ulong file, out _));
                SyscallsLinux.Write(t, 1, Args(file, buf, 4096), out _, out _);
                t.Kernel().IOUringEnabled = true;
                Assert.Equal(Errno.NOERRNO, SyscallsLinux.IOUringSetup(t, 425, Args(4, p), out ulong fd, out _));
                ulong rw = (ulong)(Linux.PROT_READ | Linux.PROT_WRITE), flags = (ulong)(Linux.MAP_SHARED | Linux.MAP_FIXED);
                Assert.Equal(Errno.NOERRNO, SyscallsLinux.Mmap(t, 9, Args(rings, 0x1000, rw, flags, fd, 0), out _, out _));
                Assert.Equal(Errno.NOERRNO, SyscallsLinux.Mmap(t, 9, Args(sqes, 0x1000, rw, flags, fd, (ulong)Linux.IORING_OFF_SQES), out _, out _));
                var b = new byte[64];
                BinaryPrimitives.WriteUInt64LittleEndian(b, buf);
                BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8), 4096);
                mm.CopyOut(t, new Addr(iov), b.AsSpan(0, 16), default, out _);
                ulong[] words = [(ulong)Linux.IORING_OP_READV | file << 32, 0, iov, 1, 7, 0, 0, 0];
                for (int k = 0; k < words.Length; k++)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(8 * k), words[k]);
                }
                for (ulong k = 0; k < 4; k++)
                {
                    mm.CopyOut(t, new Addr(sqes + 64 * k), b, default, out _);
                }
                var enter = Args(fd, 1, 0, 0, 0);
                uint tail = 0;
                var word = new byte[4];
                bytes = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        BinaryPrimitives.WriteUInt32LittleEndian(word, tail);
                        mm.CopyOut(t, new Addr(rings + 0x80), word, default, out _);
                        tail++;
                        BinaryPrimitives.WriteUInt32LittleEndian(word, tail);
                        mm.CopyOut(t, new Addr(rings + 0x40), word, default, out _);
                        ok &= SyscallsLinux.IOUringEnter(t, 426, enter, out ulong n, out _) == Errno.NOERRNO && n == 1;
                    }
                });
                // The last completion read 4 KiB.
                mm.CopyIn(t, new Addr(rings + 0x140 + 16 * ((tail - 1) & 7) + 8), word, default, out _);
                ok &= BinaryPrimitives.ReadInt32LittleEndian(word) == 4096;
            });
            Assert.True(ok);
            Assert.Equal(0, bytes);
        }
        finally
        {
            f.Close();
        }
    }

    /// <summary>
    /// The non-blocking futex paths (a wake with no waiters, a wait whose value
    /// differs) allocate nothing, as in Go (BenchmarkSyscalls/FutexWakeWait).
    /// </summary>
    [Fact]
    public void FutexDoesNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new SyscallsTestFixture();
        f.Init();
        try
        {
            long futex = -1;
            bool ok = true;
            f.Run(1, t =>
            {
                ulong word = SyscallsTestFixture.ScratchAddr + 8 * 4096;
                var wake = Args(word, (ulong)(Linux.FUTEX_WAKE | Linux.FUTEX_PRIVATE_FLAG), 1);
                var wait = Args(word, (ulong)(Linux.FUTEX_WAIT | Linux.FUTEX_PRIVATE_FLAG), 1);
                SyscallsLinux.Futex(t, 202, wake, out _, out _);
                SyscallsLinux.Futex(t, 202, wait, out _, out _);
                futex = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        ok &= SyscallsLinux.Futex(t, 202, wake, out ulong n, out _) == Errno.NOERRNO && n == 0;
                        ok &= SyscallsLinux.Futex(t, 202, wait, out _, out _) == Errno.EAGAIN;
                    }
                });
            });
            Assert.True(ok);
            Assert.Equal(0, futex);
        }
        finally
        {
            f.Close();
        }
    }

    /// <summary>
    /// A 4 KiB splice between pipes and a 4 KiB sendfile from tmpfs into a
    /// pipe allocate nothing (BenchmarkSyscalls/SplicePipe4K and
    /// SendfileTmpfsToPipe4K; Go allocates one object per call there).
    /// </summary>
    [Fact]
    public void SpliceAndSendfileDoNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new SyscallsTestFixture();
        f.Init();
        try
        {
            long splice = -1, sendfile = -1;
            bool ok = true;
            f.Run(1, t =>
            {
                const ulong scratch = SyscallsTestFixture.ScratchAddr;
                ulong buf = scratch + 4 * 4096;
                t.CopyOutBytes(new Addr(scratch), "/bench\0"u8, out _);
                Assert.Equal(Errno.NOERRNO, SyscallsLinux.Openat(t, 257, Args(unchecked((ulong)(long)Linux.AT_FDCWD), scratch, (ulong)(Linux.O_CREAT | Linux.O_RDWR), 0x1a4), out ulong fd, out _));
                Assert.Equal(3UL, fd);
                Assert.Equal(Errno.NOERRNO, SyscallsLinux.Pipe2(t, 293, Args(scratch + 0x100, 0), out _, out _));
                Assert.Equal(Errno.NOERRNO, SyscallsLinux.Pipe2(t, 293, Args(scratch + 0x100, 0), out _, out _));
                SyscallsLinux.Write(t, 1, Args(3, buf, 4096), out _, out _);
                SyscallsLinux.Write(t, 1, Args(5, buf, 4096), out _, out _);
                var there = Args(4, 0, 7, 0, 4096, 0);
                var back = Args(6, 0, 5, 0, 4096, 0);
                var lseek = Args(3, 0, (ulong)Linux.SEEK_SET);
                var send = Args(7, 3, 0, 4096);
                var drain = Args(6, buf, 4096);
                splice = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        ok &= SyscallsLinux.Splice(t, 275, there, out ulong n, out _) == Errno.NOERRNO && n == 4096;
                        ok &= SyscallsLinux.Splice(t, 275, back, out n, out _) == Errno.NOERRNO && n == 4096;
                    }
                });
                SyscallsLinux.Read(t, 0, Args(4, buf, 4096), out _, out _);
                sendfile = Alloc.Min(() =>
                {
                    for (int j = 0; j < 256; j++)
                    {
                        SyscallsLinux.Lseek(t, 8, lseek, out _, out _);
                        ok &= SyscallsLinux.Sendfile(t, 40, send, out ulong n, out _) == Errno.NOERRNO && n == 4096;
                        ok &= SyscallsLinux.Read(t, 0, drain, out n, out _) == Errno.NOERRNO && n == 4096;
                    }
                });
            });
            Assert.True(ok);
            Assert.Equal(0, splice);
            Assert.Equal(0, sendfile);
        }
        finally
        {
            f.Close();
        }
    }

    /// <summary>
    /// Replays kernellog.txt (oracle/syscallsgolden/kernellog_golden_test.go):
    /// the kernel log ring behind syslog(2), driven with a manual clock.
    /// </summary>
    [Fact]
    public void KernelLogMatchesGo()
    {
        string[] golden = Golden.Lines("syscalls", "kernellog.txt");
        var outp = new List<string>();
        long now = 0;
        KernelLog? l = null;
        var ci = CultureInfo.InvariantCulture;
        foreach (string line in golden)
        {
            if (!line.StartsWith("> ", StringComparison.Ordinal))
            {
                continue;
            }
            string op = line[2..];
            outp.Add(line);
            string[] fs = op.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            int N(int i) => int.Parse(fs[i], ci);
            long N64(int i) => long.Parse(fs[i], ci);
            switch (fs[0])
            {
                case "new":
                    l = new KernelLog(N(1), () => now);
                    break;
                case "buflen":
                    outp.Add(l!.BufLen().ToString(ci));
                    break;
                case "now":
                    now = N64(1);
                    break;
                case "emit":
                    l!.Emit(N(1), N(2), fs.Length > 3 ? Convert.FromHexString(fs[3]) : []);
                    break;
                case "flood":
                    for (int i = 0; i < N(1); i++)
                    {
                        l!.Emit(KernelLogConsts.LogFacilityKern, KernelLogConsts.LogInfo, Encoding.ASCII.GetBytes(new string('x', N(2))));
                    }
                    break;
                case "readall":
                    outp.Add(GoText.Quote(l!.ReadAll(N(1), N(2) != 0)));
                    break;
                case "read":
                    outp.Add(GoText.Quote(l!.Read(N(1))));
                    break;
                case "unread":
                    outp.Add(l!.UnreadSize().ToString(ci));
                    break;
                case "seqs":
                    outp.Add(string.Create(ci, $"{l!.FirstSeq()} {l.NextSeq()} {l.ClearSeq()}"));
                    break;
                case "kmsg":
                    {
                        bool ok = l!.Lookup((ulong)N(1), out var rec);
                        if (rec.Text is null)
                        {
                            rec = rec with { Text = [] };
                        }
                        var b = new List<byte>();
                        rec.AppendKmsg(b);
                        outp.Add(string.Create(ci, $"{(ok ? "true" : "false")} {rec.Seq} {GoText.Quote(b.ToArray())}"));
                        break;
                    }
                case "levels":
                    outp.Add("[" + string.Join(' ', l!.Levels()) + "]");
                    break;
                case "console":
                    outp.Add(l!.SetConsoleLevel(N(1)) ? "true" : "false");
                    break;
                case "off":
                    l!.ConsoleOff();
                    break;
                case "on":
                    l!.ConsoleOn();
                    break;
                case "clear":
                    l!.Clear();
                    break;
                default:
                    throw new InvalidOperationException($"unknown op {op}");
            }
        }
        Assert.Equal(golden, outp);
    }

    /// <summary>
    /// The dmesg easter egg of Go's syslog.go has its shape: a start line, ten
    /// distinct messages at increasing times, and a ready line.
    /// </summary>
    [Fact]
    public void SyslogMessagesHaveGoShape()
    {
        string log = Encoding.ASCII.GetString(new SyslogMessages().Log());
        string[] lines = log.Split('\n');
        Assert.Equal(13, lines.Length);
        Assert.Equal("", lines[12]);
        Assert.Equal("<6>[   0.000000] Starting gVisor...", lines[0]);
        Assert.EndsWith("] Ready!", lines[11]);
        double last = 0;
        var seen = new HashSet<string>();
        for (int i = 1; i < 12; i++)
        {
            Assert.StartsWith("<6>[", lines[i]);
            Assert.Equal(15, lines[i].IndexOf(']', StringComparison.Ordinal));
            double time = double.Parse(lines[i][4..15], CultureInfo.InvariantCulture);
            Assert.True(time > last);
            last = time;
            if (i < 11)
            {
                seen.Add(lines[i][17..]);
            }
        }
        // "Checking naughty and nice process list..." appears twice in Go's list.
        Assert.True(seen.Count >= 9);
    }

    public static TheoryData<string> Scripts()
    {
        var data = new TheoryData<string>();
        foreach (string line in Golden.Lines("syscalls", "scripts.txt"))
        {
            if (line.StartsWith("# ", StringComparison.Ordinal))
            {
                data.Add(line[2..]);
            }
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(Scripts))]
    public void ScriptMatchesGo(string name)
    {
        if (!Supported())
        {
            return;
        }
        string[] all = Golden.Lines("syscalls", "scripts.txt");
        int start = Array.IndexOf(all, "# " + name) + 1;
        int end = start;
        while (end < all.Length && !all[end].StartsWith("# ", StringComparison.Ordinal))
        {
            end++;
        }
        var f = new SyscallsTestFixture { NetStack = ScriptStack(name) };
        f.Init();
        try
        {
            Replay(f, name, all[start..end], start);
        }
        finally
        {
            f.Close();
        }
    }

    /// <summary>
    /// Runs the operations of a golden script section on f and compares
    /// every output line. start is the section's line number, for messages.
    /// </summary>
    internal static void Replay(SyscallsTestFixture f, string name, string[] golden, int start)
    {
        int i = 0;
        while (i < golden.Length)
        {
            string line = golden[i];
            if (!line.StartsWith("> ", StringComparison.Ordinal))
            {
                Assert.Fail($"{name} line {start + i + 1}: C# printed nothing for golden line \"{line}\" (op {LastOp(golden, i)})");
            }
            int first = f.Out.Count;
            int rets = 0;
            while (i + 1 + rets < golden.Length && golden[i + 1 + rets].StartsWith("= ", StringComparison.Ordinal))
            {
                rets++;
            }
            f.ExpectedReturns = rets;
            f.Op(line[2..]);
            for (int j = first; j < f.Out.Count; j++, i++)
            {
                Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                Assert.Equal(golden[i], f.Out[j]);
            }
        }
    }

    // The network stack of a script (Go: sysScriptStacks).
    private static Gvx.Sentry.Inet.IStack? ScriptStack(string name) => name switch
    {
        "ipset" => Gvx.Sentry.Socket.Netstack.Stack.NewStack(Gvx.Tcpip.Stack.Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol, Gvx.Tcpip.Network.Ipv6.Ipv6.NewProtocol],
            TransportProtocols = [Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocol, Gvx.Tcpip.Transport.Udp.Udp.NewProtocol],
        }), 1),
        "packetmmap" => PacketMMapStack(),
        "procnet" => ProcNetStack(),
        _ => null,
    };

    // A loopback stack with raw sockets, a manual clock, and a counting RNG
    // (Go: packetMMapStack).
    private static Gvx.Sentry.Inet.IStack PacketMMapStack()
    {
        var s = Gvx.Tcpip.Stack.Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol],
            TransportProtocols = [Gvx.Tcpip.Transport.Udp.Udp.NewProtocol, Gvx.Tcpip.Transport.Icmp.Icmp.NewProtocol4],
            HandleLocal = true,
            RawFactory = new Gvx.Tcpip.Transport.Raw.EndpointFactory(),
            Clock = Gvx.Tcpip.Faketime.ManualClock.NewManualClock(),
            SecureRNG = new CountRNG(),
        });
        if (s.CreateNICWithOptions((Gvx.Tcpip.NICID)1, Gvx.Tcpip.Link.Loopback.Loopback.New(), new Gvx.Tcpip.Stack.NICOptions { Name = "lo", DeliverLinkPackets = true }) is { } err)
        {
            throw new InvalidOperationException($"stack setup: {err}");
        }
        var addr = new Gvx.Tcpip.AddressWithPrefix(Gvx.Tcpip.Address.AddrFrom4([127, 0, 0, 1]), 8);
        if (s.AddProtocolAddress((Gvx.Tcpip.NICID)1, new Gvx.Tcpip.ProtocolAddress { Protocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber, AddressWithPrefix = addr }, default) is { } err2)
        {
            throw new InvalidOperationException($"stack setup: {err2}");
        }
        s.SetRouteTable([new Gvx.Tcpip.Route { Destination = addr.Subnet(), NIC = (Gvx.Tcpip.NICID)1 }]);
        return Gvx.Sentry.Socket.Netstack.Stack.NewStack(s, 1);
    }

    // A loopback stack with IPv4 and IPv6, TCP and UDP, a manual clock, and a
    // counting RNG (Go: procNetStack).
    private static Gvx.Sentry.Inet.IStack ProcNetStack()
    {
        var s = Gvx.Tcpip.Stack.Stack.New(new Gvx.Tcpip.Stack.Options
        {
            NetworkProtocols = [Gvx.Tcpip.Network.Ipv4.Ipv4.NewProtocol, Gvx.Tcpip.Network.Ipv6.Ipv6.NewProtocol],
            TransportProtocols = [Gvx.Tcpip.Transport.Tcp.Tcp.NewProtocol, Gvx.Tcpip.Transport.Udp.Udp.NewProtocol],
            HandleLocal = true,
            Clock = Gvx.Tcpip.Faketime.ManualClock.NewManualClock(),
            SecureRNG = new CountRNG(),
        });
        if (s.CreateNICWithOptions((Gvx.Tcpip.NICID)1, Gvx.Tcpip.Link.Loopback.Loopback.New(), new Gvx.Tcpip.Stack.NICOptions { Name = "lo" }) is { } err)
        {
            throw new InvalidOperationException($"stack setup: {err}");
        }
        var lo6 = new byte[16];
        lo6[15] = 1;
        var v4 = new Gvx.Tcpip.AddressWithPrefix(Gvx.Tcpip.Address.AddrFrom4([127, 0, 0, 1]), 8);
        var v6 = new Gvx.Tcpip.AddressWithPrefix(Gvx.Tcpip.Address.AddrFrom16(lo6), 128);
        Gvx.Tcpip.ProtocolAddress[] pas =
        [
            new() { Protocol = Gvx.Tcpip.Network.Ipv4.Ipv4.ProtocolNumber, AddressWithPrefix = v4 },
            new() { Protocol = Gvx.Tcpip.Network.Ipv6.Ipv6.ProtocolNumber, AddressWithPrefix = v6 },
        ];
        foreach (var pa in pas)
        {
            if (s.AddProtocolAddress((Gvx.Tcpip.NICID)1, pa, default) is { } err2)
            {
                throw new InvalidOperationException($"stack setup: {err2}");
            }
        }
        s.SetRouteTable([new Gvx.Tcpip.Route { Destination = v4.Subnet(), NIC = (Gvx.Tcpip.NICID)1 }, new Gvx.Tcpip.Route { Destination = v6.Subnet(), NIC = (Gvx.Tcpip.NICID)1 }]);
        return Gvx.Sentry.Socket.Netstack.Stack.NewStack(s, 1);
    }

    // A stream of counting bytes (Go: countRNG).
    private sealed class CountRNG : Stream
    {
        private byte _n;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        public override int Read(Span<byte> buffer)
        {
            for (int i = 0; i < buffer.Length; i++)
            {
                buffer[i] = ++_n;
            }
            return buffer.Length;
        }

        public override void Flush()
        {
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static string LastOp(string[] golden, int i)
    {
        while (i > 0 && !golden[i].StartsWith("> ", StringComparison.Ordinal))
        {
            i--;
        }
        return golden[i];
    }
}

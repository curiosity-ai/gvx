// Replays tests/golden/kernel (oracle/kernelgolden/kernel_golden_test.go):
// the same fake platform, syscall handlers, and operations against the C#
// kernel, compared line by line with the Go output.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Gvx.Abi;
using Gvx.Errors;
using Gvx.Sentry.Arch;
using Gvx.Sentry.Fsimpl.Pipefs;
using Gvx.Sentry.Kernel;
using Gvx.Sentry.Kernel.Auth;
using Gvx.Sentry.Limits;
using Gvx.Sentry.Memmap;
using Gvx.Sentry.Pgalloc;
using Gvx.Sentry.Platform;
using Gvx.Sentry.Time;
using Gvx.Sentry.Usage;
using Gvx.Sentry.Vfs;
using Gvx.Usermem;
using Amd64Context = Gvx.Sentry.Arch.Amd64.Context64;
using FileMode = Gvx.Abi.FileMode;
using IArchContext = Gvx.Sentry.Arch.IArchContext;
using KernelT = Gvx.Sentry.Kernel.Kernel;
using KTask = Gvx.Sentry.Kernel.Task;
using MemutilPkg = Gvx.Memutil.Memutil;
using PlatformContext = Gvx.Sentry.Platform.IContext;
using PlatformPkg = Gvx.Sentry.Platform.Platform;
using TaskContext = Gvx.IContext;
using TmpfsType = Gvx.Sentry.Fsimpl.Tmpfs.FilesystemType;
using Vdso = Gvx.Sentry.Loader.Vdso;
using VDSO = Gvx.Sentry.Loader.VDSO;

namespace Gvx.Tests;

internal sealed class KernelTestAS : IAddressSpace
{
    public Exception? MapFile(Addr addr, IFile f, FileRange fr, AccessType at, bool precommit) => null;

    public void Unmap(Addr addr, ulong length)
    {
    }

    public void Release()
    {
    }

    public void PreFork()
    {
    }

    public void PostFork()
    {
    }

    public Exception? PrepareForPtrace(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? UserModifiedGS(TaskContext ctx, IMemoryManager mm) => null;

    public Exception? CopyOut(Addr addr, ReadOnlySpan<byte> src, out int n) => NoAddressSpaceIO.CopyOut(out n);

    public Exception? CopyIn(Addr addr, Span<byte> dst, out int n) => NoAddressSpaceIO.CopyIn(out n);

    public Exception? ZeroOut(Addr addr, ulong toZero, out ulong n) => NoAddressSpaceIO.ZeroOut(out n);

    public Exception? SwapUint32(Addr addr, uint value, out uint old) => NoAddressSpaceIO.SwapUint32(out old);

    public Exception? CompareAndSwapUint32(Addr addr, uint old, uint value, out uint prev) => NoAddressSpaceIO.CompareAndSwapUint32(out prev);

    public Exception? LoadUint32(Addr addr, out uint value) => NoAddressSpaceIO.LoadUint32(out value);
}

/// <summary>The fake platform context of the Go golden (kernelCtx).</summary>
internal sealed class KernelTestCtx : PlatformContext
{
    // _mu guards every field and is the monitor Switch waits on. Interrupt
    // sets _kicked under it, so Idle never sees a woken Switch as waiting
    // (with a separate channel, a Switch preempted between taking the
    // signal and clearing _waiting looked idle).
    private readonly object _mu = new();
    private bool _kicked;
    private bool _waiting;
    private ulong[]? _pending;
    private bool _awaitingRet;
    private ulong? _ret;

    // A user fault that the next Switch reports instead of a syscall: the
    // address of a vsyscall and its two arguments (Go: sysCtx.fault).
    private ulong[]? _fault;

    /// <summary>Makes the next Switch report an execute fault at addr with rdi and rsi set (KernfeatGoldenTests).</summary>
    public void QueueFault(ulong addr, ulong rdi, ulong rsi)
    {
        lock (_mu)
        {
            _fault = [addr, rdi, rsi];
        }
        Interrupt();
    }

    public void Queue(ulong[] p)
    {
        lock (_mu)
        {
            _pending = p;
        }
        Interrupt();
    }

    public bool HasRet()
    {
        lock (_mu)
        {
            return _ret is not null;
        }
    }

    public bool TakeRet(out ulong r)
    {
        lock (_mu)
        {
            if (_ret is { } v)
            {
                _ret = null;
                r = v;
                return true;
            }
            r = 0;
            return false;
        }
    }

    public bool Idle()
    {
        lock (_mu)
        {
            return _waiting && !_kicked && _pending is null && _fault is null;
        }
    }

    public Exception? Switch(TaskContext ctx, IMemoryManager mm, IArchContext ac, int cpu, out SignalInfo? info, out AccessType at)
    {
        info = null;
        at = default;
        var c = (Amd64Context)ac;
        lock (_mu)
        {
            if (_awaitingRet)
            {
                _awaitingRet = false;
                _ret = ac.Return();
            }
            if (_fault is { } fl)
            {
                _fault = null;
                _awaitingRet = true;
                c.Regs.Rax = 0x5a5a;
                c.Regs.Rdi = fl[1];
                c.Regs.Rsi = fl[2];
                c.Regs.Rip = fl[0];
                var si = new SignalInfo { Signo = (int)Linux.SIGSEGV, Code = 1 };
                si.SetAddr(fl[0]);
                info = si;
                at = AccessType.ExecuteOnly;
                return PlatformPkg.ErrContextSignal;
            }
            if (_pending is { } p)
            {
                _pending = null;
                _awaitingRet = true;
                c.Regs.Rax = p[0];
                c.Regs.Orig_rax = p[0];
                c.Regs.Rdi = p[1];
                c.Regs.Rsi = p[2];
                c.Regs.Rdx = p[3];
                c.Regs.R10 = p[4];
                c.Regs.R8 = p[5];
                c.Regs.R9 = p[6];
                return null;
            }
            _waiting = true;
            while (!_kicked)
            {
                Monitor.Wait(_mu);
            }
            _kicked = false;
            _waiting = false;
        }
        return PlatformPkg.ErrContextInterrupt;
    }

    public Exception? PullFullState(IAddressSpace addressSpace, IArchContext ac) => null;

    public void FullStateChanged()
    {
    }

    public void Interrupt()
    {
        lock (_mu)
        {
            _kicked = true;
            Monitor.Pulse(_mu);
        }
    }

    public void Preempt()
    {
    }

    public void Release()
    {
    }

    public void PrepareSleep()
    {
    }

    public void PrepareUninterruptibleSleep()
    {
    }

    public void PrepareStop()
    {
    }

    public void PrepareExecve()
    {
    }

    public void PrepareExit()
    {
    }

    public int LastCPUNumber() => NoCPUNumbers.LastCPUNumber();
}

internal sealed class KernelTestPlatform : IPlatform
{
    private readonly Lock _mu = new();
    private readonly Dictionary<KTask, KernelTestCtx> _contexts = new(ReferenceEqualityComparer.Instance);

    public KernelTestCtx? Ctx(KTask t)
    {
        lock (_mu)
        {
            return _contexts.GetValueOrDefault(t);
        }
    }

    public bool SupportsAddressSpaceIO() => false;

    public bool DetectsCPUPreemption() => NoCPUPreemptionDetection.DetectsCPUPreemption();

    public bool HaveGlobalMemoryBarrier() => false;

    public ulong MapUnit() => 0;

    public Addr MinUserAddress() => new(4096);

    public Addr MaxUserAddress() => new(0x0000_7fff_ffff_f000);

    public Exception? NewAddressSpace(AddressSpaceOptions opts, out IAddressSpace? addressSpace)
    {
        addressSpace = new KernelTestAS();
        return null;
    }

    public PlatformContext NewContext(TaskContext ctx)
    {
        var c = new KernelTestCtx();
        var t = KernelT.TaskFromContext(ctx)!;
        lock (_mu)
        {
            _contexts[t] = c;
        }
        return c;
    }

    public Exception? PreemptCPU(int cpu) => NoCPUNumbers.PreemptCPU(cpu);

    public Exception? PreemptAllCPUs() => NoCPUPreemptionDetection.PreemptAllCPUs();

    public Exception? GlobalMemoryBarrier() => null;

    public ISeccompInfo SeccompInfo() => new StaticSeccompInfo { PlatformName = "test" };

    public long ConcurrencyCount() => long.MaxValue;

    public bool HasCPUNumbers() => false;

    public long NumCPUs() => NoCPUNumbers.NumCPUs();
}

/// <summary>
/// Changes to the kernel that KernelTestFixture.Init builds (Go
/// kernelFixtureOpts). The defaults give the kernel of tasks.txt.
/// </summary>
internal sealed class KernelTestOptions
{
    /// <summary>Replaces the host feature set.</summary>
    public Gvx.Cpuid.Amd64.FeatureSet? FeatureSet;

    /// <summary>Replaces the calibrated host clocks.</summary>
    public IClocks? Clocks;

    /// <summary>Returns the root network namespace.</summary>
    public Func<UserNamespace, Gvx.Sentry.Inet.Namespace>? NetNS;

    /// <summary>The arguments of init.</summary>
    public string[]? Argv;

    /// <summary>The environment of init.</summary>
    public string[]? Envv;

    /// <summary>Runs on the root of the mount namespace before init starts.</summary>
    public Action<TaskContext, VirtualFilesystem, Credentials, VirtualDentry>? Setup;
}

/// <summary>The kernel under test and the driver of the Go golden (kernelFixture).</summary>
internal sealed partial class KernelTestFixture
{
    private const ulong HandlerBase = 0x10000;
    private const ulong PageSize = 4096;

    public KernelT K = null!;
    public KernelTestPlatform Plat = new();
    public readonly List<string> Out = [];
    internal Credentials _creds = null!;
    private readonly Dictionary<FileDescription, string> _names = new(ReferenceEqualityComparer.Instance);
    private int _pipes;
    private Addr _alt;
    private readonly Lock _waitMu = new();
    private readonly Dictionary<int, string> _waits = [];

    private static readonly Lock s_tableMu = new();
    private static SyscallTable? s_table;
    // Fixtures by kernel, so tests that run in parallel find their own.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<KernelT, KernelTestFixture> s_fixtures = new();

    /// <summary>The fixture whose kernel runs t.</summary>
    internal static KernelTestFixture Of(KTask t) =>
        s_fixtures.TryGetValue(t.Kernel(), out var f) ? f : throw new InvalidOperationException("no fixture");

    /// <summary>
    /// Extra handlers that sibling goldens install (Go kernelExtraSyscalls),
    /// by system call number. The table routes ExtraSyscallNumbers to them.
    /// </summary>
    public readonly Dictionary<ulong, SyscallFn> Extra = [];

    /// <summary>The numbers the shared table routes to Extra.</summary>
    public static readonly ulong[] ExtraSyscallNumbers = [1000, 1001, 1002, 1003, 1004, 1005, 1006, 1007, 1008, 1009];

    /// <summary>Names file in the fd lists of the dump.</summary>
    public void SetName(FileDescription file, string name)
    {
        lock (_names)
        {
            _names[file] = name;
        }
    }

    /// <summary>Records text printed after the next return line of tid.</summary>
    public void SetResult(int tid, string text)
    {
        lock (_waitMu)
        {
            _waits[tid] = text;
        }
    }

    private sealed class Work(Action<KTask> fn) : ITaskWorker
    {
        public void TaskWork(KTask t) => fn(t);
    }

    public KTask Task(int tid) => K.TaskSet()!.Root.TaskWithID(tid) ?? throw new InvalidOperationException($"no task {tid}");

    public void Run(int tid, Action<KTask> fn)
    {
        var t = Task(tid);
        using var done = new ManualResetEventSlim();
        t.RegisterWork(new Work(t2 =>
        {
            fn(t2);
            done.Set();
        }));
        Plat.Ctx(t)!.Interrupt();
        if (!done.Wait(TimeSpan.FromSeconds(20)))
        {
            throw new InvalidOperationException($"task {tid} did not run its work");
        }
    }

    public void Syscall(int tid, ulong sysno, params ulong[] args)
    {
        var p = new ulong[7];
        p[0] = sysno;
        args.CopyTo(p, 1);
        Plat.Ctx(Task(tid))!.Queue(p);
    }

    public Addr MMap(int tid)
    {
        Addr addr = default;
        Run(tid, t =>
        {
            var err = t.MemoryManager()!.MMap(t, new MMapOpts
            {
                Length = 16 * PageSize,
                Private = true,
                Perms = AccessType.ReadWrite,
                MaxPerms = AccessType.AnyAccess,
            }, out addr);
            if (err != Errno.NOERRNO)
            {
                throw new InvalidOperationException($"MMap: {err}");
            }
        });
        return addr;
    }

    public void Quiesce()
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
                        // A task whose stops all ended is about to wake.
                        if (t.StopCount.Load() == 0)
                        {
                            ok = false;
                        }
                        break;
                    case TaskGoroutineState.TaskGoroutineBlockedInterruptible:
                        // An interrupted task is about to wake, and so is
                        // one whose channel was signalled (synctest.Wait
                        // sees that goroutine as runnable).
                        if (t.Interrupted() || t.WakeupPending())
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
            // Go's synctest.Wait also waits for the goroutines that deliver
            // veth packets.
            if (Gvx.Tcpip.Link.Veth.VethPair.InFlight != 0)
            {
                ok = false;
            }
            stable = ok ? stable + 1 : 0;
        }
    }

    internal static string X(ulong v) => v == 0 ? "0x0" : "0x" + v.ToString("x", CultureInfo.InvariantCulture);

    internal static string D(long v) => v.ToString(CultureInfo.InvariantCulture);

    public void Dump()
    {
        Quiesce();
        // Timers due now fire before a synctest.Wait returns.
        Sched?.Sleep(0, Quiesce);
        var root = K.TaskSet()!.Root;
        var ts = root.TasksList();
        ts.Sort((a, b) => root.IDOfTask(a).Value.CompareTo(root.IDOfTask(b).Value));
        foreach (var t in ts)
        {
            var c = Plat.Ctx(t)!;
            if (c.TakeRet(out ulong r))
            {
                int tid = root.IDOfTask(t).Value;
                string line = $"= {D(tid)} {D((long)r)}";
                lock (_waitMu)
                {
                    if (_waits.Remove(tid, out string? w))
                    {
                        line += " " + w;
                    }
                }
                Out.Add(line);
            }
        }
        var sctx = K.SupervisorContext();
        DumpHeader();
        foreach (var t in ts)
        {
            var tid = root.IDOfTask(t);
            var tg = t.ThreadGroup();
            ThreadID ppid = default;
            if (t.Parent() is { } p)
            {
                ppid = root.IDOfTask(p);
            }
            ProcessGroupID pgid = default;
            SessionID sid = default;
            if (tg.ProcessGroup() is { } pg)
            {
                pgid = root.IDOfProcessGroup(pg);
                sid = root.IDOfSession(pg.Session());
            }
            var sb = new StringBuilder();
            sb.Append(CultureInfo.InvariantCulture,
                $"  t {tid} tg={root.IDOfThreadGroup(tg)} nst={t.ThreadID()} pp={ppid} pg={pgid} sid={sid} x={t.ExitState()} s=\"{t.StateStatus()}\" m={X(t.SignalMask().Value)} p={X(t.TaskPendingSignals().Value)} gp={X(tg.PendingSignalSet().Value)} es={X(t.ExitStatus().Value)}");
            if (t.ExitState() == TaskExitState.TaskExitNone)
            {
                var regs = ((Amd64Context)t.Arch()).Regs;
                // The alternate stack region's address is random; print
                // addresses in it relative to its start.
                if (_alt.Value != 0 && regs.Rip >= _alt.Value && regs.Rip < _alt.Value + 16 * PageSize)
                {
                    sb.Append(" ip=a+").Append(X(regs.Rip - _alt.Value));
                }
                else
                {
                    sb.Append(" ip=").Append(X(regs.Rip));
                }
                if (regs.Rip >= HandlerBase && regs.Rip < HandlerBase + 65 * 0x100)
                {
                    var si = new byte[128];
                    var uc = new byte[8];
                    var mm = t.MemoryManager()!;
                    mm.CopyIn(sctx, new Addr(regs.Rsi), si, default, out _);
                    mm.CopyIn(sctx, new Addr(regs.Rdx + 296), uc, default, out _);
                    int I(int off) => BinaryPrimitives.ReadInt32LittleEndian(si.AsSpan(off));
                    bool onalt = _alt.Value != 0 && regs.Rsp > _alt.Value && regs.Rsp <= _alt.Value + 16 * PageSize;
                    sb.Append(CultureInfo.InvariantCulture,
                        $" h={regs.Rdi} si={I(0)},{I(8)},{I(16)},{I(20)},{I(24)} um={X(BinaryPrimitives.ReadUInt64LittleEndian(uc))} onalt={(onalt ? "true" : "false")}");
                }
                if (t == tg.Leader() && t.FDTable() is { } fdt)
                {
                    var fds = new List<string>();
                    fdt.ForEach(sctx, (fd, file, flags) =>
                    {
                        string s;
                        lock (_names)
                        {
                            s = $"{D(fd)}:{_names.GetValueOrDefault(file, "?")}";
                        }
                        if (flags.CloseOnExec)
                        {
                            s += "*";
                        }
                        fds.Add(s);
                        return true;
                    });
                    sb.Append(" fds=[").Append(string.Join(' ', fds)).Append(']');
                }
            }
            DumpExtra(t, sb);
            Out.Add(sb.ToString());
        }
    }

    internal static int Int(in SyscallArguments a, int i) => (int)a[i].Value;

    private static SyscallFn Fn(Func<KTask, SyscallArguments, (ulong, SyscallControl?, Errno)> f) =>
        (KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
        {
            (rval, ctrl, var err) = f(t, args);
            return err;
        };

    private static SyscallTable BuildTable()
    {
        static KernelTestFixture F(KTask t) => s_fixtures.TryGetValue(t.Kernel(), out var f) ? f : throw new InvalidOperationException("no fixture");
        var table = new Dictionary<ulong, Sentry.Kernel.Syscall>();
        void Add(ulong nr, string name, Func<KTask, SyscallArguments, (ulong, SyscallControl?, Errno)> f) =>
            table[nr] = new Sentry.Kernel.Syscall { Name = name, Fn = Fn(f) };
        Add(15, "rt_sigreturn", (t, _) =>
        {
            var err = t.SignalReturn(true, out var ctrl);
            return (0, ctrl, err);
        });
        Add(56, "clone", (t, a) =>
        {
            var args = new CloneArgs { Flags = a[0].Value & ~0xffUL, ExitSignal = a[0].Value & 0xff, Stack = a[1].Value, Pidfd = a[2].Value };
            var err = t.Clone(args, out var ntid, out var ctrl);
            return ((ulong)(long)ntid.Value, ctrl, err);
        });
        Add(60, "exit", (t, a) =>
        {
            t.PrepareExit(Linux.WaitStatusExit(Int(a, 0) & 0xff));
            return (0, SyscallControl.CtrlDoExit, Errno.NOERRNO);
        });
        Add(231, "exit_group", (t, a) =>
        {
            t.PrepareGroupExit(Linux.WaitStatusExit(Int(a, 0) & 0xff));
            return (0, SyscallControl.CtrlDoExit, Errno.NOERRNO);
        });
        Add(59, "execve", (t, _) => (0, t.Execve([ByteString.FromString("/init")], [], 0, ByteString.FromString("/init"), null, false), Errno.NOERRNO));
        Add(61, "wait4", (t, a) =>
        {
            int pid = Int(a, 0), options = Int(a, 1);
            var wopts = new WaitOptions { Events = KernelConsts.EventExit | KernelConsts.EventTraceeStop, ConsumeEvent = true };
            if (pid < -1)
            {
                wopts.SpecificPGID = new ProcessGroupID(-pid);
            }
            else if (pid == 0)
            {
                wopts.SpecificPGID = t.PIDNamespace().IDOfProcessGroup(t.ThreadGroup().ProcessGroup()!);
            }
            else if (pid > 0)
            {
                wopts.SpecificTID = pid;
            }
            switch ((long)options & (Linux.WCLONE | Linux.WALL))
            {
                case 0:
                    wopts.NonCloneTasks = true;
                    break;
                case Linux.WCLONE:
                    wopts.CloneTasks = true;
                    break;
                default:
                    wopts.NonCloneTasks = true;
                    wopts.CloneTasks = true;
                    break;
            }
            if ((options & (int)Linux.WCONTINUED) != 0)
            {
                wopts.Events |= KernelConsts.EventGroupContinue;
            }
            if ((options & (int)Linux.WNOHANG) == 0)
            {
                wopts.BlockInterruptErr = Errno.ERESTARTSYS;
            }
            if ((options & (int)Linux.WNOTHREAD) == 0)
            {
                wopts.SiblingChildren = true;
            }
            if ((options & (int)Linux.WUNTRACED) != 0)
            {
                wopts.Events |= KernelConsts.EventChildGroupStop;
            }
            var err = t.Wait(wopts, out var wr);
            if (err == KernelConsts.ErrNoWaitableEvent)
            {
                return (0, null, Errno.NOERRNO);
            }
            if (err != Errno.NOERRNO)
            {
                return (0, null, err);
            }
            var f = F(t);
            lock (f._waitMu)
            {
                f._waits[f.K.TaskSet()!.Root.IDOfTask(t).Value] =
                    $"status={X(wr!.Status.Value)} event={(ulong)wr.Event} uid={wr.UID.Value}";
            }
            return ((ulong)(long)wr!.TID.Value, null, Errno.NOERRNO);
        });
        Add(13, "rt_sigaction", (t, a) =>
        {
            var act = new SigAction { Handler = a[1].Value, Flags = a[2].Value, Mask = a[3].Value };
            var err = t.ThreadGroup().SetSigAction(new Signal(Int(a, 0)), act, out var old);
            return (old.Handler, null, err);
        });
        Add(14, "rt_sigprocmask", (t, a) =>
        {
            var old = t.SignalMask();
            t.SetSignalMask(new SignalSet(a[0].Value & ~KernelConsts.UnblockableSignals.Value));
            return (old.Value, null, Errno.NOERRNO);
        });
        Add(62, "kill", (t, a) =>
        {
            int pid = Int(a, 0);
            var sig = new Signal(Int(a, 1));
            if (pid > 0)
            {
                var target = t.PIDNamespace().TaskWithID(pid);
                if (target is null)
                {
                    return (0, null, Errno.ESRCH);
                }
                var info = Signals.SignalInfoNoInfo(sig, t, target);
                return (0, null, target.ThreadGroup().SendSignalFrom(t, info));
            }
            var pgid = new ProcessGroupID(-pid);
            if (pid == 0)
            {
                pgid = t.PIDNamespace().IDOfProcessGroup(t.ThreadGroup().ProcessGroup()!);
            }
            var pg = t.PIDNamespace().ProcessGroupWithID(pgid);
            if (pg is null)
            {
                return (0, null, Errno.ESRCH);
            }
            var info2 = Signals.SignalInfoNoInfo(sig, t, t);
            return (0, null, pg.SendSignalFrom(t, info2));
        });
        Add(200, "tkill", (t, a) =>
        {
            var target = t.PIDNamespace().TaskWithID(Int(a, 0));
            if (target is null)
            {
                return (0, null, Errno.ESRCH);
            }
            var info = Signals.SignalInfoNoInfo(new Signal(Int(a, 1)), t, target);
            info.Code = (int)Linux.SI_TKILL;
            return (0, null, target.SendSignalFrom(t, info));
        });
        Add(112, "setsid", (t, _) =>
        {
            var err = t.ThreadGroup().CreateSession(t, out var sid);
            return ((ulong)(long)sid.Value, null, err);
        });
        Add(109, "setpgid", (t, a) =>
        {
            var tg = t.ThreadGroup();
            int pid = Int(a, 0);
            if (pid != 0)
            {
                var ot = t.PIDNamespace().TaskWithID(pid);
                if (ot is null)
                {
                    return (0, null, Errno.ESRCH);
                }
                tg = ot.ThreadGroup();
            }
            var pgid = new ProcessGroupID(Int(a, 1));
            var def = new ProcessGroupID(t.PIDNamespace().IDOfThreadGroup(tg).Value);
            if (pgid.Value == 0)
            {
                pgid = def;
            }
            if (pgid == def)
            {
                return (0, null, tg.CreateProcessGroup());
            }
            return (0, null, tg.JoinProcessGroup(t.PIDNamespace(), pgid));
        });
        Add(131, "sigaltstack", (t, a) =>
        {
            var ss = new SignalStack { Flags = (uint)Linux.SS_DISABLE };
            if (a[0].Value != 0)
            {
                ss = new SignalStack { Addr = F(t)._alt.Value, Size = 16 * PageSize };
            }
            return (0, null, t.SetSignalStack(ss) ? Errno.NOERRNO : Errno.EPERM);
        });
        Add(157, "prctl", (t, a) =>
        {
            t.SetParentDeathSignal(new Signal(Int(a, 0)));
            return (0, null, Errno.NOERRNO);
        });
        Add(22, "pipe", (t, _) =>
        {
            var f = F(t);
            var err = Pipefs.NewConnectedPipeFDs(t, f.K.PipeMount()!, 0, out var r, out var w);
            if (err != Errno.NOERRNO)
            {
                return (0, null, err);
            }
            try
            {
                f._pipes++;
                f.SetName(r!, $"p{f._pipes}r");
                f.SetName(w!, $"p{f._pipes}w");
                err = t.NewFDs(0, [r!, w!], default, out var fds);
                return err != Errno.NOERRNO ? (0, null, err) : ((ulong)fds![0], null, Errno.NOERRNO);
            }
            finally
            {
                r!.DecRef(t);
                w!.DecRef(t);
            }
        });
        Add(32, "dup", (t, a) =>
        {
            var file = t.GetFile(Int(a, 0));
            if (file is null)
            {
                return (0, null, Errno.EBADF);
            }
            try
            {
                var err = t.NewFDFrom(Int(a, 1), file, default, out int fd);
                return ((ulong)(long)fd, null, err);
            }
            finally
            {
                file.DecRef(t);
            }
        });
        Add(33, "dup2", (t, a) =>
        {
            var file = t.GetFile(Int(a, 0));
            if (file is null)
            {
                return (0, null, Errno.EBADF);
            }
            try
            {
                var err = t.NewFDAt(Int(a, 1), file, default, out var df);
                if (err != Errno.NOERRNO)
                {
                    return (0, null, err);
                }
                df?.DecRef(t);
                return ((ulong)(long)Int(a, 1), null, Errno.NOERRNO);
            }
            finally
            {
                file.DecRef(t);
            }
        });
        Add(3, "close", (t, a) =>
        {
            var file = t.FDTable()!.Remove(t, Int(a, 0));
            if (file is null)
            {
                return (0, null, Errno.EBADF);
            }
            file.DecRef(t);
            return (0, null, Errno.NOERRNO);
        });
        Add(72, "fcntl", (t, a) => (0, null, t.FDTable()!.SetFlags(t, Int(a, 0), new FDFlags(Int(a, 1) != 0))));
        Add(160, "setrlimit", (t, a) =>
        {
            var err = t.ThreadGroup().Limits().Set(LimitType.NumberOfFiles, new Limit(a[0].Value, Limits.Infinity), true, out _);
            return (0, null, err);
        });
        AddStage2Syscalls(Add);
        foreach (ulong nr in ExtraSyscallNumbers)
        {
            // A stage 2 handler at the same number serves fixtures without an
            // Extra handler there.
            SyscallFn? prev = table.TryGetValue(nr, out var p) ? p.Fn : null;
            table[nr] = new Sentry.Kernel.Syscall
            {
                Name = "extra",
                Fn = (KTask t, ulong sysno, in SyscallArguments args, out ulong rval, out SyscallControl? ctrl) =>
                {
                    if (F(t).Extra.TryGetValue(sysno, out var fn))
                    {
                        return fn(t, sysno, in args, out rval, out ctrl);
                    }
                    if (prev is not null)
                    {
                        return prev(t, sysno, in args, out rval, out ctrl);
                    }
                    rval = 0;
                    ctrl = null;
                    return Errno.ENOSYS;
                },
            };
        }
        return new SyscallTable
        {
            OS = OS.Linux,
            Arch = Gvx.Sentry.Arch.Arch.AMD64,
            AuditNumber = Linux.AUDIT_ARCH_X86_64,
            Table = table,
            Missing = (KTask t, ulong sysno, in SyscallArguments args, out ulong rval) =>
            {
                rval = 0;
                return Errno.ENOSYS;
            },
        };
    }

    private static byte[] Elf()
    {
        var b = new byte[64 + 56];
        b[0] = 0x7f;
        b[1] = (byte)'E';
        b[2] = (byte)'L';
        b[3] = (byte)'F';
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // ELFDATA2LSB
        b[6] = 1; // EV_CURRENT
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(16), 2); // ET_EXEC
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(18), 62); // EM_X86_64
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(20), 1);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(24), 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(b.AsSpan(32), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(52), 64);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(54), 56);
        BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(56), 1);
        var ph = b.AsSpan(64);
        BinaryPrimitives.WriteUInt32LittleEndian(ph, 1); // PT_LOAD
        BinaryPrimitives.WriteUInt32LittleEndian(ph[4..], 5); // PF_R|PF_X
        BinaryPrimitives.WriteUInt64LittleEndian(ph[16..], 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[24..], 0x400000);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[32..], 120);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[40..], 120);
        BinaryPrimitives.WriteUInt64LittleEndian(ph[48..], 0x10000);
        return b;
    }

    public void Init(KernelTestOptions? opts = null)
    {
        opts ??= new KernelTestOptions();
        Gvx.Cpuid.Amd64.Cpuid.Initialize();
        MemutilPkg.CreateMemFD("kernel-golden", 0, out long memfd);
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
        lock (s_tableMu)
        {
            s_table ??= BuildTable();
        }
        TestSyscallRouter.Use(K, s_table);
        s_fixtures.Add(K, this);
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
        tk.SetClocks(opts.Clocks ?? (Sched is null ? new CalibratedClocks(false) : new BubbleClocks(Sched)), parameters);
        var userNS = UserNamespace.NewRootUserNamespace();
        _creds = Credentials.NewRootCredentials(userNS);
        string? ierr = K.Init(new InitKernelArgs
        {
            FeatureSetAmd64 = opts.FeatureSet ?? Gvx.Cpuid.Amd64.Cpuid.HostFeatureSet(),
            RootNetworkNamespace = opts.NetNS?.Invoke(userNS),
            Timekeeper = tk,
            RootUserNamespace = userNS,
            ApplicationCores = 4,
            Vdso = vdso,
            VdsoParams = parameters,
            RootUTSNamespace = new UTSNamespace("host", "domain", userNS),
            RootIPCNamespace = new IPCNamespace(userNS),
            RootPIDNamespace = PIDNamespace.NewRoot(userNS),
            MaxFDLimit = KernelConsts.MaxFdLimit,
        });
        if (ierr is not null)
        {
            throw new InvalidOperationException($"Init: {ierr}");
        }
        var sctx = K.SupervisorContext();
        var vfsObj = K.VFS();
        vfsObj.MustRegisterFilesystemType("tmpfs", new TmpfsType(), new RegisterFilesystemTypeOptions { AllowUserMount = true });
        if (vfsObj.NewMountNamespace(sctx, _creds, "", "tmpfs", new MountOptions(), K, out var mntns) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("NewMountNamespace failed");
        }
        var root = mntns!.Root(sctx);
        var pop = new PathOperation { Root = root, Start = root, Path = Fspath.Path.Parse("/init"u8) };
        var oopts = new OpenOptions { Flags = (uint)(Linux.O_CREAT | Linux.O_WRONLY), Mode = (FileMode)493 };
        if (vfsObj.OpenAt(sctx, _creds, ref pop, ref oopts, out var initFD) != Errno.NOERRNO)
        {
            throw new InvalidOperationException("OpenAt failed");
        }
        initFD!.Write(sctx, IOSequence.OfBytes(Elf()), default, out _);
        initFD.DecRef(sctx);
        opts.Setup?.Invoke(sctx, vfsObj, _creds, root);
        root.DecRef(sctx);
        var ls = Limits.NewLinuxLimitSet();
        ls.SetUnchecked(LimitType.AS, new Limit(Limits.Infinity, Limits.Infinity));
        ls.SetUnchecked(LimitType.NumberOfFiles, new Limit(64, Limits.Infinity));
        ls.SetUnchecked(LimitType.ProcessCount, new Limit(Limits.Infinity, Limits.Infinity));
        var fdTable = K.NewFDTable();
        string? cerr = K.CreateProcess(new CreateProcessArgs
        {
            Filename = "/init",
            Argv = opts.Argv ?? ["/init"],
            Envv = opts.Envv ?? [],
            WorkingDirectory = "/",
            Credentials = _creds,
            FDTable = fdTable,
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
        var stack = MMap(1);
        Run(1, t => t.Arch().SetStack(stack.Value + 16 * PageSize));
        _alt = MMap(1);
    }

    public void Op(string line)
    {
        Out.Add("> " + line);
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
        int tid = fs.Length > 1 ? (int)N(1) : 0;
        switch (fs[0])
        {
            case "fork":
                Syscall(tid, 56, (ulong)Linux.SIGCHLD, 0);
                break;
            case "clone":
                {
                    ulong stack = 0;
                    if (fs[3] == "1")
                    {
                        stack = MMap(tid).Value + 16 * PageSize;
                    }
                    Syscall(tid, 56, N(2), stack);
                    break;
                }
            case "exit":
                Syscall(tid, 60, N(2));
                break;
            case "exitgroup":
                Syscall(tid, 231, N(2));
                break;
            case "execve":
                Syscall(tid, 59);
                break;
            case "sigaction":
                {
                    ulong handler = fs[3] switch
                    {
                        "ign" => (ulong)Linux.SIG_IGN,
                        "h" => HandlerBase + N(2) * 0x100,
                        _ => (ulong)Linux.SIG_DFL,
                    };
                    Syscall(tid, 13, N(2), handler, N(4) | (ulong)Linux.SA_RESTORER, N(5));
                    break;
                }
            case "sigmask":
                Syscall(tid, 14, N(2));
                break;
            case "kill":
                Syscall(tid, 62, N(2), N(3));
                break;
            case "tkill":
                Syscall(tid, 200, N(2), N(3));
                break;
            case "sigreturn":
                Run(tid, t => t.Arch().SetStack(t.Arch().Stack() + 8));
                Syscall(tid, 15);
                break;
            case "wait":
                Syscall(tid, 61, N(2), N(3));
                break;
            case "setsid":
                Syscall(tid, 112);
                break;
            case "setpgid":
                Syscall(tid, 109, N(2), N(3));
                break;
            case "altstack":
                Syscall(tid, 131, N(2));
                break;
            case "pdeathsig":
                Syscall(tid, 157, N(2));
                break;
            case "pipe":
                Syscall(tid, 22);
                break;
            case "dup":
                Syscall(tid, 32, N(2), N(3));
                break;
            case "dup2":
                Syscall(tid, 33, N(2), N(3));
                break;
            case "close":
                Syscall(tid, 3, N(2));
                break;
            case "cloexec":
                Syscall(tid, 72, N(2), N(3));
                break;
            case "nofile":
                Syscall(tid, 160, N(2));
                break;
            case "nosys":
                Syscall(tid, 999);
                break;
            case "ext":
                K.SendExternalSignal(new SignalInfo { Signo = (int)N(1), Code = (int)Linux.SI_USER }, "golden");
                break;
            case "killall":
                K.Kill(Linux.WaitStatusExit((int)N(1)));
                K.WaitExited();
                break;
            default:
                if (!ExtraOp(fs, N))
                {
                    throw new InvalidOperationException($"unknown op {line}");
                }
                break;
        }
        Dump();
    }
}

/// <summary>
/// Serializes the users of KernelTestFixture: its syscall table handlers
/// reach the fixture through a static.
/// </summary>
[CollectionDefinition(Name, DisableParallelization = true)]
public sealed class KernelFixtureCollection
{
    public const string Name = "KernelFixture";
}

[Collection(KernelFixtureCollection.Name)]
public sealed class KernelGoldenTests
{
    private static bool Supported() =>
        OperatingSystem.IsLinux() && System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture ==
        System.Runtime.InteropServices.Architecture.X64 && Environment.SystemPageSize == 4096;

    [Fact]
    public void TasksMatchGo()
    {
        if (!Supported())
        {
            return;
        }
        string[] golden = Golden.Lines("kernel", "tasks.txt");
        var f = new KernelTestFixture();
        f.Init();
        f.Dump();
        int i = f.Out.Count;
        Assert.Equal(golden[..i], f.Out);
        while (i < golden.Length)
        {
            string line = golden[i];
            Assert.StartsWith("> ", line);
            int start = f.Out.Count;
            f.Op(line[2..]);
            for (int j = start; j < f.Out.Count; j++, i++)
            {
                Assert.True(i < golden.Length, $"extra output: {f.Out[j]}");
                Assert.Equal(golden[i], f.Out[j]);
            }
        }
    }

    private sealed class FakeClocks(long[] mono, long[] real, bool raw) : IClocks
    {
        private int _mono;
        private int _real;
        private int _updates;

        public UpdateResult Update(bool parked)
        {
            _updates++;
            Parameters P(long baseRef) => new(_updates * 1000, baseRef, 1_000_000_000);
            var r = new UpdateResult
            {
                Monotonic = P(5000 + _updates),
                MonotonicOk = _updates % 3 != 0,
                Realtime = P(9000 + _updates),
                RealtimeOk = true,
            };
            if (raw)
            {
                r.MonotonicRaw = P(7000);
                r.MonotonicRawOk = parked;
            }
            return r;
        }

        public Errno GetTime(ClockID c, out long ns)
        {
            ns = c == ClockID.Realtime ? real[_real++] : mono[_mono++];
            return Errno.NOERRNO;
        }

        public bool MonotonicRawEnabled() => raw;

        public bool TSCSnapshot(out TSCSnapshot snap)
        {
            snap = default;
            return false;
        }
    }

    [Fact]
    public void TimekeeperMatchesGo()
    {
        if (!OperatingSystem.IsLinux())
        {
            return;
        }
        var outp = new List<string>();
        foreach (bool raw in new[] { false, true })
        {
            MemutilPkg.CreateMemFD("kernel-tk", 0, out long memfd);
            Assert.Equal(Errno.NOERRNO, MemoryFile.NewMemoryFile(memfd, new MemoryFileOpts { Accounting = MemoryLocked.NewMemoryLocked() }, out var mf));
            Assert.Equal(Errno.NOERRNO, mf!.Allocate(4096, new AllocOpts { Kind = MemoryKind.System }, out var fr));
            var parameters = new VDSOParamPage(mf, fr);
            var clocks = new FakeClocks([100, 150, 140, 160, 400, 390, 500, 510, 520], [1_000_000, 1_000_500, 1_000_700], raw);
            var tk = new Timekeeper();
            tk.SetClocks(clocks, parameters);
            void DumpPage()
            {
                Assert.Equal(Errno.NOERRNO, mf.MapInternal(fr, AccessType.ReadOnly, out var bs));
                var b = bs.Head().ToSpan()[..(8 + 14 * 8)];
                var sb = new StringBuilder("page");
                for (int i = 0; i < b.Length; i += 8)
                {
                    sb.Append(' ').Append(BinaryPrimitives.ReadInt64LittleEndian(b[i..]).ToString(CultureInfo.InvariantCulture));
                }
                outp.Add(sb.ToString());
            }
            outp.Add($"raw {(raw ? "true" : "false")}");
            outp.Add($"boot {tk.BootTime().Nanoseconds().ToString(CultureInfo.InvariantCulture)}");
            DumpPage();
            foreach (var c in new[] { ClockID.Monotonic, ClockID.Realtime, ClockID.Monotonic, ClockID.Boottime, ClockID.MonotonicRaw, ClockID.Monotonic, ClockID.Realtime, ClockID.Monotonic })
            {
                Assert.Equal(Errno.NOERRNO, tk.GetTime(c, out long v));
                outp.Add($"get {((int)c).ToString(CultureInfo.InvariantCulture)} {v.ToString(CultureInfo.InvariantCulture)}");
            }
            DumpPage();
            tk.Destroy();
        }
        Assert.Equal(Golden.Lines("kernel", "timekeeper.txt"), outp);
    }

    [Fact]
    public void HotPathsDoNotAllocate()
    {
        if (!Supported())
        {
            return;
        }
        var f = new KernelTestFixture();
        f.Init();
        try
        {
            var k = f.K;
            var t = f.Task(1);
            var sctx = k.SupervisorContext();
            Assert.Equal(Errno.NOERRNO, Pipefs.NewConnectedPipeFDs(sctx, k.PipeMount()!, 0, out var r, out var w));
            var fdt = t.FDTable()!;
            Assert.Equal(Errno.NOERRNO, fdt.NewFDs(sctx, 0, [r!, w!], default, out _));
            var usr1 = Linux.SignalSetOf(new Signal(Linux.SIGUSR1));
            t.SetSignalMask(usr1);
            var root = k.RootPIDNamespace();
            var info = new SignalInfo { Signo = (int)Linux.SIGUSR1, Code = (int)Linux.SI_TKILL };
            bool ok = true;
            void Loop()
            {
                for (int j = 0; j < 256; j++)
                {
                    ok &= t.SendSignal(info) == Errno.NOERRNO;
                    ok &= t.Sigtimedwait(usr1, 0, out _) == Errno.NOERRNO;
                    var file = fdt.Get(j & 1, out _);
                    file!.DecRef(sctx);
                    ok &= root.TaskWithID(1 + (j & 1)) is not null || (j & 1) == 1;
                }
            }
            long allocated = Alloc.Min(Loop);
            Assert.True(ok);
            Assert.Equal(0, allocated);
        }
        finally
        {
            f.K.Kill(Linux.WaitStatusExit(0));
            f.K.WaitExited();
        }
    }
}
